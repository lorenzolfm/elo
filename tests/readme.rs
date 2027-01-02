mod parity;

use parity::*;

type Events = std::collections::BTreeMap<String, (String, std::collections::BTreeSet<String>)>;

fn extract_cli_synopsis(reference: &str) -> Result<String, String> {
    let cli = markdown_section(reference, "CLI");
    let mut in_sh = false;
    for line in cli.lines() {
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

fn help_positionals(help: &str) -> &str {
    let usage = help.lines().next().expect("usage line in --help");
    let positionals = usage
        .strip_prefix("usage: elo [OPTIONS] ")
        .unwrap_or_else(|| panic!("unexpected usage line in --help: {usage}"));
    assert!(!positionals.is_empty(), "no positionals in --help usage");
    positionals
}

struct LiveMetrics {
    families: Vec<(String, String)>,
    connected_peer_roles: Vec<String>,
    received_message_commands: Vec<String>,
}

fn scrape_live_metrics() -> LiveMetrics {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .expect("tokio runtime");
    let body = runtime.block_on(async {
        let (owner, chain) = elo::chain::ChainOwner::spawn_with_config(
            elo::chainparams::Network::Regtest,
            elo::chain::DEFAULT_MEMPOOL_BYTES,
            elo::script_pool::ScriptPool::new(elo::script_pool::ScriptThreads::new(1).unwrap())
                .unwrap(),
        )
        .expect("spawn chain owner");
        let metrics = elo::metrics::Metrics::from_handle(&chain);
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
        let body = tokio::time::timeout(std::time::Duration::from_secs(5), scrape)
            .await
            .expect("metrics scrape timed out");
        owner
            .shutdown_without_flush()
            .await
            .expect("shutdown chain owner");
        body
    });

    assert!(
        body.starts_with("HTTP/1.1 200 OK\r\n"),
        "metrics request failed"
    );
    let (_, payload) = body
        .split_once("\r\n\r\n")
        .expect("HTTP response separator in metrics scrape");
    let mut families = Vec::new();
    let mut connected_peer_roles = Vec::new();
    let mut received_message_commands = Vec::new();
    for line in payload.lines() {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut parts = rest.split_whitespace();
            let name = parts.next().expect("metric name in # TYPE").to_owned();
            let kind = parts.next().expect("metric type in # TYPE").to_owned();
            families.push((name, kind));
        } else if line.starts_with("elo_peers_connected{") {
            let rest = line
                .strip_prefix("elo_peers_connected{role=\"")
                .unwrap_or_else(|| panic!("unexpected elo_peers_connected sample: {line}"));
            let (role, _) = rest
                .split_once("\"} ")
                .unwrap_or_else(|| panic!("unterminated elo_peers_connected role label: {line}"));
            assert!(!role.is_empty());
            connected_peer_roles.push(role.to_owned());
        } else if line.starts_with("elo_peer_received_messages_total{") {
            let rest = line
                .strip_prefix("elo_peer_received_messages_total{command=\"")
                .unwrap_or_else(|| {
                    panic!("unexpected elo_peer_received_messages_total sample: {line}")
                });
            let (command, _) = rest.split_once("\"} ").unwrap_or_else(|| {
                panic!("unterminated elo_peer_received_messages_total command label: {line}")
            });
            assert!(!command.is_empty());
            received_message_commands.push(command.to_owned());
        }
    }
    assert!(!families.is_empty(), "scraped zero metric families");
    assert!(
        !connected_peer_roles.is_empty(),
        "scraped zero connected peer role labels"
    );
    assert!(
        !received_message_commands.is_empty(),
        "scraped zero received message command labels"
    );
    LiveMetrics {
        families,
        connected_peer_roles,
        received_message_commands,
    }
}

fn markdown_section<'a>(markdown: &'a str, heading: &str) -> &'a str {
    assert!(!heading.is_empty());
    assert!(!heading.contains('\n'));
    let marker = format!("\n## {heading}\n");
    let start = markdown
        .find(&marker)
        .map(|index| index + marker.len())
        .unwrap_or_else(|| panic!("missing section '## {heading}'"));
    let rest = &markdown[start..];
    assert!(
        rest.find(&marker).is_none(),
        "duplicate section '## {heading}'"
    );
    match rest.find("\n## ") {
        Some(end) => &rest[..end],
        None => rest,
    }
}

fn github_heading_slug(heading: &str) -> String {
    assert!(!heading.is_empty());
    let mut slug = String::new();
    for ch in heading.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            slug.push(ch.to_ascii_lowercase());
        } else if ch == ' ' {
            slug.push('-');
        }
    }
    slug
}

fn extract_reference_heading_slugs(
    reference: &str,
) -> Result<std::collections::BTreeSet<String>, String> {
    let mut slugs = std::collections::BTreeSet::new();
    let mut in_fence = false;
    for line in reference.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if let Some(heading) = line.strip_prefix("## ") {
            let trimmed = heading.trim();
            if trimmed.is_empty() {
                return Err("empty '##' heading in docs/reference.md".to_owned());
            }
            let slug = github_heading_slug(trimmed);
            if slug.is_empty() {
                return Err(format!(
                    "heading '## {trimmed}' in docs/reference.md produces empty anchor slug"
                ));
            }
            if !slugs.insert(slug.clone()) {
                return Err(format!(
                    "duplicate heading anchor '#{slug}' in docs/reference.md"
                ));
            }
        }
    }
    if slugs.is_empty() {
        return Err("missing '##' headings in docs/reference.md".to_owned());
    }
    Ok(slugs)
}

fn extract_markdown_links(markdown: &str) -> Vec<String> {
    let mut links = Vec::new();
    let mut in_fence = false;
    for line in markdown.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let mut rest = line;
        while let Some(open) = rest.find("](") {
            let after_open = &rest[open + 2..];
            let Some(close) = after_open.find(')') else {
                break;
            };
            let target = after_open[..close].trim();
            if !target.is_empty() {
                links.push(target.to_owned());
            }
            rest = &after_open[close + 1..];
        }
    }
    links
}

struct ReadmeStatus {
    built: String,
    unbuilt: String,
}

fn is_unbuilt_status_sentence(sentence_lower: &str) -> bool {
    sentence_lower.contains("not built")
        || sentence_lower.contains("not yet")
        || sentence_lower.contains("unbuilt")
        || sentence_lower.contains("not implemented")
        || sentence_lower.contains("not supported")
        || sentence_lower.starts_with("no ")
        || sentence_lower.contains(", no ")
}

fn extract_readme_status_callout(readme: &str) -> Result<ReadmeStatus, String> {
    assert!(!readme.is_empty());
    let mut lines = Vec::new();
    let mut in_status = false;
    let mut found_status = false;
    for line in readme.lines() {
        let trimmed = line.trim();
        if !in_status {
            if let Some(rest) = trimmed.strip_prefix("> **Status:**") {
                if found_status {
                    return Err("README.md has duplicate '> **Status:**' callouts".to_owned());
                }
                in_status = true;
                found_status = true;
                lines.push(rest.trim().to_owned());
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('>') {
            lines.push(rest.trim().to_owned());
        } else {
            in_status = false;
        }
    }
    if !found_status {
        return Err("README.md has no '> **Status:**' callout".to_owned());
    }
    let joined = lines.join(" ");
    let callout = joined
        .split_ascii_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut built_sentences = Vec::new();
    let mut unbuilt_sentences = Vec::new();
    for sentence in callout.split(". ") {
        let lower = sentence.to_ascii_lowercase();
        if is_unbuilt_status_sentence(&lower) {
            unbuilt_sentences.push(sentence);
        } else {
            built_sentences.push(sentence);
        }
    }
    let built = built_sentences.join(". ");
    if built.is_empty() {
        return Err("README.md status callout has no shipped-feature description".to_owned());
    }
    let unbuilt = unbuilt_sentences.join(". ");
    Ok(ReadmeStatus { built, unbuilt })
}

fn check_readme_status_parity(
    readme: &str,
    main_rs: &str,
    help: &str,
    rpc_methods: &std::collections::BTreeSet<String>,
) -> Result<(), String> {
    assert!(!readme.is_empty());
    assert!(!main_rs.is_empty());
    assert!(!help.is_empty());
    assert!(!rpc_methods.is_empty());

    let status = extract_readme_status_callout(readme)?;
    let copy = StatusCopy {
        source_name: "README.md status callout",
        built: &status.built,
        unbuilt: &status.unbuilt,
    };
    let status_sources = StatusSources {
        main_rs,
        help,
        rpc_methods,
    };
    check_status_features(
        &copy,
        &status_sources,
        &[
            ("inbound P2P", FeatureBacking::CliFlag("--listen")),
            ("pruning", FeatureBacking::CliFlag("--prune")),
            ("Electrum 1.4", FeatureBacking::CliFlag("--electrum")),
            ("Electrum 1.4", FeatureBacking::CliFlag("--electrumindex")),
            ("ZMQ", FeatureBacking::CliFlag("--zmqpubrawblock")),
            ("JSON-RPC", FeatureBacking::CliFlag("--rpc")),
            ("Prometheus metrics", FeatureBacking::CliFlag("--metrics")),
            (
                "block templates",
                FeatureBacking::RpcMethod("getblocktemplate"),
            ),
            ("AssumeUTXO", FeatureBacking::RpcMethod("loadtxoutset")),
            ("AssumeUTXO", FeatureBacking::RpcMethod("dumptxoutset")),
        ],
        &[
            "inbound p2p",
            "incoming peers",
            "block templates",
            "electrum",
            "zmq",
            "pruning",
            "assumeutxo",
        ],
    )?;

    let flags = extract_main_parse_flags(main_rs);
    let help_flags = extract_help_flags(help);
    let architecture = markdown_section(readme, "Architecture at a glance");
    for (doc_token, flag) in [
        ("`--listen`", "--listen"),
        ("`--bind`", "--bind"),
        ("`--port`", "--port"),
        ("`--maxconnections`", "--maxconnections"),
        ("`--prune`", "--prune"),
        ("`--blockfilterindex`", "--blockfilterindex"),
        ("`--txindex`", "--txindex"),
        ("`--electrumindex`", "--electrumindex"),
        ("`--electrum`", "--electrum"),
        ("`--zmqpub*`", "--zmqpubrawblock"),
        ("`--zmqpub*`", "--zmqpubhashblock"),
        ("`--zmqpub*`", "--zmqpubrawtx"),
        ("`--zmqpub*`", "--zmqpubhashtx"),
        ("`--zmqpub*`", "--zmqpubsequence"),
    ] {
        if !architecture.contains(doc_token) {
            return Err(format!(
                "README.md Architecture table is missing '{doc_token}'"
            ));
        }
        if !flags.contains(flag) || !help_flags.contains(flag) {
            return Err(format!(
                "elo has no '{flag}', but README.md Architecture table lists '{doc_token}'"
            ));
        }
    }
    for rpc in ["loadtxoutset", "dumptxoutset", "getblocktemplate"] {
        let token = format!("`{rpc}`");
        if !architecture.contains(&token) {
            return Err(format!("README.md Architecture table is missing '{token}'"));
        }
        if !rpc_methods.contains(rpc) {
            return Err(format!(
                "elo has no '{rpc}' RPC, but README.md Architecture table lists '{token}'"
            ));
        }
    }
    for bip in ["BIP152", "BIP157"] {
        if !architecture.contains(bip) {
            return Err(format!(
                "README.md Architecture table is missing '{bip}' serving"
            ));
        }
    }
    Ok(())
}

struct ReadmeSources<'a> {
    cargo_toml: &'a str,
    lib_rs: &'a str,
    chainparams_rs: &'a str,
    main_rs: &'a str,
    help: &'a str,
    rpc_methods: &'a std::collections::BTreeSet<String>,
}

fn check_readme_parity(
    readme: &str,
    reference: &str,
    sources: &ReadmeSources<'_>,
) -> Result<(), String> {
    let heading_slugs = extract_reference_heading_slugs(reference)?;
    let readme_links = extract_markdown_links(readme);
    if readme_links.is_empty() {
        return Err("README.md has no markdown links".to_owned());
    }

    let manifest_dir = manifest_dir();
    let mut linked_reference = false;
    let mut linked_reference_anchors = std::collections::BTreeSet::new();
    for target in &readme_links {
        if target.starts_with("http://") || target.starts_with("https://") {
            continue;
        }
        let (path, fragment) = match target.split_once('#') {
            Some((path, fragment)) => (path, Some(fragment)),
            None => (target.as_str(), None),
        };
        if path.is_empty() {
            return Err(format!("README.md contains bare fragment link '{target}'"));
        }
        let resolved = manifest_dir.join(path);
        if !resolved.is_file() {
            return Err(format!(
                "README.md links to missing file '{path}' (from '{target}')"
            ));
        }
        if path == "docs/reference.md" {
            linked_reference = true;
            if let Some(anchor) = fragment {
                if !heading_slugs.contains(anchor) {
                    return Err(format!(
                        "README.md links to missing docs/reference.md anchor '#{anchor}'"
                    ));
                }
                linked_reference_anchors.insert(anchor.to_owned());
            }
        }
    }
    if !linked_reference {
        return Err("README.md does not link to docs/reference.md".to_owned());
    }
    if linked_reference_anchors != heading_slugs {
        let missing: Vec<&String> = heading_slugs
            .difference(&linked_reference_anchors)
            .collect();
        return Err(format!(
            "README.md Reference links are missing docs/reference.md sections: {missing:?}"
        ));
    }

    let reference_links = extract_markdown_links(reference);
    if !reference_links
        .iter()
        .any(|target| target == "../README.md")
    {
        return Err("docs/reference.md does not link back to ../README.md".to_owned());
    }

    if !sources.lib_rs.contains("#![forbid(unsafe_code)]") {
        return Err("src/lib.rs is missing #![forbid(unsafe_code)]".to_owned());
    }
    if !readme.contains("`#![forbid(unsafe_code)]`") {
        return Err("README.md does not document #![forbid(unsafe_code)]".to_owned());
    }
    for dep in extract_direct_dependencies(sources.cargo_toml) {
        if !readme.contains(&format!("`{dep}`")) {
            return Err(format!(
                "README.md does not list Cargo.toml direct dependency '{dep}'"
            ));
        }
    }
    for network in extract_networks(sources.chainparams_rs) {
        if !readme.contains(&format!("`{network}`")) {
            return Err(format!(
                "README.md does not list supported network '{network}'"
            ));
        }
    }
    for source_path in ["src/sim.rs", "src/grid.rs"] {
        if !manifest_dir.join(source_path).is_file() {
            return Err(format!("missing source file '{source_path}'"));
        }
        if !readme.contains(&format!("`{source_path}`")) {
            return Err(format!("README.md does not mention '{source_path}'"));
        }
    }
    check_readme_status_parity(readme, sources.main_rs, sources.help, sources.rpc_methods)?;
    check_standalone_regtest_parity(readme, reference, sources.help)?;
    check_linux_notices(readme, reference, sources.lib_rs)
}

fn check_linux_notices(readme: &str, reference: &str, lib_rs: &str) -> Result<(), String> {
    if !builds_only_on_linux(lib_rs) {
        return Ok(());
    }
    for (path, markdown, heading) in [
        ("README.md", readme, "Quickstart"),
        ("docs/reference.md", reference, "Build"),
    ] {
        let (before_commands, _) = markdown_section(markdown, heading)
            .split_once("```")
            .ok_or_else(|| format!("{path} '## {heading}' has no commands"))?;
        if !before_commands.contains("Linux") {
            return Err(format!(
                "{path} '## {heading}' does not mention Linux before its first command"
            ));
        }
    }
    Ok(())
}

fn check_fuzz_schedule_parity(
    readme: &str,
    ci_toml: &str,
    garimpo_toml: &str,
) -> Result<(), String> {
    for image in ["elo-fuzz-image", "elo-mutants-image"] {
        check_image_is_published_each_night(ci_toml, garimpo_toml, image).map_err(|error| {
            format!("README.md says that Garimpo publishes '{image}' each night, but {error}")
        })?;
    }
    let (_, bullet) = readme
        .split_once("- **Continuous fuzzing & mutation testing:**")
        .ok_or("README.md has no fuzzing bullet")?;
    let bullet = bullet.split("\n\n").next().unwrap_or("");
    let bullet = bullet.split("\n- ").next().unwrap_or("");
    let bullet: Vec<&str> = bullet.split_ascii_whitespace().collect();
    let bullet = bullet.join(" ");
    let pull_requests = "A pull request that changes how an image is built also builds it.";
    for claim in [
        "Each night, Garimpo builds, tests and publishes `elo-fuzz-image` and `elo-mutants-image` before the runs that use them.",
        pull_requests,
        "The fuzz image build runs the `elo-fuzz` gate, which replays the committed corpora",
    ] {
        if !bullet.contains(claim) {
            return Err(format!("README.md fuzzing bullet is missing '{claim}'"));
        }
    }
    let other_claims = bullet.replacen(pull_requests, "", 1);
    if mentions_pull_request_checks(&other_claims) || other_claims.contains("push") {
        return Err(
            "README.md says that every pull request or push runs the fuzz corpora, but only the nightly build and changes to it do"
                .to_owned(),
        );
    }
    Ok(())
}

fn check_cli_parity(reference: &str, main_rs: &str, help: &str) -> Result<(), String> {
    let synopsis = extract_cli_synopsis(reference)?;
    let positionals = help_positionals(help);
    if !synopsis.ends_with(&format!(" {positionals}")) {
        return Err(format!(
            "docs/reference.md CLI synopsis does not end with the --help positionals {positionals}"
        ));
    }

    let parse_flags = extract_main_parse_flags(main_rs);
    let help_flags = extract_help_flags(help);
    if parse_flags != help_flags {
        return Err(format!(
            "src/main.rs parse() flags {parse_flags:?} differ from elo --help flags {help_flags:?}"
        ));
    }

    let mut reference_flags = extract_long_flags(&synopsis);
    let cli = markdown_section(reference, "CLI");
    let signals = markdown_section(reference, "Signals and exit codes");
    for meta_flag in ["--help", "--version"] {
        if signals.contains(&format!("`{meta_flag}`")) {
            reference_flags.insert(meta_flag.to_owned());
        }
    }

    if reference_flags != parse_flags {
        let missing: Vec<&String> = parse_flags.difference(&reference_flags).collect();
        let extra: Vec<&String> = reference_flags.difference(&parse_flags).collect();
        return Err(format!(
            "docs/reference.md CLI flags drifted from src/main.rs: missing={missing:?}, extra={extra:?}"
        ));
    }

    if !cli.contains("BIP324 v2") {
        return Err(
            "docs/reference.md CLI section does not document BIP324 v2 default transport"
                .to_owned(),
        );
    }
    for flag in ["`--rpc`", "`--rpc-cookie`", "`--rpc-auth`"] {
        if !cli.contains(flag) {
            return Err(format!(
                "docs/reference.md CLI section does not document the rules of {flag}"
            ));
        }
    }
    check_cookie_paths("docs/reference.md CLI section", cli)?;
    check_cookie_paths("elo --help", help)?;
    Ok(())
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

fn extract_reference_config_keys(
    reference: &str,
) -> Result<std::collections::BTreeSet<String>, String> {
    let config = markdown_section(reference, "Configuration");
    let marker = "Supported TOML keys match the";
    let start = config.find(marker).ok_or_else(|| {
        "docs/reference.md Configuration section missing supported TOML keys list".to_owned()
    })?;
    let rest = &config[start + marker.len()..];
    let open = rest.find('(').ok_or_else(|| {
        "docs/reference.md Configuration section missing '(' in supported TOML keys list".to_owned()
    })?;
    let after_open = &rest[open + 1..];
    let close = after_open.find(')').ok_or_else(|| {
        "docs/reference.md Configuration section missing ')' in supported TOML keys list".to_owned()
    })?;
    let keys: std::collections::BTreeSet<String> = backtick_tokens(&after_open[..close])
        .into_iter()
        .map(str::to_owned)
        .collect();
    if keys.is_empty() {
        return Err("no config keys extracted from docs/reference.md".to_owned());
    }
    Ok(keys)
}

const CLI_ONLY_FLAGS: &[&str] = &[
    "--help",
    "--version",
    "--conf",
    "--no-conf",
    "--no-blockfilterindex",
    "--no-txindex",
    "--no-electrumindex",
    "--no-utreexobridge",
    "--no-serve-bspent",
    "--swiftsync",
    "--no-rest",
    "--no-rpc-allowip",
    "--no-rpc-whitelist",
    "--no-rpc-whitelist-default",
    "--no-electrum-limit-exclude",
    "--no-v1",
    "--no-blocksonly",
    "--no-listen",
    "--no-listenonion",
    "--no-externalip",
    "--no-whitelist",
    "--no-whitebind",
    "--embedded-asmap",
    "--no-onlynet",
    "--no-peer",
    "--no-connect",
    "--no-signetchallenge",
    "--no-signetseednode",
];

const CONFIG_ONLY_KEYS: &[&str] = &["includeconf"];

const RESET_SETTINGS: &[&str] = &[
    "no-asmap = false",
    "no-metrics = true",
    "no-rpc = true",
    "no-rpc-cookie = true",
    "no-proxy = true",
    "no-onion = true",
    "no-rpc-auth = true",
    "no-electrum = true",
    "no-electrum-tls = true",
    "no-electrum-ws = true",
    "no-electrum-wss = true",
    "no-electrum-public-host = true",
    "no-zmqpubrawblock = true",
    "no-zmqpubhashblock = true",
    "no-zmqpubrawtx = true",
    "no-zmqpubhashtx = true",
    "no-zmqpubsequence = true",
];

fn check_config_parity(
    reference: &str,
    main_rs: &str,
    config_rs: &str,
    help: &str,
) -> Result<(), String> {
    let code_keys = extract_config_keys(config_rs)?;
    let parse_flags = extract_main_parse_flags(main_rs);
    let allowlist: std::collections::BTreeSet<&str> = CLI_ONLY_FLAGS.iter().copied().collect();
    for flag in &allowlist {
        if !parse_flags.contains(*flag) {
            return Err(format!(
                "CLI_ONLY_FLAGS allowlist entry '{flag}' does not exist in src/main.rs"
            ));
        }
    }
    let mut expected_keys: std::collections::BTreeSet<String> = parse_flags
        .iter()
        .filter(|flag| !allowlist.contains(flag.as_str()))
        .map(|flag| {
            flag.strip_prefix("--")
                .expect("parsed CLI flag starts with --")
                .to_owned()
        })
        .collect();
    for key in CONFIG_ONLY_KEYS {
        if parse_flags.contains(&format!("--{key}")) {
            return Err(format!(
                "CONFIG_ONLY_KEYS allowlist entry '{key}' also exists as a CLI flag in src/main.rs"
            ));
        }
        if !code_keys.contains(*key) {
            return Err(format!(
                "CONFIG_ONLY_KEYS allowlist entry '{key}' does not exist in src/config.rs"
            ));
        }
        expected_keys.insert((*key).to_owned());
    }
    if expected_keys != code_keys {
        let missing: Vec<&String> = expected_keys.difference(&code_keys).collect();
        let extra: Vec<&String> = code_keys.difference(&expected_keys).collect();
        return Err(format!(
            "src/config.rs keys drifted from src/main.rs runtime flags: missing={missing:?}, extra={extra:?}"
        ));
    }
    let help_keys = extract_help_config_keys(help)?;
    if help_keys != code_keys {
        return Err(format!(
            "elo --help config keys {help_keys:?} differ from src/config.rs keys {code_keys:?}"
        ));
    }
    let reference_keys = extract_reference_config_keys(reference)?;
    if reference_keys != code_keys {
        return Err(format!(
            "docs/reference.md config keys {reference_keys:?} differ from src/config.rs keys {code_keys:?}"
        ));
    }
    let configuration = markdown_section(reference, "Configuration");
    for reset in RESET_SETTINGS {
        if !help.contains(reset) {
            return Err(format!("elo --help does not document '{reset}'"));
        }
        if !configuration.contains(&format!("`{reset}`")) {
            return Err(format!(
                "docs/reference.md Configuration section does not document `{reset}`"
            ));
        }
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

fn parse_section_tables(section: &str) -> Vec<Vec<Vec<String>>> {
    assert!(!section.is_empty());
    let mut tables = Vec::new();
    let mut current: Option<(bool, Vec<Vec<String>>)> = None;
    for line in section.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('|') && trimmed.ends_with('|') {
            match &mut current {
                None => {
                    current = Some((false, Vec::new()));
                }
                Some((saw_separator, _)) if !*saw_separator => {
                    *saw_separator = true;
                }
                Some((_, rows)) => {
                    let cells: Vec<String> = trimmed[1..trimmed.len() - 1]
                        .split('|')
                        .map(|cell| cell.trim().to_owned())
                        .collect();
                    assert!(!cells.is_empty());
                    rows.push(cells);
                }
            }
        } else if let Some((saw_separator, rows)) = current.take()
            && saw_separator
        {
            tables.push(rows);
        }
    }
    if let Some((saw_separator, rows)) = current
        && saw_separator
    {
        tables.push(rows);
    }
    tables
}

fn parse_table_rows(section: &str) -> Vec<Vec<String>> {
    parse_section_tables(section)
        .into_iter()
        .next()
        .unwrap_or_default()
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

fn extract_reference_log_fields(cell: &str) -> std::collections::BTreeSet<String> {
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

fn parse_reference_log_table(reference: &str) -> Result<Events, String> {
    let section = markdown_section(reference, "Log");
    let rows = parse_table_rows(section);
    if rows.is_empty() {
        return Err("missing Log table in docs/reference.md".to_owned());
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
        let fields = extract_reference_log_fields(&row[2]);
        if map.insert(event.clone(), (level, fields)).is_some() {
            return Err(format!(
                "duplicate event '{event}' in docs/reference.md Log table"
            ));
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
        if !pattern.starts_with("#[cfg(test)]") {
            arms.push((pattern, expr));
        }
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

fn extract_delimited_clause<'a>(
    text: &'a str,
    start_marker: &str,
    end_marker: &str,
    context: &str,
) -> Result<&'a str, String> {
    assert!(!start_marker.is_empty());
    assert!(!end_marker.is_empty());
    assert!(!context.is_empty());
    let (_, after_start) = text
        .split_once(start_marker)
        .ok_or_else(|| format!("{context} missing '{start_marker}'"))?;
    let (clause, _) = after_start
        .split_once(end_marker)
        .ok_or_else(|| format!("{context} missing '{end_marker}' after '{start_marker}'"))?;
    Ok(clause)
}

fn check_exact_backtick_names(
    clause: &str,
    expected_names: &[&str],
    context: &str,
) -> Result<(), String> {
    assert!(!expected_names.is_empty());
    assert!(!context.is_empty());
    let mut actual = std::collections::BTreeSet::new();
    for token in backtick_tokens(clause) {
        if !actual.insert(token) {
            return Err(format!("{context} lists duplicate name '{token}'"));
        }
    }
    let expected: std::collections::BTreeSet<&str> = expected_names.iter().copied().collect();
    assert_eq!(expected.len(), expected_names.len());
    if actual != expected {
        return Err(format!(
            "{context} drifted from expected names:\nexpected: {expected:#?}\nactual: {actual:#?}"
        ));
    }
    Ok(())
}

fn check_table_row_label_names(
    reference: &str,
    section_name: &str,
    row_key: &str,
    start_marker: &str,
    end_marker: &str,
    expected_names: &[&str],
) -> Result<(), String> {
    assert!(!section_name.is_empty());
    assert!(!row_key.is_empty());
    assert!(!expected_names.is_empty());
    let section = markdown_section(reference, section_name);
    let rows = parse_table_rows(section);
    let row = rows
        .into_iter()
        .find(|row| {
            row.len() == 3
                && backtick_tokens(&row[0])
                    .into_iter()
                    .next()
                    .is_some_and(|name| name == row_key)
        })
        .ok_or_else(|| {
            format!("missing '{row_key}' row in docs/reference.md {section_name} table")
        })?;
    let context = format!("docs/reference.md {section_name} table row '{row_key}'");
    let clause = extract_delimited_clause(&row[2], start_marker, end_marker, &context)?;
    check_exact_backtick_names(clause, expected_names, &context)
}

fn check_log_parity(reference: &str, logging_rs: &str) -> Result<(), String> {
    let expected = parse_logging_rs(logging_rs);
    let actual = parse_reference_log_table(reference)?;
    if actual != expected {
        return Err(format!(
            "docs/reference.md Log table drifted from src/logging.rs:\nexpected: {expected:#?}\nactual: {actual:#?}"
        ));
    }
    let index_names = elo::index::IndexName::ALL.map(elo::index::IndexName::name);
    check_table_row_label_names(reference, "Log", "index", "(`name` is ", ")", &index_names)?;
    Ok(())
}

fn parse_reference_metrics_table(reference: &str) -> Result<Vec<(String, String)>, String> {
    let section = markdown_section(reference, "Metrics");
    let rows = parse_table_rows(section);
    if rows.is_empty() {
        return Err("missing Metrics table in docs/reference.md".to_owned());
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
                "duplicate metric '{name}' in docs/reference.md Metrics table"
            ));
        }
        metrics.push((name, kind));
    }
    Ok(metrics)
}

fn check_metrics_parity(reference: &str, live: &LiveMetrics) -> Result<(), String> {
    assert!(!live.families.is_empty());
    assert!(!live.connected_peer_roles.is_empty());
    assert!(!live.received_message_commands.is_empty());
    let documented = parse_reference_metrics_table(reference)?;
    if documented != live.families {
        return Err(format!(
            "docs/reference.md Metrics table drifted from elo::metrics::Metrics:\nexpected: {:#?}\nactual: {documented:#?}",
            live.families
        ));
    }
    let index_names = elo::index::IndexName::ALL.map(elo::index::IndexName::name);
    check_table_row_label_names(
        reference,
        "Metrics",
        "elo_index_enabled",
        "by `name` (",
        ")",
        &index_names,
    )?;
    let role_names = elo::peer_manager::PeerRole::ALL.map(elo::peer_manager::PeerRole::name);
    let scraped_roles: Vec<&str> = live
        .connected_peer_roles
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(scraped_roles.as_slice(), role_names.as_slice());
    check_table_row_label_names(
        reference,
        "Metrics",
        "elo_peers_connected",
        "by `role` (",
        ")",
        &role_names,
    )?;
    let command_names: Vec<&str> = live
        .received_message_commands
        .iter()
        .map(String::as_str)
        .collect();
    check_table_row_label_names(
        reference,
        "Metrics",
        "elo_peer_received_messages_total",
        "The `command` label is ",
        " for each other command",
        &command_names,
    )?;
    Ok(())
}

fn format_grouped_usize(value: usize) -> String {
    let digits = value.to_string();
    assert!(!digits.is_empty());
    let mut grouped = String::with_capacity(digits.len() + (digits.len() - 1) / 3);
    for (index, ch) in digits.chars().enumerate() {
        let remaining = digits.len() - index;
        if index > 0 && remaining.is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(ch);
    }
    assert!(grouped.len() >= digits.len());
    assert!(!grouped.starts_with(','));
    grouped
}

fn format_exact_kib(bytes: usize) -> String {
    const KIB: usize = 1024;
    assert!(bytes > 0);
    assert!(bytes.is_multiple_of(KIB));
    format!("`{} KiB`", bytes / KIB)
}

fn format_exact_mib(bytes: usize) -> String {
    const MIB: usize = 1024 * 1024;
    assert!(bytes > 0);
    assert!(bytes.is_multiple_of(MIB));
    format!("`{} MiB`", bytes / MIB)
}

fn format_exact_secs(duration: std::time::Duration) -> String {
    assert!(!duration.is_zero());
    assert_eq!(duration.subsec_nanos(), 0);
    format!("`{} s`", duration.as_secs())
}

fn electrum_family_matches(family: &str, method: &str) -> bool {
    assert!(!family.is_empty());
    assert!(!method.is_empty());
    match family.strip_suffix(".*") {
        Some(prefix) => {
            method.starts_with(prefix) && method.as_bytes().get(prefix.len()) == Some(&b'.')
        }
        None => method == family,
    }
}

fn check_electrum_methods_table(rows: &[Vec<String>]) -> Result<(), String> {
    if rows.is_empty() {
        return Err("docs/reference.md Electrum methods table is empty".to_owned());
    }
    for method in elo::electrum::Method::ALL {
        assert_eq!(elo::electrum::Method::parse(method.name()), Some(method));
    }
    let mut documented = std::collections::BTreeSet::new();
    for row in rows {
        if row.len() != 2 {
            return Err(format!(
                "expected 2 columns in Electrum methods table row: {row:?}"
            ));
        }
        let families = backtick_tokens(&row[0]);
        if families.len() != 1 {
            return Err(format!(
                "expected a single backtick family name in Electrum methods row: {row:?}"
            ));
        }
        let family = families[0];
        let methods = backtick_tokens(&row[1]);
        if methods.is_empty() {
            return Err(format!("Electrum methods row '{family}' lists no methods"));
        }
        for method in methods {
            if !electrum_family_matches(family, method) {
                return Err(format!(
                    "Electrum method '{method}' does not belong to family '{family}'"
                ));
            }
            if !documented.insert(method) {
                return Err(format!(
                    "docs/reference.md Electrum methods table lists duplicate method '{method}'"
                ));
            }
        }
    }
    let expected: std::collections::BTreeSet<&str> = elo::electrum::Method::ALL
        .iter()
        .map(|method| method.name())
        .collect();
    assert_eq!(expected.len(), elo::electrum::Method::ALL.len());
    if documented != expected {
        return Err(format!(
            "docs/reference.md Electrum methods table drifted from elo::electrum::Method:\nexpected: {expected:#?}\nactual: {documented:#?}"
        ));
    }
    Ok(())
}

fn check_electrum_limits_table(rows: &[Vec<String>]) -> Result<(), String> {
    let expected = vec![
        (
            "Concurrent connections".to_owned(),
            format!("`{}`", format_grouped_usize(elo::electrum::CONNECTIONS_MAX)),
        ),
        (
            "Subscriptions per connection".to_owned(),
            format!(
                "`{}`",
                format_grouped_usize(elo::electrum::SUBSCRIPTIONS_PER_CONNECTION_MAX)
            ),
        ),
        (
            "Batch requests per JSON-RPC batch".to_owned(),
            format!(
                "`{}`",
                format_grouped_usize(elo::electrum::BATCH_REQUESTS_MAX)
            ),
        ),
        (
            "Checkpoint requests per JSON-RPC batch".to_owned(),
            format!(
                "`{}`",
                format_grouped_usize(elo::electrum::BATCH_CHECKPOINT_REQUESTS_MAX)
            ),
        ),
        (
            "Request line cap".to_owned(),
            format_exact_mib(elo::electrum::REQUEST_LINE_BYTES_MAX),
        ),
        (
            "Response cap".to_owned(),
            format_exact_mib(elo::electrum::RESPONSE_BYTES_MAX),
        ),
        (
            "Headers per `blockchain.block.headers` call".to_owned(),
            format!(
                "`{}`",
                format_grouped_usize(elo::electrum::BLOCK_HEADERS_COUNT_MAX)
            ),
        ),
        (
            "Script hash candidates".to_owned(),
            format!(
                "`{}`",
                format_grouped_usize(elo::electrum::SCRIPT_HASH_CANDIDATES_MAX)
            ),
        ),
        (
            "Unsubscribed idle timeout".to_owned(),
            format_exact_secs(elo::electrum::IDLE_TIMEOUT_UNSUBSCRIBED),
        ),
        (
            "Subscribed idle timeout".to_owned(),
            format_exact_secs(elo::electrum::IDLE_TIMEOUT_SUBSCRIBED),
        ),
        (
            "Write timeout".to_owned(),
            format_exact_secs(elo::electrum::WRITE_TIMEOUT),
        ),
        (
            "TLS handshake timeout".to_owned(),
            format_exact_secs(elo::electrum::TLS_HANDSHAKE_TIMEOUT),
        ),
        (
            "WebSocket handshake timeout".to_owned(),
            format_exact_secs(elo::electrum::WS_HANDSHAKE_TIMEOUT),
        ),
        (
            "WebSocket handshake header cap".to_owned(),
            format_exact_kib(elo::electrum::WS_HANDSHAKE_HEAD_BYTES_MAX),
        ),
    ];
    let mut seen = std::collections::BTreeSet::new();
    let mut actual = Vec::with_capacity(rows.len());
    for row in rows {
        if row.len() != 2 {
            return Err(format!(
                "expected 2 columns in Electrum limits table row: {row:?}"
            ));
        }
        if !seen.insert(row[0].as_str()) {
            return Err(format!(
                "duplicate limit '{}' in docs/reference.md Electrum limits table",
                row[0]
            ));
        }
        actual.push((row[0].clone(), row[1].clone()));
    }
    assert_eq!(seen.len(), actual.len());
    if actual != expected {
        return Err(format!(
            "docs/reference.md Electrum limits table drifted from elo::electrum:\nexpected: {expected:#?}\nactual: {actual:#?}"
        ));
    }
    Ok(())
}

fn check_electrum_parity(reference: &str) -> Result<(), String> {
    assert!(!reference.is_empty());
    let section = markdown_section(reference, "Electrum");
    let protocol_version = format!(
        "protocol versions `{}` through `{}`",
        elo::electrum::PROTOCOL_VERSION_MIN,
        elo::electrum::PROTOCOL_VERSION_MAX,
    );
    let negotiated_version = format!(
        "negotiates protocol `{}` through `{}`",
        elo::electrum::PROTOCOL_VERSION_MIN,
        elo::electrum::PROTOCOL_VERSION_MAX,
    );
    for required in [
        protocol_version.as_str(),
        negotiated_version.as_str(),
        "`--electrum",
        "`--electrumindex`",
        "`--txindex`",
        "`--datadir`",
    ] {
        if !section.contains(required) {
            return Err(format!(
                "docs/reference.md Electrum section missing '{required}'"
            ));
        }
    }
    let tables = parse_section_tables(section);
    if tables.len() != 2 {
        return Err(format!(
            "docs/reference.md Electrum section expected 2 tables, found {}",
            tables.len()
        ));
    }
    check_electrum_methods_table(&tables[0])?;
    check_electrum_limits_table(&tables[1])?;
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct RpcRow {
    category: String,
    synopsis: String,
    summary: String,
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
    with_live_rpc_server(|bound, auth| async move { rpc_rows(bound, &auth).await })
}

fn parse_reference_rpc_table(reference: &str) -> Result<Vec<RpcRow>, String> {
    let section = markdown_section(reference, "RPC");
    let rows = parse_table_rows(section);
    if rows.is_empty() {
        return Err("missing RPC table in docs/reference.md".to_owned());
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
                "duplicate RPC method '{name}' in docs/reference.md RPC table"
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

fn check_rpc_parity(reference: &str, live: &[RpcRow]) -> Result<(), String> {
    let section = markdown_section(reference, "RPC");
    for required in [
        "POST /",
        "__cookie__:<hex>",
        "0600",
        "1 MiB",
        "4,096 requests",
        "30 s",
        "curl ",
        "16 MiB",
    ] {
        if !section.contains(required) {
            return Err(format!(
                "docs/reference.md RPC section missing '{required}'"
            ));
        }
    }
    check_cookie_paths("docs/reference.md RPC section", section)?;
    let documented = parse_reference_rpc_table(reference)?;
    if documented != live {
        return Err(format!(
            "docs/reference.md RPC table drifted from elo::rpc::Server:\nexpected: {live:#?}\nactual: {documented:#?}"
        ));
    }
    let getindexinfo_paragraph = section
        .split("\n\n")
        .find(|paragraph| paragraph.trim_start().starts_with("`getindexinfo`"))
        .ok_or_else(|| {
            "docs/reference.md RPC section missing `getindexinfo` paragraph".to_owned()
        })?;
    let clause = extract_delimited_clause(
        getindexinfo_paragraph,
        "`getindexinfo` accepts ",
        ".",
        "docs/reference.md RPC `getindexinfo` paragraph",
    )?;
    let rpc_index_names = elo::index::RpcIndex::ALL.map(elo::index::RpcIndex::name);
    check_exact_backtick_names(
        clause,
        &rpc_index_names,
        "docs/reference.md RPC `getindexinfo` paragraph",
    )?;
    Ok(())
}

fn extract_usize_const(source: &str, name: &str) -> Result<usize, String> {
    assert!(!source.is_empty());
    assert!(!name.is_empty());
    let marker = format!("const {name}: usize =");
    let start = source
        .find(&marker)
        .ok_or_else(|| format!("missing '{marker}' in source"))?;
    let rest = &source[start + marker.len()..];
    let end = rest
        .find(';')
        .ok_or_else(|| format!("missing ';' after '{marker}'"))?;
    let cleaned = rest[..end].trim().replace('_', "");
    cleaned
        .parse::<usize>()
        .map_err(|error| format!("invalid usize constant '{name}' ('{cleaned}'): {error}"))
}

fn extract_duration_secs_const(source: &str, name: &str) -> Result<u64, String> {
    assert!(!source.is_empty());
    assert!(!name.is_empty());
    let marker = format!("const {name}: std::time::Duration =");
    let start = source
        .find(&marker)
        .ok_or_else(|| format!("missing '{marker}' in source"))?;
    let rest = &source[start + marker.len()..];
    let end = rest
        .find(';')
        .ok_or_else(|| format!("missing ';' after '{marker}'"))?;
    let expr = rest[..end].trim();
    let inner = expr
        .strip_prefix("std::time::Duration::from_secs(")
        .and_then(|s| s.strip_suffix(')'))
        .ok_or_else(|| format!("unexpected Duration expression for '{name}': '{expr}'"))?;
    let cleaned = inner.trim().replace('_', "");
    cleaned
        .parse::<u64>()
        .map_err(|error| format!("invalid seconds constant '{name}' ('{cleaned}'): {error}"))
}

fn check_protocol_p2p_parity(reference: &str, p2p_bounds_rs: &str) -> Result<(), String> {
    assert!(!reference.is_empty());
    assert!(!p2p_bounds_rs.is_empty());
    let section = markdown_section(reference, "Protocol");
    for command in [
        "sendcmpct",
        "cmpctblock",
        "getblocktxn",
        "blocktxn",
        "getcfilters",
        "getcfheaders",
        "getcfcheckpt",
    ] {
        let token = format!("`{command}`");
        if !section.contains(&token) {
            return Err(format!(
                "docs/reference.md Protocol section is missing P2P command '{token}'"
            ));
        }
    }
    let cfilters_max = extract_usize_const(p2p_bounds_rs, "CFILTERS_COUNT_MAX")?;
    let cfheaders_max = extract_usize_const(p2p_bounds_rs, "CFHEADERS_COUNT_MAX")?;
    let cfcheckpt_interval = extract_usize_const(p2p_bounds_rs, "CFCHECKPT_INTERVAL")?;
    assert!(cfilters_max >= 1);
    assert!(cfheaders_max >= 1);
    assert!(cfcheckpt_interval >= 1);
    let filter_paragraph = section
        .split("\n\n")
        .find(|paragraph| {
            paragraph.contains("`getcfilters`")
                && paragraph.contains("`getcfheaders`")
                && paragraph.contains("`getcfcheckpt`")
        })
        .ok_or_else(|| {
            "docs/reference.md Protocol section missing BIP157 filter serving paragraph".to_owned()
        })?;
    let bounds_sentence = filter_paragraph
        .split(". ")
        .find(|sentence| {
            sentence.contains("`getcfilters`")
                && sentence.contains("`getcfheaders`")
                && sentence.contains("`getcfcheckpt`")
                && sentence.contains("at most")
        })
        .ok_or_else(|| {
            "docs/reference.md Protocol BIP157 paragraph missing filter bounds sentence".to_owned()
        })?;
    let (_, after_getcfilters) = bounds_sentence.split_once("`getcfilters`").ok_or_else(|| {
        "docs/reference.md Protocol BIP157 bounds sentence missing '`getcfilters`'".to_owned()
    })?;
    let (cfilters_clause, after_getcfheaders) =
        after_getcfilters
            .split_once("`getcfheaders`")
            .ok_or_else(|| {
                "docs/reference.md Protocol BIP157 bounds sentence missing '`getcfheaders`' after '`getcfilters`'"
                    .to_owned()
            })?;
    let (cfheaders_clause, cfcheckpt_clause) =
        after_getcfheaders
            .split_once("`getcfcheckpt`")
            .ok_or_else(|| {
                "docs/reference.md Protocol BIP157 bounds sentence missing '`getcfcheckpt`' after '`getcfheaders`'"
                    .to_owned()
            })?;
    for (command, bound_name, value, clause) in [
        (
            "`getcfilters`",
            "CFILTERS_COUNT_MAX",
            cfilters_max,
            cfilters_clause,
        ),
        (
            "`getcfheaders`",
            "CFHEADERS_COUNT_MAX",
            cfheaders_max,
            cfheaders_clause,
        ),
        (
            "`getcfcheckpt`",
            "CFCHECKPT_INTERVAL",
            cfcheckpt_interval,
            cfcheckpt_clause,
        ),
    ] {
        let formatted = format_grouped_usize(value);
        if !backtick_tokens(clause).contains(&formatted.as_str()) {
            return Err(format!(
                "docs/reference.md Protocol BIP157 bounds sentence missing {bound_name} value '`{formatted}`' for {command}"
            ));
        }
    }
    Ok(())
}

fn check_tx_relay_parity(reference: &str, tx_relay_rs: &str) -> Result<(), String> {
    assert!(!reference.is_empty());
    assert!(!tx_relay_rs.is_empty());
    let section = markdown_section(reference, "Transaction relay");
    if !contains_phrase_case_insensitive(section, "inbound") {
        return Err(
            "docs/reference.md Transaction relay section does not document inbound peer relay"
                .to_owned(),
        );
    }
    let outbound_secs = extract_duration_secs_const(tx_relay_rs, "OUTBOUND_INV_INTERVAL_MEAN")?;
    let inbound_secs = extract_duration_secs_const(tx_relay_rs, "INBOUND_INV_INTERVAL_MEAN")?;
    let nonpreferred_secs = extract_duration_secs_const(tx_relay_rs, "NONPREFERRED_REQUEST_DELAY")?;
    assert!(outbound_secs >= 1);
    assert!(inbound_secs >= 1);
    assert!(nonpreferred_secs >= 1);

    let outbound_token = format!("{outbound_secs} s");
    let inbound_token = format!("{inbound_secs} s");
    let nonpreferred_token = format!("{nonpreferred_secs} s");

    let delay_paragraph = section
        .split("\n\n")
        .find(|paragraph| contains_phrase_case_insensitive(paragraph, "non-preferred"))
        .ok_or_else(|| {
            "docs/reference.md Transaction relay section does not document non-preferred request delay"
                .to_owned()
        })?;
    if !contains_phrase_case_insensitive(delay_paragraph, &nonpreferred_token) {
        return Err(format!(
            "docs/reference.md Transaction relay non-preferred delay paragraph missing '{nonpreferred_token}'"
        ));
    }

    let trickle_sentence = section
        .split("\n\n")
        .find(|paragraph| paragraph.contains("`feefilter`"))
        .and_then(|paragraph| {
            paragraph
                .split(". ")
                .find(|sentence| sentence.contains("`feefilter`"))
        })
        .ok_or_else(|| {
            "docs/reference.md Transaction relay section missing trickle announcement sentence"
                .to_owned()
        })?;
    let (outbound_clause, inbound_clause) =
        trickle_sentence.split_once(" and ").ok_or_else(|| {
            "docs/reference.md Transaction relay trickle sentence missing outbound/inbound split"
                .to_owned()
        })?;
    if !contains_phrase_case_insensitive(outbound_clause, "outbound") {
        return Err(
            "docs/reference.md Transaction relay trickle sentence missing outbound clause"
                .to_owned(),
        );
    }
    if !contains_phrase_case_insensitive(outbound_clause, &outbound_token) {
        return Err(format!(
            "docs/reference.md Transaction relay outbound trickle clause missing OUTBOUND_INV_INTERVAL_MEAN ('{outbound_token}')"
        ));
    }
    if !contains_phrase_case_insensitive(inbound_clause, "inbound") {
        return Err(
            "docs/reference.md Transaction relay trickle sentence missing inbound clause"
                .to_owned(),
        );
    }
    if !contains_phrase_case_insensitive(inbound_clause, &inbound_token) {
        return Err(format!(
            "docs/reference.md Transaction relay inbound trickle clause missing INBOUND_INV_INTERVAL_MEAN ('{inbound_token}')"
        ));
    }
    Ok(())
}

fn format_setting_error(
    error: &elo::config::SettingError,
    style: elo::config::ErrorStyle,
) -> String {
    struct Formatted<'a>(&'a elo::config::SettingError, elo::config::ErrorStyle);
    impl std::fmt::Display for Formatted<'_> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            self.0.fmt_with(self.1, f)
        }
    }
    let rendered = Formatted(error, style).to_string();
    assert!(!rendered.is_empty());
    rendered
}

fn check_standalone_regtest_parity(
    readme: &str,
    reference: &str,
    help: &str,
) -> Result<(), String> {
    assert!(!readme.is_empty());
    assert!(!reference.is_empty());
    assert!(!help.is_empty());

    let cli_error = format_setting_error(
        &elo::config::SettingError::StandaloneRequiresRpc,
        elo::config::ErrorStyle::Cli,
    );
    for token in ["--rpc", "--listen", "--bind", "--peer", "--connect"] {
        if !cli_error.contains(token) {
            return Err(format!(
                "SettingError::StandaloneRequiresRpc CLI message missing '{token}': {cli_error}"
            ));
        }
    }
    let config_error = format_setting_error(
        &elo::config::SettingError::StandaloneRequiresRpc,
        elo::config::ErrorStyle::Config,
    );
    for token in ["'rpc'", "'listen'", "'bind'", "'peer'", "'connect'"] {
        if !config_error.contains(token) {
            return Err(format!(
                "SettingError::StandaloneRequiresRpc config message missing {token}: {config_error}"
            ));
        }
    }

    let help_arguments = help
        .split_once("\nOptions:\n")
        .map(|(head, _)| head)
        .ok_or_else(|| "elo --help missing Options section".to_owned())?;
    for token in ["--rpc", "--listen", "--bind", "--peer", "--connect"] {
        if !help_arguments.contains(token) {
            return Err(format!(
                "elo --help standalone regtest description missing '{token}'"
            ));
        }
    }

    let (_, help_configuration) = help
        .split_once("\nConfiguration files use TOML")
        .ok_or_else(|| "elo --help missing Configuration files paragraph".to_owned())?;
    let help_config_standalone = help_configuration
        .split(". ")
        .find(|sentence| sentence.contains("on regtest, elo then runs standalone"))
        .ok_or_else(|| {
            "elo --help Configuration paragraph missing standalone regtest sentence".to_owned()
        })?;
    for token in ["rpc", "listen", "bind"] {
        if !contains_phrase_case_insensitive(help_config_standalone, token) {
            return Err(format!(
                "elo --help Configuration standalone regtest sentence missing '{token}'"
            ));
        }
    }

    let cli_section = markdown_section(reference, "CLI");
    let standalone_paragraph = cli_section
        .split("\n\n")
        .find(|paragraph| paragraph.contains("runs standalone"))
        .ok_or_else(|| {
            "docs/reference.md CLI section missing standalone regtest paragraph".to_owned()
        })?;
    for token in [
        "`--rpc`",
        "`--listen`",
        "`--bind`",
        "`rpc`",
        "`listen`",
        "`bind`",
        "`--peer`",
        "`--connect`",
    ] {
        if !standalone_paragraph.contains(token) {
            return Err(format!(
                "docs/reference.md standalone regtest paragraph missing '{token}'"
            ));
        }
    }

    let config_section = markdown_section(reference, "Configuration");
    let config_standalone_sentence = config_section
        .split(". ")
        .find(|sentence| sentence.contains("standalone mode on regtest"))
        .ok_or_else(|| {
            "docs/reference.md Configuration section missing standalone regtest sentence".to_owned()
        })?;
    for token in ["`rpc`", "`listen`", "`bind`"] {
        if !config_standalone_sentence.contains(token) {
            return Err(format!(
                "docs/reference.md Configuration standalone regtest sentence missing '{token}'"
            ));
        }
    }

    let status = extract_readme_status_callout(readme)?;
    let standalone_sentence = status
        .built
        .split(". ")
        .find(|sentence| {
            contains_phrase_case_insensitive(sentence, "standalone")
                && contains_phrase_case_insensitive(sentence, "regtest")
        })
        .ok_or_else(|| "README.md status callout missing standalone regtest sentence".to_owned())?;
    for token in ["`--rpc`", "`--listen`", "`--bind`"] {
        if !standalone_sentence.contains(token) {
            return Err(format!(
                "README.md standalone regtest status sentence missing '{token}'"
            ));
        }
    }
    Ok(())
}

#[test]
fn readme_links_and_claims_match_repo() {
    let readme = manifest_file("README.md");
    let reference = manifest_file("docs/reference.md");
    let cargo_toml = manifest_file("Cargo.toml");
    let lib_rs = manifest_file("src/lib.rs");
    let chainparams_rs = manifest_file("src/chainparams.rs");
    let main_rs = manifest_file("src/main.rs");
    let help = run_help();
    let rpc_methods = scrape_live_rpc_method_names();
    let sources = ReadmeSources {
        cargo_toml: &cargo_toml,
        lib_rs: &lib_rs,
        chainparams_rs: &chainparams_rs,
        main_rs: &main_rs,
        help: &help,
        rpc_methods: &rpc_methods,
    };
    check_readme_parity(&readme, &reference, &sources).unwrap();
}

#[test]
fn linux_notice_checks_detect_drift() {
    let readme = manifest_file("README.md");
    let reference = manifest_file("docs/reference.md");
    let lib_rs = manifest_file("src/lib.rs");
    assert!(builds_only_on_linux(&lib_rs));
    check_linux_notices(&readme, &reference, &lib_rs).unwrap();

    let silent_readme = readme.replace("Linux", "a computer");
    assert!(check_linux_notices(&silent_readme, &reference, &lib_rs).is_err());
    let silent_reference = reference.replace("Linux", "a computer");
    assert!(check_linux_notices(&readme, &silent_reference, &lib_rs).is_err());

    let late_notice =
        silent_reference.replacen("\n## Image\n", "\nThis needs Linux.\n\n## Image\n", 1);
    assert_ne!(late_notice, silent_reference);
    assert!(check_linux_notices(&readme, &late_notice, &lib_rs).is_err());

    let portable = lib_rs.replacen("target_os = \"linux\"", "unix", 1);
    assert_ne!(portable, lib_rs);
    check_linux_notices(&silent_readme, &silent_reference, &portable).unwrap();
}

#[test]
fn readme_fuzz_schedule_matches_ci() {
    let readme = manifest_file("README.md");
    let ci_toml = manifest_file("ci.toml");
    let garimpo_toml = manifest_file("garimpo.toml");
    check_fuzz_schedule_parity(&readme, &ci_toml, &garimpo_toml).unwrap();
}

#[test]
fn fuzz_schedule_checks_detect_drift() {
    let readme = manifest_file("README.md");
    let ci_toml = manifest_file("ci.toml");
    let garimpo_toml = manifest_file("garimpo.toml");
    for (from, to) in [
        ("Each night, Garimpo builds", "Every push to `main` builds"),
        ("builds, tests and publishes", "builds"),
        ("and `elo-mutants-image`", ""),
        (
            "A pull request that changes",
            "A pull request that never changes",
        ),
        (
            "The nightly runs use",
            "Every push to `main` replays them too. The nightly runs use",
        ),
        (
            "The nightly runs use",
            "Every PR replays them too. The nightly runs use",
        ),
        (
            "The nightly runs use",
            "Pull requests and the nightly runs use",
        ),
        (
            "The nightly runs use",
            "`nix flake check` and the nightly runs use",
        ),
        (
            "gate, which replays the committed",
            "gate, which builds the committed",
        ),
    ] {
        let stale = mutated(&readme, from, to);
        let error = check_fuzz_schedule_parity(&stale, &ci_toml, &garimpo_toml).unwrap_err();
        assert!(error.contains("README.md"), "{to}: {error}");
    }

    let fuzz_step = "[[steps]]\nname = \"elo-fuzz-image\"";
    let fuzz = format!("{fuzz_step}\nneeds = [\"elo-test\"]\nwhen.event = [\"pull_request\"");
    let mutants = "[[steps]]\nname = \"elo-mutants-image\"\nwhen.event = [\"pull_request\"";
    let pull_request_gate = "[[steps]]\nname = \"fuzz\"\nwhen.event = [\"pull_request\"]\ncommand = [\"nix\", \"build\", \".#elo-fuzz\"]\n";
    for (from, to) in [
        (fuzz.as_str(), format!("{fuzz}, \"push\"")),
        (mutants, format!("{mutants}, \"push\"")),
        (mutants, mutants.replace("\"pull_request\"", "\"push\"")),
        (
            "when.paths = [",
            "when.branch = [\"main\"]\nwhen.paths = [".to_owned(),
        ),
        ("  \"ci/files.nix\",\n", String::new()),
        ("  \"ci/fuzz.nix\",\n", String::new()),
        ("  \"ci/mutants.nix\",\n", String::new()),
        (".#elo-fuzz-image.check", ".#elo-image".to_owned()),
        (".#elo-fuzz-image.publish", ".#elo-image".to_owned()),
        (".#elo-mutants-image.publish", ".#elo-image".to_owned()),
        (
            "when.event = [\"schedule\", \"workflow_dispatch\"]",
            "when.event = [\"push\"]".to_owned(),
        ),
        (
            "when.event = [\"schedule\", \"workflow_dispatch\"]",
            "when.event = [\"workflow_dispatch\"]".to_owned(),
        ),
        (
            "\nwhen.event = [\"schedule\", \"workflow_dispatch\"]\nwhen.branch = [\"main\"]",
            "\nwhen.event = [\"schedule\", \"workflow_dispatch\"]".to_owned(),
        ),
        ("  \"ci/batch.nix\",\n", String::new()),
        ("  \"ci/smoke-batch-image.sh\",\n", String::new()),
        (fuzz_step, format!("{pull_request_gate}\n{fuzz_step}")),
    ] {
        let stale = mutated(&ci_toml, from, &to);
        let error = check_fuzz_schedule_parity(&readme, &stale, &garimpo_toml).unwrap_err();
        assert!(
            error.contains("README.md") && error.contains("ci.toml"),
            "{to}: {error}"
        );
    }

    for (from, to) in [
        ("[[triggers.schedules]]", "[[triggers.disabled]]"),
        ("cron = \"0 22 * * *\"", "cron = \"0 22 * * 1\""),
        ("cron = \"0 22 * * *\"", "cron = \"0 * * * *\""),
    ] {
        let stale = mutated(&garimpo_toml, from, to);
        let error = check_fuzz_schedule_parity(&readme, &ci_toml, &stale).unwrap_err();
        assert!(
            error.contains("README.md") && error.contains("garimpo.toml"),
            "{to}: {error}"
        );
    }
}

#[test]
fn reference_cli_matches_main() {
    let reference = manifest_file("docs/reference.md");
    let main_rs = manifest_file("src/main.rs");
    let help = run_help();
    check_cli_parity(&reference, &main_rs, &help).unwrap();
}

#[test]
fn reference_config_keys_match_config() {
    let reference = manifest_file("docs/reference.md");
    let main_rs = manifest_file("src/main.rs");
    let config_rs = manifest_file("src/config.rs");
    let help = run_help();
    check_config_parity(&reference, &main_rs, &config_rs, &help).unwrap();
}

#[test]
fn reference_log_table_matches_logging() {
    let reference = manifest_file("docs/reference.md");
    let logging_rs = manifest_file("src/logging.rs");
    check_log_parity(&reference, &logging_rs).unwrap();
}

#[test]
fn reference_metrics_table_matches_metrics() {
    let reference = manifest_file("docs/reference.md");
    let live = scrape_live_metrics();
    check_metrics_parity(&reference, &live).unwrap();
}

#[test]
fn reference_electrum_limits_match_electrum() {
    let reference = manifest_file("docs/reference.md");
    check_electrum_parity(&reference).unwrap();
}

#[test]
fn reference_rpc_table_matches_rpc() {
    let reference = manifest_file("docs/reference.md");
    let live = scrape_live_rpc_methods();
    check_rpc_parity(&reference, &live).unwrap();
}

#[test]
fn reference_protocol_p2p_matches_bounds() {
    let reference = manifest_file("docs/reference.md");
    let p2p_bounds_rs = manifest_file("src/p2p_bounds.rs");
    check_protocol_p2p_parity(&reference, &p2p_bounds_rs).unwrap();
}

#[test]
fn reference_tx_relay_matches_tx_relay() {
    let reference = manifest_file("docs/reference.md");
    let tx_relay_rs = manifest_file("src/tx_relay.rs");
    check_tx_relay_parity(&reference, &tx_relay_rs).unwrap();
}

#[test]
fn standalone_regtest_docs_and_errors_include_listen_and_bind() {
    let readme = manifest_file("README.md");
    let reference = manifest_file("docs/reference.md");
    let help = run_help();
    check_standalone_regtest_parity(&readme, &reference, &help).unwrap();
}

#[test]
fn p2p_and_standalone_drift_checks_detect_staleness() {
    let readme = manifest_file("README.md");
    let reference = manifest_file("docs/reference.md");
    let p2p_bounds_rs = manifest_file("src/p2p_bounds.rs");
    let tx_relay_rs = manifest_file("src/tx_relay.rs");
    let help = run_help();

    for (from, to, expected_error) in [
        ("`sendcmpct`", "`other`", "`sendcmpct`"),
        ("`cmpctblock`", "`other`", "`cmpctblock`"),
        ("`getblocktxn`", "`other`", "`getblocktxn`"),
        ("`blocktxn`", "`other`", "`blocktxn`"),
        ("`getcfilters`", "`other`", "`getcfilters`"),
        ("`getcfheaders`", "`other`", "`getcfheaders`"),
        ("`getcfcheckpt`", "`other`", "`getcfcheckpt`"),
        (
            "at\nmost `1,000` filters",
            "at\nmost `500` filters",
            "CFILTERS_COUNT_MAX",
        ),
        (
            "at\nmost `1,000` filters",
            "at\nmost `11,000` filters",
            "CFILTERS_COUNT_MAX",
        ),
        (
            "at most `2,000` filter headers",
            "at most `500` filter headers",
            "CFHEADERS_COUNT_MAX",
        ),
        (
            "at most `2,000` filter headers",
            "at most `12,000` filter headers",
            "CFHEADERS_COUNT_MAX",
        ),
        (
            "every `1,000` blocks",
            "every `500` blocks",
            "CFCHECKPT_INTERVAL",
        ),
        (
            "every `1,000` blocks",
            "every `11,000` blocks",
            "CFCHECKPT_INTERVAL",
        ),
    ] {
        let stale = reference.replace(from, to);
        assert_ne!(stale, reference, "{from} -> {to}");
        let error = check_protocol_p2p_parity(&stale, &p2p_bounds_rs).unwrap_err();
        assert!(
            error.contains(expected_error),
            "{from} -> {to}: expected '{expected_error}' in '{error}'"
        );
    }

    for (from, to) in [
        (
            "pub(crate) const CFILTERS_COUNT_MAX: usize = 1_000;",
            "pub(crate) const CFILTERS_COUNT_MAX: usize = 500;",
        ),
        (
            "pub(crate) const CFHEADERS_COUNT_MAX: usize = 2_000;",
            "pub(crate) const CFHEADERS_COUNT_MAX: usize = 500;",
        ),
        (
            "pub(crate) const CFCHECKPT_INTERVAL: usize = 1_000;",
            "pub(crate) const CFCHECKPT_INTERVAL: usize = 500;",
        ),
    ] {
        let stale = mutated(&p2p_bounds_rs, from, to);
        assert!(
            check_protocol_p2p_parity(&reference, &stale).is_err(),
            "{from} -> {to}"
        );
    }

    for (from, to) in [
        ("2 s non-preferred", "9 s non-preferred"),
        ("2 s non-preferred", "12 s non-preferred"),
        ("non-preferred request delay", "custom request delay"),
        ("2 s on average", "9 s on average"),
        ("2 s on average", "12 s on average"),
        ("5 s on average", "9 s on average"),
        ("5 s on average", "15 s on average"),
        (
            "2 s on average per outbound or manual peer and 5 s on average",
            "5 s on average per outbound or manual peer and 2 s on average",
        ),
        ("across inbound peers", "across manual peers"),
    ] {
        let stale = mutated(&reference, from, to);
        assert!(
            check_tx_relay_parity(&stale, &tx_relay_rs).is_err(),
            "{from} -> {to}"
        );
    }

    for (from, to) in [
        (
            "const OUTBOUND_INV_INTERVAL_MEAN: std::time::Duration = std::time::Duration::from_secs(2);",
            "const OUTBOUND_INV_INTERVAL_MEAN: std::time::Duration = std::time::Duration::from_secs(9);",
        ),
        (
            "const INBOUND_INV_INTERVAL_MEAN: std::time::Duration = std::time::Duration::from_secs(5);",
            "const INBOUND_INV_INTERVAL_MEAN: std::time::Duration = std::time::Duration::from_secs(9);",
        ),
        (
            "const NONPREFERRED_REQUEST_DELAY: std::time::Duration = std::time::Duration::from_secs(2);",
            "const NONPREFERRED_REQUEST_DELAY: std::time::Duration = std::time::Duration::from_secs(9);",
        ),
    ] {
        let stale = mutated(&tx_relay_rs, from, to);
        assert!(
            check_tx_relay_parity(&reference, &stale).is_err(),
            "{from} -> {to}"
        );
    }

    for (from, to, expected_error) in [
        (
            "or --listen\n      or --bind",
            "or --other\n      or --bind",
            "'--listen'",
        ),
        (
            "or --listen\n      or --bind",
            "or --listen\n      or --other",
            "'--bind'",
        ),
        (
            "requires rpc, listen, bind, or whitebind.",
            "requires rpc, other, bind, or whitebind.",
            "'listen'",
        ),
        (
            "requires rpc, listen, bind, or whitebind.",
            "requires rpc, listen, other, or whitebind.",
            "'bind'",
        ),
    ] {
        let stale_help = mutated(&help, from, to);
        let error = check_standalone_regtest_parity(&readme, &reference, &stale_help).unwrap_err();
        assert!(
            error.contains(expected_error),
            "{from} -> {to}: expected {expected_error} in '{error}'"
        );
    }

    for (from, to, expected_error) in [
        ("`--listen`/`--bind`", "`--other`/`--bind`", "`--listen`"),
        ("`--listen`/`--bind`", "`--listen`/`--other`", "`--bind`"),
        ("`listen`, or `bind`", "`other`, or `bind`", "`listen`"),
        ("`listen`, or `bind`", "`listen`, or `other`", "`bind`"),
        (
            "standalone mode on regtest (which requires `rpc`, `listen`, or `bind`).",
            "standalone mode on regtest (which requires `rpc`, `other`, or `bind`).",
            "Configuration standalone regtest sentence missing '`listen`'",
        ),
        (
            "standalone mode on regtest (which requires `rpc`, `listen`, or `bind`).",
            "standalone mode on regtest (which requires `rpc`, `listen`, or `other`).",
            "Configuration standalone regtest sentence missing '`bind`'",
        ),
    ] {
        let stale_reference = mutated(&reference, from, to);
        let error = check_standalone_regtest_parity(&readme, &stale_reference, &help).unwrap_err();
        assert!(
            error.contains(expected_error),
            "{from} -> {to}: expected '{expected_error}' in '{error}'"
        );
    }

    for (from, to, expected_error) in [
        (
            "requires `--rpc` or `--listen`/`--bind`",
            "requires `--rpc` or `--other`/`--bind`",
            "`--listen`",
        ),
        (
            "requires `--rpc` or `--listen`/`--bind`",
            "requires `--rpc` or `--listen`/`--other`",
            "`--bind`",
        ),
    ] {
        let stale_readme = mutated(&readme, from, to);
        let error = check_standalone_regtest_parity(&stale_readme, &reference, &help).unwrap_err();
        assert!(
            error.contains(expected_error),
            "{from} -> {to}: expected '{expected_error}' in '{error}'"
        );
    }
}

#[test]
fn drift_checks_detect_removed_interfaces() {
    let readme = manifest_file("README.md");
    let reference = manifest_file("docs/reference.md");
    let cargo_toml = manifest_file("Cargo.toml");
    let lib_rs = manifest_file("src/lib.rs");
    let chainparams_rs = manifest_file("src/chainparams.rs");
    let main_rs = manifest_file("src/main.rs");
    let config_rs = manifest_file("src/config.rs");
    let logging_rs = manifest_file("src/logging.rs");
    let help = run_help();
    let live = scrape_live_metrics();
    let live_rpc = scrape_live_rpc_methods();
    let rpc_methods: std::collections::BTreeSet<String> = live_rpc
        .iter()
        .map(|row| {
            row.synopsis
                .split_whitespace()
                .next()
                .expect("RPC method name")
                .to_owned()
        })
        .collect();

    let sources = ReadmeSources {
        cargo_toml: &cargo_toml,
        lib_rs: &lib_rs,
        chainparams_rs: &chainparams_rs,
        main_rs: &main_rs,
        help: &help,
        rpc_methods: &rpc_methods,
    };

    let broken_anchor = readme.replacen("(docs/reference.md#log)", "(docs/reference.md#logs)", 1);
    assert_ne!(broken_anchor, readme);
    assert!(check_readme_parity(&broken_anchor, &reference, &sources).is_err());

    let missing_section_link = readme.replacen(
        "- [Reproducibility](docs/reference.md#reproducibility)",
        "",
        1,
    );
    assert_ne!(missing_section_link, readme);
    assert!(check_readme_parity(&missing_section_link, &reference, &sources).is_err());

    let broken_backlink = reference.replacen("[elo](../README.md)", "[elo](../MISSING.md)", 1);
    assert_ne!(broken_backlink, reference);
    assert!(check_readme_parity(&readme, &broken_backlink, &sources).is_err());

    let duplicate_heading = format!("{reference}\n## Log\n");
    assert!(check_readme_parity(&readme, &duplicate_heading, &sources).is_err());

    let missing_dep = readme.replacen("`tokio`", "`runtime`", 1);
    assert_ne!(missing_dep, readme);
    assert!(check_readme_parity(&missing_dep, &reference, &sources).is_err());

    let missing_network = readme.replacen("`signet`", "`testnet`", 1);
    assert_ne!(missing_network, readme);
    assert!(check_readme_parity(&missing_network, &reference, &sources).is_err());

    for (from, to) in [
        ("> **Status:**", "> **Note:**"),
        ("pruning and AssumeUTXO snapshots", "archival storage"),
        ("accepts inbound P2P connections", "dials outbound peers"),
        ("serves mining block templates", "serves headers"),
        ("Electrum 1.4, ZMQ", "custom protocol"),
        ("Wallet support is", "Inbound P2P and wallet support are"),
        ("Wallet support is", "Incoming peers and wallet support are"),
        (
            "Wallet support is",
            "Block templates and wallet support are",
        ),
        ("Wallet support is", "Electrum and wallet support are"),
        ("Wallet support is", "ZMQ and wallet support are"),
        ("Wallet support is", "Pruning and wallet support are"),
        ("Wallet support is", "AssumeUTXO and wallet support are"),
        (
            "Wallet support is\n> not built yet.",
            "Inbound P2P is\n> not yet built.",
        ),
        ("Wallet support is\n> not built yet.", "No inbound P2P yet."),
        ("`--listen`", "`--other`"),
        ("`--bind`", "`--other`"),
        ("`--port`", "`--other`"),
        ("`--maxconnections`", "`--other`"),
        ("`--electrumindex`", "`--other`"),
        ("`--electrum`", "`--other`"),
        ("`--zmqpub*`", "`--other`"),
        ("`loadtxoutset`", "`other`"),
        ("`dumptxoutset`", "`other`"),
        ("`getblocktemplate`", "`other`"),
        ("BIP152", "BIP000"),
        ("BIP157", "BIP000"),
    ] {
        let stale = mutated(&readme, from, to);
        assert!(
            check_readme_parity(&stale, &reference, &sources).is_err(),
            "{to}"
        );
    }

    let duplicate_status = format!("{readme}\n> **Status:** Duplicate status.\n");
    assert!(check_readme_parity(&duplicate_status, &reference, &sources).is_err());

    for flag in [
        "--listen",
        "--bind",
        "--port",
        "--maxconnections",
        "--prune",
        "--rpc",
        "--electrum",
        "--electrumindex",
        "--zmqpubrawblock",
        "--zmqpubhashblock",
        "--zmqpubrawtx",
        "--zmqpubhashtx",
        "--zmqpubsequence",
    ] {
        let unlisted = replace_help_option_flag(&help, flag);
        let stale_sources = ReadmeSources {
            help: &unlisted,
            ..sources
        };
        assert!(
            check_readme_parity(&readme, &reference, &stale_sources).is_err(),
            "{flag}"
        );
    }

    for rpc in ["getblocktemplate", "loadtxoutset", "dumptxoutset"] {
        let mut missing_rpc = rpc_methods.clone();
        assert!(missing_rpc.remove(rpc));
        let stale_sources = ReadmeSources {
            rpc_methods: &missing_rpc,
            ..sources
        };
        assert!(
            check_readme_parity(&readme, &reference, &stale_sources).is_err(),
            "{rpc}"
        );
    }

    let missing_flag = reference.replacen("[--v1 | --no-v1] ", "", 1);
    assert_ne!(missing_flag, reference);
    assert!(check_cli_parity(&missing_flag, &main_rs, &help).is_err());

    let missing_config_key = reference.replacen(", and\n`connect`", "", 1);
    assert_ne!(missing_config_key, reference);
    assert!(check_config_parity(&missing_config_key, &main_rs, &config_rs, &help).is_err());

    let missing_help_config_key = help.replacen(", connect", "", 1);
    assert_ne!(missing_help_config_key, help);
    assert!(
        check_config_parity(&reference, &main_rs, &config_rs, &missing_help_config_key).is_err()
    );

    let omitted_from_config_rs = config_rs.replacen(
        "        \"onlynet\" => set_onlynet(section, value, line),\n",
        "",
        1,
    );
    assert_ne!(omitted_from_config_rs, config_rs);
    assert!(check_config_parity(&reference, &main_rs, &omitted_from_config_rs, &help).is_err());

    for reset in RESET_SETTINGS {
        let (key, _) = reset.split_once(" = ").unwrap();
        let missing_help_reset = help.replace(reset, key);
        assert_ne!(missing_help_reset, help);
        assert!(
            check_config_parity(&reference, &main_rs, &config_rs, &missing_help_reset).is_err()
        );
        let missing_reference_reset = reference.replace(reset, key);
        assert_ne!(missing_reference_reset, reference);
        assert!(
            check_config_parity(&missing_reference_reset, &main_rs, &config_rs, &help).is_err()
        );
    }

    let missing_cookie_rule = reference.replacen("`<datadir>/.cookie`", "`<datadir>/cookie`", 1);
    assert_ne!(missing_cookie_rule, reference);
    assert!(check_cli_parity(&missing_cookie_rule, &main_rs, &help).is_err());

    let swapped = help.replace("on mainnet", "on signet");
    assert_ne!(swapped, help);
    assert!(check_cli_parity(&reference, &main_rs, &swapped).is_err());

    let missing_event = reference.replacen(
        "| `rpc` | `info` | `address` `allowip` `allowip_count` `whitelist_rules` `default_allow`: elo serves JSON-RPC there (`allowip` is `loopback` or `remote`, `allowip_count` is the allowlist entry count, `whitelist_rules` is the per-user whitelist count, and `default_allow` is whether unlisted users can call all methods). With an RPC cookie file, also `cookie`, its path. With `--rest`, also `rest=true` |\n",
        "",
        1,
    );
    assert_ne!(missing_event, reference);
    assert!(check_log_parity(&missing_event, &logging_rs).is_err());

    let test_only_event = reference.replacen(
        "| `peer_cache` | `warn` |",
        "| `proof_failed` | `warn` | `peer` `height` `hash` `reason`: a peer failed a utreexo proof request for that block |\n| `peer_cache` | `warn` |",
        1,
    );
    assert_ne!(test_only_event, reference);
    assert!(check_log_parity(&test_only_event, &logging_rs).is_err());

    let missing_field = reference.replacen(", also `session_id`", "", 1);
    assert_ne!(missing_field, reference);
    assert!(check_log_parity(&missing_field, &logging_rs).is_err());

    let missing_metric = reference.replacen(
        "| `elo_blocks_in_flight` | gauge | The requested blocks currently in flight from the peer |\n",
        "",
        1,
    );
    assert_ne!(missing_metric, reference);
    assert!(check_metrics_parity(&missing_metric, &live).is_err());

    let wrong_summary = reference.replacen("Returns a connected block", "Returns a header", 1);
    assert_ne!(wrong_summary, reference);
    assert!(check_rpc_parity(&wrong_summary, &live_rpc).is_err());

    let missing_rpc = reference.replacen(
        "| `Blockchain` | `getblock \"blockhash\" ( verbosity )` | Returns a connected block as hex (verbosity 0) or a JSON object with the transaction ids (verbosity 1), the transactions and their fees (verbosity 2), or also the outputs that they spend (verbosity 3). Blocks other than genesis require --datadir. |\n",
        "",
        1,
    );
    assert_ne!(missing_rpc, reference);
    assert!(check_rpc_parity(&missing_rpc, &live_rpc).is_err());

    let index_log_row = reference
        .lines()
        .find(|line| line.starts_with("| `index` |"))
        .expect("missing index log row in docs/reference.md");
    for index in elo::index::IndexName::ALL {
        let token = format!("`{}`", index.name());
        let mutated_row = index_log_row.replacen(&token, "`omitted`", 1);
        assert_ne!(mutated_row, index_log_row);
        let mutated = reference.replacen(index_log_row, &mutated_row, 1);
        assert_ne!(mutated, reference);
        assert!(check_log_parity(&mutated, &logging_rs).is_err());
    }
    for replacement in ["`electrum`, `stale`", "`electrum`, `electrum`"] {
        let mutated_row = index_log_row.replacen("`electrum`", replacement, 1);
        assert_ne!(mutated_row, index_log_row);
        let mutated = reference.replacen(index_log_row, &mutated_row, 1);
        assert_ne!(mutated, reference);
        assert!(check_log_parity(&mutated, &logging_rs).is_err());
    }

    let index_metric_row = reference
        .lines()
        .find(|line| line.starts_with("| `elo_index_enabled` |"))
        .expect("missing elo_index_enabled metric row in docs/reference.md");
    for index in elo::index::IndexName::ALL {
        let token = format!("`{}`", index.name());
        let mutated_row = index_metric_row.replacen(&token, "`omitted`", 1);
        assert_ne!(mutated_row, index_metric_row);
        let mutated = reference.replacen(index_metric_row, &mutated_row, 1);
        assert_ne!(mutated, reference);
        assert!(check_metrics_parity(&mutated, &live).is_err());
    }
    for replacement in ["`electrum`, `stale`", "`electrum`, `electrum`"] {
        let mutated_row = index_metric_row.replacen("`electrum`", replacement, 1);
        assert_ne!(mutated_row, index_metric_row);
        let mutated = reference.replacen(index_metric_row, &mutated_row, 1);
        assert_ne!(mutated, reference);
        assert!(check_metrics_parity(&mutated, &live).is_err());
    }

    let getindexinfo_paragraph = markdown_section(&reference, "RPC")
        .split("\n\n")
        .find(|paragraph| paragraph.trim_start().starts_with("`getindexinfo`"))
        .expect("missing getindexinfo paragraph in docs/reference.md");
    for index in elo::index::RpcIndex::ALL {
        let token = format!("`{}`", index.name());
        let mutated_paragraph = getindexinfo_paragraph.replacen(&token, "`omitted`", 1);
        assert_ne!(mutated_paragraph, getindexinfo_paragraph);
        let mutated = reference.replacen(getindexinfo_paragraph, &mutated_paragraph, 1);
        assert_ne!(mutated, reference);
        assert!(check_rpc_parity(&mutated, &live_rpc).is_err());
    }
    for replacement in [
        "`electrumindex`, `stale`",
        "`electrumindex`, `electrumindex`",
    ] {
        let mutated_paragraph = getindexinfo_paragraph.replacen("`electrumindex`", replacement, 1);
        assert_ne!(mutated_paragraph, getindexinfo_paragraph);
        let mutated = reference.replacen(getindexinfo_paragraph, &mutated_paragraph, 1);
        assert_ne!(mutated, reference);
        assert!(check_rpc_parity(&mutated, &live_rpc).is_err());
    }

    let peers_metric_row = reference
        .lines()
        .find(|line| line.starts_with("| `elo_peers_connected` |"))
        .expect("missing elo_peers_connected metric row in docs/reference.md");
    for role in elo::peer_manager::PeerRole::ALL {
        let token = format!("`{}`", role.name());
        let mutated_row = peers_metric_row.replacen(&token, "`omitted`", 1);
        assert_ne!(mutated_row, peers_metric_row);
        let mutated = reference.replacen(peers_metric_row, &mutated_row, 1);
        assert_ne!(mutated, reference);
        assert!(check_metrics_parity(&mutated, &live).is_err());
    }
    for replacement in ["`inbound`, `stale`", "`inbound`, `inbound`"] {
        let mutated_row = peers_metric_row.replacen("`inbound`", replacement, 1);
        assert_ne!(mutated_row, peers_metric_row);
        let mutated = reference.replacen(peers_metric_row, &mutated_row, 1);
        assert_ne!(mutated, reference);
        assert!(check_metrics_parity(&mutated, &live).is_err());
    }

    let messages_metric_row = reference
        .lines()
        .find(|line| line.starts_with("| `elo_peer_received_messages_total` |"))
        .expect("missing elo_peer_received_messages_total metric row in docs/reference.md");
    for command in ["sendcmpct", "cmpctblock", "getblocktxn", "blocktxn"] {
        let token = format!("`{command}`");
        let mutated_row = messages_metric_row.replacen(&token, "`omitted`", 1);
        assert_ne!(mutated_row, messages_metric_row);
        let mutated = reference.replacen(messages_metric_row, &mutated_row, 1);
        assert_ne!(mutated, reference);
        assert!(check_metrics_parity(&mutated, &live).is_err());
    }
    for replacement in ["`blocktxn`, `stale`", "`blocktxn`, `blocktxn`"] {
        let mutated_row = messages_metric_row.replacen("`blocktxn`", replacement, 1);
        assert_ne!(mutated_row, messages_metric_row);
        let mutated = reference.replacen(messages_metric_row, &mutated_row, 1);
        assert_ne!(mutated, reference);
        assert!(check_metrics_parity(&mutated, &live).is_err());
    }

    for (from, to) in [
        (
            "protocol versions `1.4` through `1.7`",
            "protocol versions `1.4` through `1.6`",
        ),
        (
            "negotiates protocol `1.4` through `1.7`",
            "negotiates protocol `1.4` through `1.6`",
        ),
        (", `server.features`", ""),
        ("`server.features`", "`server.features`, `server.stale`"),
        ("`server.features`", "`server.features`, `server.features`"),
        (
            "| `server.*` | `server.version`, `server.banner`, `server.donation_address`, `server.peers.subscribe`, `server.ping`, `server.features` |\n| `blockchain.*` | `blockchain.headers.subscribe`, `blockchain.block.header`, `blockchain.block.headers`, `blockchain.scripthash.get_first_use`, `blockchain.scripthash.get_history`, `blockchain.scripthash.get_status`, `blockchain.scripthash.get_balance`, `blockchain.scripthash.listunspent`, `blockchain.scripthash.get_mempool`, `blockchain.scripthash.subscribe`, `blockchain.scripthash.unsubscribe`, `blockchain.scriptpubkey.get_history`, `blockchain.scriptpubkey.get_balance`, `blockchain.scriptpubkey.listunspent`, `blockchain.scriptpubkey.get_mempool`, `blockchain.scriptpubkey.subscribe`, `blockchain.scriptpubkey.unsubscribe`, `blockchain.outpoint.get_status`, `blockchain.outpoint.subscribe`, `blockchain.outpoint.unsubscribe`, `blockchain.transaction.get`, `blockchain.transaction.get_confirmed_blockhash`, `blockchain.transaction.get_height`, `blockchain.transaction.get_merkle`, `blockchain.transaction.id_from_pos`, `blockchain.transaction.subscribe`, `blockchain.transaction.unsubscribe`, `blockchain.transaction.broadcast`, `blockchain.transaction.broadcast_package`, `blockchain.transaction.testmempoolaccept`, `blockchain.utxo.get_info`, `blockchain.estimatefee`, `blockchain.relayfee` |",
            "| `server.*` | `server.version`, `server.banner`, `server.donation_address`, `server.peers.subscribe`, `server.ping`, `server.features`, `blockchain.relayfee` |\n| `blockchain.*` | `blockchain.headers.subscribe`, `blockchain.block.header`, `blockchain.block.headers`, `blockchain.scripthash.get_first_use`, `blockchain.scripthash.get_history`, `blockchain.scripthash.get_status`, `blockchain.scripthash.get_balance`, `blockchain.scripthash.listunspent`, `blockchain.scripthash.get_mempool`, `blockchain.scripthash.subscribe`, `blockchain.scripthash.unsubscribe`, `blockchain.scriptpubkey.get_history`, `blockchain.scriptpubkey.get_balance`, `blockchain.scriptpubkey.listunspent`, `blockchain.scriptpubkey.get_mempool`, `blockchain.scriptpubkey.subscribe`, `blockchain.scriptpubkey.unsubscribe`, `blockchain.outpoint.get_status`, `blockchain.outpoint.subscribe`, `blockchain.outpoint.unsubscribe`, `blockchain.transaction.get`, `blockchain.transaction.get_confirmed_blockhash`, `blockchain.transaction.get_height`, `blockchain.transaction.get_merkle`, `blockchain.transaction.id_from_pos`, `blockchain.transaction.subscribe`, `blockchain.transaction.unsubscribe`, `blockchain.transaction.broadcast`, `blockchain.transaction.broadcast_package`, `blockchain.transaction.testmempoolaccept`, `blockchain.utxo.get_info`, `blockchain.estimatefee` |",
        ),
        (
            "| Concurrent connections | `64` |",
            "| Concurrent connections | `32` |",
        ),
        (
            "| Subscriptions per connection | `4,096` |",
            "| Subscriptions per connection | `2,048` |",
        ),
        (
            "| Batch requests per JSON-RPC batch | `4,096` |",
            "| Batch requests per JSON-RPC batch | `2,048` |",
        ),
        (
            "| Checkpoint requests per JSON-RPC batch | `16` |",
            "| Checkpoint requests per JSON-RPC batch | `8` |",
        ),
        (
            "| Request line cap | `1 MiB` |",
            "| Request line cap | `2 MiB` |",
        ),
        ("| Response cap | `4 MiB` |", "| Response cap | `8 MiB` |"),
        (
            "| Headers per `blockchain.block.headers` call | `2,016` |",
            "| Headers per `blockchain.block.headers` call | `1,008` |",
        ),
        (
            "| Script hash candidates | `10,000` |",
            "| Script hash candidates | `5,000` |",
        ),
        (
            "| Unsubscribed idle timeout | `30 s` |",
            "| Unsubscribed idle timeout | `15 s` |",
        ),
        (
            "| Subscribed idle timeout | `600 s` |",
            "| Subscribed idle timeout | `300 s` |",
        ),
        ("| Write timeout | `30 s` |", "| Write timeout | `15 s` |"),
        (
            "| Write timeout | `30 s` |",
            "| Write timeout | `30 s` |\n| Extra limit | `1` |",
        ),
        (
            "| Write timeout | `30 s` |",
            "| Write timeout | `30 s` |\n| Write timeout | `30 s` |",
        ),
    ] {
        let mutated = mutated(&reference, from, to);
        assert!(check_electrum_parity(&mutated).is_err(), "{from} -> {to}");
    }
}

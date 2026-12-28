#[path = "../rpc_auth/mod.rs"]
mod rpc_auth;

fn path_from_environment(name: &str) -> std::path::PathBuf {
    std::env::var_os(name)
        .unwrap_or_else(|| panic!("run this test with cargo or nextest, which set {name}"))
        .into()
}

pub(super) fn manifest_dir() -> std::path::PathBuf {
    path_from_environment("CARGO_MANIFEST_DIR")
}

pub(super) fn manifest_file(relative: &str) -> String {
    let path = manifest_dir().join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

pub(super) fn builds_only_on_linux(lib_rs: &str) -> bool {
    lib_rs.contains("#[cfg(not(target_os = \"linux\"))]\ncompile_error!(")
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

pub(super) fn extract_help_flags(help: &str) -> std::collections::BTreeSet<String> {
    assert!(!help.is_empty());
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
    assert!(!flags.is_empty(), "no flags parsed from --help");
    flags
}

pub(super) fn replace_help_option_flag(help: &str, flag: &str) -> String {
    assert!(!help.is_empty());
    assert!(flag.starts_with("--"));
    let before = extract_help_flags(help);
    assert!(before.contains(flag), "flag '{flag}' not present in --help");
    let with_space = format!("\n  {flag} ");
    let with_newline = format!("\n  {flag}\n");
    let changed = if help.contains(&with_space) {
        help.replacen(&with_space, "\n  --other ", 1)
    } else if help.contains(&with_newline) {
        help.replacen(&with_newline, "\n  --other\n", 1)
    } else {
        panic!("could not find option entry for '{flag}' in --help");
    };
    let after = extract_help_flags(&changed);
    let removed: Vec<&String> = before.difference(&after).collect();
    assert_eq!(removed, vec![flag], "expected to remove only '{flag}'");
    changed
}

pub(super) fn contains_phrase_case_insensitive(text: &str, phrase: &str) -> bool {
    assert!(!phrase.is_empty());
    assert!(phrase.is_ascii());
    let text_lower = text.to_ascii_lowercase();
    let phrase_lower = phrase.to_ascii_lowercase();
    let text_bytes = text_lower.as_bytes();
    let mut search_start = 0usize;
    while let Some(relative_offset) = text_lower[search_start..].find(&phrase_lower) {
        let match_start = search_start + relative_offset;
        let match_end = match_start + phrase_lower.len();
        let boundary_before =
            match_start == 0 || !text_bytes[match_start - 1].is_ascii_alphanumeric();
        let boundary_after =
            match_end == text_bytes.len() || !text_bytes[match_end].is_ascii_alphanumeric();
        if boundary_before && boundary_after {
            return true;
        }
        let step = text_lower[match_start..]
            .chars()
            .next()
            .expect("matched phrase starts with a character")
            .len_utf8();
        search_start = match_start + step;
    }
    false
}

#[derive(Clone, Copy)]
pub(super) enum FeatureBacking {
    CliFlag(&'static str),
    RpcMethod(&'static str),
}

pub(super) struct StatusCopy<'a> {
    pub(super) source_name: &'a str,
    pub(super) built: &'a str,
    pub(super) unbuilt: &'a str,
}

pub(super) struct StatusSources<'a> {
    pub(super) main_rs: &'a str,
    pub(super) help: &'a str,
    pub(super) rpc_methods: &'a std::collections::BTreeSet<String>,
}

pub(super) fn check_status_features(
    copy: &StatusCopy<'_>,
    sources: &StatusSources<'_>,
    features: &[(&str, FeatureBacking)],
    wired_unbuilt_terms: &[&str],
) -> Result<(), String> {
    assert!(!copy.source_name.is_empty());
    assert!(!sources.main_rs.is_empty());
    assert!(!sources.help.is_empty());
    assert!(!sources.rpc_methods.is_empty());
    assert!(!features.is_empty());
    assert!(!wired_unbuilt_terms.is_empty());

    let parse_flags = extract_main_parse_flags(sources.main_rs);
    let help_flags = extract_help_flags(sources.help);
    for &(feature, backing) in features {
        assert!(!feature.is_empty());
        if !copy.built.contains(feature) {
            return Err(format!(
                "{} does not list shipped feature '{feature}'",
                copy.source_name
            ));
        }
        match backing {
            FeatureBacking::CliFlag(flag) => {
                assert!(flag.starts_with("--"));
                if !parse_flags.contains(flag) || !help_flags.contains(flag) {
                    return Err(format!(
                        "elo has no '{flag}', but {} lists '{feature}'",
                        copy.source_name
                    ));
                }
            }
            FeatureBacking::RpcMethod(rpc) => {
                assert!(!rpc.is_empty());
                if !sources.rpc_methods.contains(rpc) {
                    return Err(format!(
                        "elo has no '{rpc}' RPC, but {} lists '{feature}'",
                        copy.source_name
                    ));
                }
            }
        }
        if contains_phrase_case_insensitive(copy.unbuilt, feature) {
            return Err(format!(
                "{} marks shipped feature '{feature}' as not built",
                copy.source_name
            ));
        }
    }
    for &wired in wired_unbuilt_terms {
        assert!(!wired.is_empty());
        if contains_phrase_case_insensitive(copy.unbuilt, wired) {
            return Err(format!(
                "{} marks shipped feature '{wired}' as not built",
                copy.source_name
            ));
        }
    }
    Ok(())
}

pub(super) fn run_help() -> String {
    let output = std::process::Command::new(path_from_environment("CARGO_BIN_EXE_elo"))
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

pub(super) fn mutated(source: &str, from: &str, to: &str) -> String {
    let changed = source.replacen(from, to, 1);
    assert_ne!(changed, source, "nothing to change for '{from}'");
    changed
}

fn pull_request_jobs(ci_toml: &str) -> std::collections::BTreeSet<&str> {
    let (_, deploy) = ci_toml
        .split_once("name = \"deploy\"")
        .expect("a deploy step in ci.toml");
    let (_, needs) = deploy
        .split_once("\nneeds = [")
        .expect("'needs' in the deploy step");
    let (needs, _) = needs.split_once(']').expect("a closed 'needs' list");
    let jobs: std::collections::BTreeSet<&str> = needs
        .split('"')
        .skip(1)
        .step_by(2)
        .map(|job| job.rsplit('.').next().unwrap_or(job))
        .collect();
    assert!(jobs.contains("elo-test"), "no 'elo-test' in {jobs:?}");
    jobs
}

const PULL_REQUEST_CONDITIONS: [&str; 2] = ["when.event = [\"pull_request\"]", "when.paths = ["];
const PUBLISH_CONDITIONS: [&str; 2] = [
    "when.event = [\"schedule\", \"workflow_dispatch\"]",
    "when.branch = [\"main\"]",
];

const IMAGE_BUILD_PATHS: [&str; 10] = [
    ".cargo/**",
    "Cargo.lock",
    "Cargo.toml",
    "build.rs",
    "ci.toml",
    "ci/batch.nix",
    "ci/files.nix",
    "ci/smoke-batch-image.sh",
    "flake.lock",
    "rust-toolchain.toml",
];

fn has_daily_schedule(garimpo_toml: &str) -> bool {
    garimpo_toml
        .split("[[triggers.schedules]]")
        .skip(1)
        .filter_map(|schedule| schedule.split("\n[").next())
        .flat_map(str::lines)
        .filter_map(|line| line.strip_prefix("cron = \"")?.strip_suffix("\""))
        .any(|cron| {
            let fields: Vec<&str> = cron.split(' ').collect();
            matches!(fields[..], [minute, hour, "*", "*", "*"]
                if minute.parse::<u8>().is_ok() && hour.parse::<u8>().is_ok())
        })
}

pub(super) fn check_image_is_published_each_night(
    ci_toml: &str,
    garimpo_toml: &str,
    image: &str,
) -> Result<(), String> {
    if !has_daily_schedule(garimpo_toml) {
        return Err("garimpo.toml does not run ci.toml once a day".to_owned());
    }
    let gate = image.strip_suffix("-image").expect("an image output");
    let jobs = pull_request_jobs(ci_toml);
    for output in [gate, image] {
        if jobs.contains(output) {
            return Err(format!(
                "the deploy step in ci.toml needs '{output}', so every pull request builds it"
            ));
        }
    }
    let check = format!("\".#{image}.check\"");
    let publish = format!("\".#{image}.publish\"");
    let definition = format!("ci/{}.nix", gate.strip_prefix("elo-").expect("an elo gate"));
    let mut check_steps = 0usize;
    let mut publish_steps = 0usize;
    for step in ci_toml.split("[[steps]]").skip(1) {
        if !step.contains(gate) {
            continue;
        }
        let conditions: Vec<&str> = step
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("when"))
            .collect();
        if step.contains(&publish) {
            if conditions != PUBLISH_CONDITIONS {
                return Err(format!(
                    "the ci.toml step that publishes '{image}' must run on a schedule and by hand on main, not on {conditions:?}"
                ));
            }
            publish_steps += 1;
            continue;
        }
        if conditions != PULL_REQUEST_CONDITIONS {
            return Err(format!(
                "a ci.toml step with '{gate}' must run on pull requests that change some paths, not on {conditions:?}"
            ));
        }
        for path in IMAGE_BUILD_PATHS.into_iter().chain([definition.as_str()]) {
            if !step.contains(&format!("\n  \"{path}\",\n")) {
                return Err(format!(
                    "a ci.toml step with '{gate}' does not run on a pull request that changes '{path}'"
                ));
            }
        }
        check_steps += usize::from(step.contains(&check));
    }
    if check_steps == 0 {
        return Err(format!("no step in ci.toml checks '{image}'"));
    }
    if publish_steps == 0 {
        return Err(format!("no step in ci.toml publishes '{image}'"));
    }
    Ok(())
}

pub(super) fn mentions_pull_request_checks(text: &str) -> bool {
    text.to_ascii_lowercase().contains("pull request")
        || text.contains("flake check")
        || text
            .split(|ch: char| !ch.is_ascii_alphanumeric())
            .any(|word| matches!(word, "PR" | "PRs"))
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

pub(super) async fn rpc_help(bound: std::net::SocketAddr, auth: &str, params: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    assert!(!auth.is_empty());
    assert!(params.starts_with('['));
    assert!(params.ends_with(']'));

    const RESPONSE_BYTES_MAX: usize = 32 * 1024;
    let response_limit =
        u64::try_from(RESPONSE_BYTES_MAX + 1).expect("response byte limit fits in u64");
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
        .take(response_limit)
        .read_to_end(&mut response)
        .await
        .expect("read rpc response");
    assert!(response.len() <= RESPONSE_BYTES_MAX);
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

pub(super) fn with_live_rpc_server<T, F, Fut>(client: F) -> T
where
    F: FnOnce(std::net::SocketAddr, String) -> Fut,
    Fut: std::future::Future<Output = T>,
{
    static COOKIE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .expect("tokio runtime");
    let cookie_path = std::env::temp_dir().join(format!(
        "elo-parity-rpc-{}-{}.cookie",
        std::process::id(),
        COOKIE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    runtime.block_on(async {
        let (owner, chain) = elo::chain::ChainOwner::spawn_with_config(
            elo::chainparams::Network::Regtest,
            elo::chain::DEFAULT_MEMPOOL_BYTES,
            elo::script_pool::ScriptPool::new(elo::script_pool::ScriptThreads::new(1).unwrap())
                .unwrap(),
        )
        .expect("spawn chain owner");
        let server = elo::rpc::Server::start_with_handle(
            chain.clone(),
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

        let client = client(bound, auth);
        let serve = server.serve(
            listener,
            |_| Ok::<(), std::convert::Infallible>(()),
            |_| Ok(()),
        );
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
        let output = tokio::time::timeout(std::time::Duration::from_secs(5), scrape)
            .await
            .expect("RPC help scrape timed out");
        owner
            .shutdown_without_flush()
            .await
            .expect("shutdown chain owner");
        output
    })
}

pub(super) fn scrape_live_rpc_method_names() -> std::collections::BTreeSet<String> {
    with_live_rpc_server(|bound, auth| async move {
        let help_text = rpc_help(bound, &auth, "[]").await;
        let mut names = std::collections::BTreeSet::new();
        for line in help_text.lines() {
            if line.is_empty() || (line.starts_with("== ") && line.ends_with(" ==")) {
                continue;
            }
            let name = line
                .split_whitespace()
                .next()
                .expect("RPC method name in synopsis");
            assert!(name.bytes().all(|byte| byte.is_ascii_alphanumeric()));
            assert!(
                names.insert(name.to_owned()),
                "duplicate RPC method '{name}' in help"
            );
        }
        assert!(!names.is_empty(), "scraped zero RPC methods");
        names
    })
}

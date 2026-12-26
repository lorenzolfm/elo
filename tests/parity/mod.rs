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

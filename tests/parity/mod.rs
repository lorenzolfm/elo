pub(super) fn manifest_file(relative: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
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

pub(super) fn mutated(source: &str, from: &str, to: &str) -> String {
    let changed = source.replacen(from, to, 1);
    assert_ne!(changed, source, "nothing to change for '{from}'");
    changed
}

fn flake_set_has(flake_nix: &str, set: &str, output: &str) -> bool {
    let marker = format!(" {set} =");
    let attributes = find_block(flake_nix, &marker);
    let (_, binding) = flake_nix.split_once(&marker).expect("find_block found it");
    let (before, after) = binding.split_once(attributes).expect("the block is in it");
    let after = after.split(';').next().unwrap_or("");
    let merged = ["prGates", "batchPackages"]
        .into_iter()
        .filter(|other| before.contains(other) || after.contains(other))
        .any(|other| flake_set_has(flake_nix, other, output));
    merged
        || attributes.split(';').any(|statement| {
            let mut tokens = statement.split_ascii_whitespace();
            match tokens.next() {
                Some("inherit") => tokens.any(|token| token == output),
                first => first == Some(output) && tokens.next() == Some("="),
            }
        })
}

pub(super) fn check_image_builds_only_on_main(
    flake_nix: &str,
    ci_toml: &str,
    image: &str,
) -> Result<(), String> {
    let gate = image.strip_suffix("-image").expect("an image output");
    if !flake_set_has(flake_nix, "batchPackages", image) {
        return Err(format!("batchPackages in flake.nix has no '{image}'"));
    }
    let mut image_steps = 0usize;
    for output in [gate, image] {
        if flake_set_has(flake_nix, "checks", output) {
            return Err(format!(
                "checks in flake.nix has '{output}', so every pull request builds it"
            ));
        }
        let installable = format!("\".#{output}\"");
        for step in ci_toml.split("[[steps]]").skip(1) {
            if !step.contains(&installable) {
                continue;
            }
            for trigger in ["when.event = [\"push\"]", "when.branch = [\"main\"]"] {
                if !step.lines().any(|line| line.trim() == trigger) {
                    return Err(format!(
                        "the ci.toml step that builds '{output}' does not have '{trigger}'"
                    ));
                }
            }
            image_steps += usize::from(output == image);
        }
    }
    if image_steps == 0 {
        return Err(format!("no step in ci.toml builds '{image}'"));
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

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

#[derive(Debug, PartialEq, Eq)]
struct HeroFacts {
    direct_deps: usize,
    unsafe_code: usize,
    fuzz_targets: usize,
    networks: usize,
}

fn parse_hero_facts(html: &str) -> Result<HeroFacts, String> {
    assert!(!html.is_empty());
    let dl = extract_tag_inner(
        html,
        "<dl class=\"facts\" aria-label=\"Verified repository facts\">",
        "</dl>",
    )?;
    let mut direct_deps = None;
    let mut unsafe_code = None;
    let mut fuzz_targets = None;
    let mut networks = None;
    for item in dl.split("<div class=\"fact\">").skip(1) {
        let (fact, _) = item.split_once("</div>").ok_or("unclosed hero fact")?;
        let label = extract_tag_inner(fact, "<dt>", "</dt>")?.trim();
        let value = extract_tag_inner(fact, "<dd>", "</dd>")?
            .trim()
            .parse::<usize>()
            .map_err(|_| format!("invalid count for hero fact '{label}'"))?;
        let slot = match label {
            "Direct deps" => &mut direct_deps,
            "Unsafe code" => &mut unsafe_code,
            "Fuzz targets" => &mut fuzz_targets,
            "Networks" => &mut networks,
            other => return Err(format!("unknown hero fact '{other}'")),
        };
        if slot.replace(value).is_some() {
            return Err(format!("duplicate hero fact '{label}'"));
        }
    }
    Ok(HeroFacts {
        direct_deps: direct_deps.ok_or("missing hero fact 'Direct deps'")?,
        unsafe_code: unsafe_code.ok_or("missing hero fact 'Unsafe code'")?,
        fuzz_targets: fuzz_targets.ok_or("missing hero fact 'Fuzz targets'")?,
        networks: networks.ok_or("missing hero fact 'Networks'")?,
    })
}

fn check_facts_and_claims_parity(
    html: &str,
    cargo_toml: &str,
    lib_rs: &str,
    fuzz_cargo_toml: &str,
    chainparams_rs: &str,
) -> Result<(), String> {
    assert!(!html.is_empty());
    assert!(!lib_rs.is_empty());
    let facts = parse_hero_facts(html)?;
    let deps = extract_direct_dependencies(cargo_toml);
    let fuzz_count = extract_fuzz_targets(fuzz_cargo_toml).len();
    let networks = extract_networks(chainparams_rs);
    if !lib_rs.contains("#![forbid(unsafe_code)]") {
        return Err("src/lib.rs is missing #![forbid(unsafe_code)]".to_owned());
    }
    if !html.contains("<code>#![forbid(unsafe_code)]</code>") {
        return Err("site/index.html is missing #![forbid(unsafe_code)]".to_owned());
    }

    let expected = HeroFacts {
        direct_deps: deps.len(),
        unsafe_code: 0,
        fuzz_targets: fuzz_count,
        networks: networks.len(),
    };
    if facts != expected {
        return Err(format!(
            "site/index.html hero facts drifted: actual={facts:?}, expected={expected:?}"
        ));
    }

    for dep in &deps {
        if !html.contains(&format!("<code>{dep}</code>")) {
            return Err(format!(
                "site/index.html does not list Cargo.toml direct dependency '{dep}'"
            ));
        }
    }

    for network in &networks {
        if !html.contains(&format!("<code>{network}</code>")) {
            return Err(format!(
                "site/index.html does not list supported network '{network}'"
            ));
        }
    }

    let tigerstyle = extract_tag_inner(html, "<h3>TigerStyle engineering</h3>", "</article>")?;
    let fuzz_phrase = format!("{fuzz_count} libFuzzer targets");
    if !tigerstyle.contains(&fuzz_phrase) {
        return Err(format!(
            "site/index.html TigerStyle section is missing '{fuzz_phrase}'"
        ));
    }

    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for source_path in ["src/sim.rs", "src/grid.rs"] {
        if !manifest_dir.join(source_path).is_file() {
            return Err(format!("missing source file '{source_path}'"));
        }
        if !html.contains(&format!("<code>{source_path}</code>")) {
            return Err(format!("site/index.html does not mention '{source_path}'"));
        }
    }

    Ok(())
}

fn pipeline_svg(html: &str) -> Result<&str, String> {
    extract_tag_inner(html, "<svg class=\"pipeline-svg\"", "</svg>")
}

fn pipeline_description(svg: &str) -> Result<&str, String> {
    extract_tag_inner(svg, "<desc id=\"pipeline-desc\">", "</desc>")
}

fn check_transport_and_status_parity(html: &str, main_rs: &str) -> Result<(), String> {
    assert!(!html.is_empty());
    assert!(!main_rs.is_empty());
    let parse = find_block(main_rs, "fn parse(args:");
    if !parse.contains("let mut force_v1 = None;")
        || !parse.contains("Some(false) | None => elo::net::Transport::V2FallbackV1")
    {
        return Err("src/main.rs no longer defaults to Transport::V2FallbackV1".to_owned());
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

    let opinionated = extract_tag_inner(html, "<h3>Opinionated by design</h3>", "</article>")?;
    if !opinionated.contains("BIP324 v2") || !opinionated.contains("v1 fallback") {
        return Err(
            "site/index.html Opinionated by design card does not describe BIP324 v2 with v1 fallback"
                .to_owned(),
        );
    }

    let working = extract_tag_inner(html, "<h3>Working in the daemon</h3>", "</article>")?;
    let planned = extract_tag_inner(
        html,
        "<h3>Explicitly out of scope for now</h3>",
        "</article>",
    )?;

    for feature in ["BIP324 v2", "UTXO Coin Forest", "BIP158", "ASMap"] {
        if !working.contains(feature) {
            return Err(format!(
                "site/index.html Working in the daemon card is missing wired feature '{feature}'"
            ));
        }
    }

    for stale in ["BIP324", "UTXO Coin Forest", "BIP158", "ASMap"] {
        if planned.contains(stale) {
            return Err(format!(
                "site/index.html Not built yet card still lists wired feature '{stale}'"
            ));
        }
    }
    Ok(())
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
    let start_section = extract_tag_inner(
        html,
        "<section class=\"section section-alt\" id=\"start\"",
        "</section>",
    )?;

    let mut elo_command_count = 0usize;
    for chunk in start_section.split("<div class=\"code-wrap\"").skip(1) {
        let (wrap_body, _) = chunk
            .split_once("</div>")
            .ok_or("unclosed .code-wrap in quickstart section")?;
        let code_text = extract_tag_inner(wrap_body, "<code>", "</code>")?;
        for line in code_text.lines() {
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
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    if !manifest_dir.join("docs/reference.md").is_file() {
        return Err("docs/reference.md is missing from repository".to_owned());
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
        let trimmed_body = body.trim();
        if !trimmed_body.starts_with("<pre") || !trimmed_body.ends_with("</pre>") {
            return Err(format!(
                "code-wrap '{copy_label}' must contain <pre> as its sole direct child"
            ));
        }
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
        if normalized_refs.len() > ARIA_LABEL_IDS_MAX {
            return Err(format!(
                "code-wrap '{copy_label}' <pre> aria-labelledby exceeds bound {ARIA_LABEL_IDS_MAX}"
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
    if block_count > CODE_BLOCKS_MAX {
        return Err(format!(
            "site/index.html has {block_count} .code-wrap blocks, exceeding bound {CODE_BLOCKS_MAX}"
        ));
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
            (".code-wrap", "min-width", "0"),
            (".code-wrap pre", "white-space", "pre-wrap"),
            (".code-wrap pre", "overflow-wrap", "anywhere"),
        ],
    )
}

fn check_reflow_and_button_wrapping(css: &str) -> Result<(), String> {
    check_css_base_declarations(
        css,
        &[
            (".hero h1", "font-size", "clamp(1.75rem, 3.8vw, 3rem)"),
            (".hero h1", "overflow-wrap", "break-word"),
            (".btn", "max-width", "100%"),
            (".btn", "text-align", "center"),
            (".btn", "overflow-wrap", "anywhere"),
        ],
    )
}

#[test]
fn site_facts_and_claims_match_repo() {
    let html = manifest_file("site/index.html");
    let cargo_toml = manifest_file("Cargo.toml");
    let lib_rs = manifest_file("src/lib.rs");
    let fuzz_cargo_toml = manifest_file("fuzz/Cargo.toml");
    let chainparams_rs = manifest_file("src/chainparams.rs");
    check_facts_and_claims_parity(
        &html,
        &cargo_toml,
        &lib_rs,
        &fuzz_cargo_toml,
        &chainparams_rs,
    )
    .unwrap();
}

#[test]
fn site_transport_and_status_match_main() {
    let html = manifest_file("site/index.html");
    let main_rs = manifest_file("src/main.rs");
    check_transport_and_status_parity(&html, &main_rs).unwrap();
}

#[test]
fn site_quickstart_and_reference_links_valid() {
    let html = manifest_file("site/index.html");
    let main_rs = manifest_file("src/main.rs");
    let chainparams_rs = manifest_file("src/chainparams.rs");
    check_quickstart_and_reference_links(&html, &main_rs, &chainparams_rs).unwrap();
}

#[test]
fn site_install_tabs_match_visible_fallback_panels() {
    let html = manifest_file("site/index.html");
    let switcher = extract_tag_inner(
        &html,
        r#"<div class="install-switcher">"#,
        r#"<div class="utility-grid">"#,
    )
    .unwrap();
    let tablist = extract_tag_inner(switcher, r#"<div class="install-tabs""#, "</div>").unwrap();
    let (attributes, buttons) = tablist.split_once('>').unwrap();
    assert_eq!(extract_html_attr(attributes, "role"), Some("tablist"));
    assert!(attributes.split_whitespace().any(|attr| attr == "hidden"));
    let mut tabs = buttons.split("<button ").skip(1);
    let mut panels = switcher.split(r#"<div class="install-panel""#).skip(1);
    for method in ["Cargo", "Nix", "Docker (GHCR)"] {
        let (tab, label) = tabs.next().expect(method).split_once('>').unwrap();
        let (panel, body) = panels.next().expect(method).split_once('>').unwrap();
        let panel_id = extract_html_attr(panel, "id").expect(method);
        assert_eq!(extract_html_attr(tab, "role"), Some("tab"));
        assert_eq!(extract_html_attr(tab, "aria-controls"), Some(panel_id));
        assert!(!panel.split_whitespace().any(|attr| attr == "hidden"));
        assert_eq!(label.split_once("</button>").unwrap().0, method);
        assert_eq!(
            extract_tag_inner(body, r#"<h3 class="track-noscript-title">"#, "</h3>").unwrap(),
            method
        );
    }
    assert!(tabs.next().is_none());
    assert!(panels.next().is_none());
}

#[test]
fn site_config_keys_match_help() {
    let html = manifest_file("site/index.html");
    let list = extract_tag_inner(&html, r#"id="config-keys">"#, "</p>").unwrap();
    let mut keys = extract_help_config_keys(&run_help()).unwrap();
    for entry in list.split(',') {
        let key = extract_tag_inner(entry, "<code>", "</code>").unwrap();
        assert!(keys.remove(key), "unknown or repeated config key {key}");
    }
    assert!(keys.is_empty(), "missing config keys {keys:?}");
    assert!(
        html.contains("<code>no-asmap = false</code>"),
        "site/index.html does not document no-asmap = false"
    );
    assert!(
        html.contains("<code>localhost:&lt;port&gt;</code>"),
        "site/index.html does not document localhost:<port> proxy syntax"
    );
}

#[test]
fn site_config_example_matches_run_commands() {
    use elo::chainparams::Network;

    let html = manifest_file("site/index.html");
    let example = extract_tag_inner(
        &html,
        r#"aria-labelledby="step-3-heading"><code>"#,
        "</code>",
    )
    .unwrap();
    let config = elo::config::Config::parse(example, std::path::Path::new("elo.toml")).unwrap();
    let signet = config.for_network(Network::Signet);
    let regtest = config.for_network(Network::Regtest);
    assert!(signet.datadir.is_some());
    assert!(regtest.datadir.is_some());
    let metrics = signet.metrics.unwrap().value;
    let rpc = regtest.rpc.unwrap().value;
    assert!(metrics.ip().is_loopback());
    assert!(rpc.ip().is_loopback());
    assert_ne!(rpc.port(), 18443, "Bitcoin Core regtest RPC port");
    assert_ne!(rpc.port(), Network::Regtest.default_port().get());
    let peers = regtest
        .peers
        .unwrap()
        .value
        .into_mode(Network::Regtest)
        .unwrap();
    let peer = format!("127.0.0.1:{}", Network::Regtest.default_port());
    assert_eq!(
        peers,
        elo::node::PeerMode::ConnectOnly {
            peers: vec![elo::config::peer_target(&peer, Network::Regtest).unwrap()],
        }
    );
    for binary in ["./target/release/elo", "./result/bin/elo"] {
        let command = format!(r#"{binary} --datadir "$HOME/elo-data""#);
        assert!(html.contains(&format!(
            "<code>{command} --metrics {metrics} signet</code>"
        )));
        assert!(html.contains(&format!(
            "<code>{command} --rpc {rpc} --connect {peer} regtest</code>"
        )));
    }
}

#[test]
fn site_code_blocks_and_links_have_valid_accessibility() {
    let html = manifest_file("site/index.html");
    check_code_blocks_and_links_accessibility(&html).unwrap();
}

#[test]
fn site_code_blocks_wrap_long_lines() {
    let css = manifest_file("site/styles.css");
    check_code_blocks_wrapping(&css).unwrap();
}

#[test]
fn site_code_block_wrapping_detects_drift() {
    let css = ".card, .code-wrap { min-width: 0; }
               .code-wrap pre { overflow-wrap: anywhere; white-space: pre-wrap; }";
    check_code_blocks_wrapping(css).unwrap();

    for declaration in [
        "min-width: 0;",
        "white-space: pre-wrap;",
        "overflow-wrap: anywhere;",
    ] {
        let missing = css.replace(declaration, "");
        assert_ne!(missing, css);
        assert!(
            check_code_blocks_wrapping(&missing).is_err(),
            "{declaration}"
        );
    }

    let overridden = css.replace("pre-wrap;", "pre-wrap; white-space: pre;");
    assert!(check_code_blocks_wrapping(&overridden).is_err());
    let overridden = format!("{css} .code-wrap pre {{ overflow-wrap: normal; }}");
    assert!(check_code_blocks_wrapping(&overridden).is_err());
    let print_only = format!("@media print {{ {css} }}");
    assert!(check_code_blocks_wrapping(&print_only).is_err());
}

#[test]
fn site_hero_and_buttons_reflow() {
    let css = manifest_file("site/styles.css");
    check_reflow_and_button_wrapping(&css).unwrap();
}

#[test]
fn site_reflow_checks_detect_drift() {
    let css = ".hero h1 { font-size: clamp(1.75rem, 3.8vw, 3rem); overflow-wrap: break-word; }
               .btn { max-width: 100%; text-align: center; overflow-wrap: anywhere; }";
    check_reflow_and_button_wrapping(css).unwrap();

    for declaration in [
        "font-size: clamp(1.75rem, 3.8vw, 3rem);",
        "overflow-wrap: break-word;",
        "max-width: 100%;",
        "text-align: center;",
        "overflow-wrap: anywhere;",
    ] {
        let missing = css.replace(declaration, "");
        assert_ne!(missing, css);
        assert!(
            check_reflow_and_button_wrapping(&missing).is_err(),
            "{declaration}"
        );
    }

    let overridden = format!("{css} .hero h1 {{ overflow-wrap: normal; }}");
    assert!(check_reflow_and_button_wrapping(&overridden).is_err());
    let overridden = format!("{css} .btn {{ overflow-wrap: normal; }}");
    assert!(check_reflow_and_button_wrapping(&overridden).is_err());
    let overridden = css.replace("1.75rem", "2.15rem");
    assert!(check_reflow_and_button_wrapping(&overridden).is_err());
    let print_only = format!("@media print {{ {css} }}");
    assert!(check_reflow_and_button_wrapping(&print_only).is_err());
}

#[test]
fn site_drift_checks_detect_stale_claims() {
    let html = manifest_file("site/index.html");
    let cargo_toml = manifest_file("Cargo.toml");
    let lib_rs = manifest_file("src/lib.rs");
    let fuzz_cargo_toml = manifest_file("fuzz/Cargo.toml");
    let chainparams_rs = manifest_file("src/chainparams.rs");
    let main_rs = manifest_file("src/main.rs");

    let fuzz_count = extract_fuzz_targets(&fuzz_cargo_toml).len();
    let stale_fuzz_fact = html.replacen(
        &format!("<dt>Fuzz targets</dt>\n              <dd>{fuzz_count}</dd>"),
        "<dt>Fuzz targets</dt>\n              <dd>0</dd>",
        1,
    );
    assert_ne!(stale_fuzz_fact, html);
    assert!(
        check_facts_and_claims_parity(
            &stale_fuzz_fact,
            &cargo_toml,
            &lib_rs,
            &fuzz_cargo_toml,
            &chainparams_rs,
        )
        .is_err()
    );

    let stale_fuzz_prose = html.replacen(
        &format!("{fuzz_count} libFuzzer targets"),
        "0 libFuzzer targets",
        1,
    );
    assert_ne!(stale_fuzz_prose, html);
    assert!(
        check_facts_and_claims_parity(
            &stale_fuzz_prose,
            &cargo_toml,
            &lib_rs,
            &fuzz_cargo_toml,
            &chainparams_rs,
        )
        .is_err()
    );

    let duplicate_fact = html.replacen("<dt>Networks</dt>", "<dt>Direct deps</dt>", 1);
    assert_ne!(duplicate_fact, html);
    assert!(parse_hero_facts(&duplicate_fact).is_err());

    let extra_fact = html.replacen(
        "</dl>",
        "<div class=\"fact\"><dt>Unverified</dt><dd>1</dd></div></dl>",
        1,
    );
    assert_ne!(extra_fact, html);
    assert!(parse_hero_facts(&extra_fact).is_err());

    let missing_dep = html.replacen("<code>tokio</code>", "<code>runtime</code>", 1);
    assert_ne!(missing_dep, html);
    assert!(
        check_facts_and_claims_parity(
            &missing_dep,
            &cargo_toml,
            &lib_rs,
            &fuzz_cargo_toml,
            &chainparams_rs,
        )
        .is_err()
    );

    let missing_network = html.replacen("<code>testnet4</code>", "<code>testnet3</code>", 1);
    assert_ne!(missing_network, html);
    assert!(
        check_facts_and_claims_parity(
            &missing_network,
            &cargo_toml,
            &lib_rs,
            &fuzz_cargo_toml,
            &chainparams_rs,
        )
        .is_err()
    );

    let forced_v1 = main_rs.replacen(
        "elo::net::Transport::V2FallbackV1",
        "elo::net::Transport::V1Only",
        1,
    );
    assert_ne!(forced_v1, main_rs);
    assert!(check_transport_and_status_parity(&html, &forced_v1).is_err());

    let default_v1 = main_rs.replacen(
        "Some(false) | None => elo::net::Transport::V2FallbackV1",
        "Some(false) => elo::net::Transport::V2FallbackV1, None => elo::net::Transport::V1Only",
        1,
    );
    assert_ne!(default_v1, main_rs);
    assert!(check_transport_and_status_parity(&html, &default_v1).is_err());

    let stale_transport = html.replacen(">P2P v2/v1</text>", ">P2P v1</text>", 1);
    assert_ne!(stale_transport, html);
    assert!(check_transport_and_status_parity(&stale_transport, &main_rs).is_err());

    let stale_planned = html.replacen(
        "Inbound P2P listener",
        "Inbound P2P listener, UTXO Coin Forest",
        1,
    );
    assert_ne!(stale_planned, html);
    assert!(check_transport_and_status_parity(&stale_planned, &main_rs).is_err());

    for colliding_arg in ["--datadir ./data", "--datadir=./data", "--datadir data"] {
        let colliding_datadir = html.replacen(r#"--datadir "$HOME/elo-data""#, colliding_arg, 1);
        assert_ne!(colliding_datadir, html);
        assert!(
            check_quickstart_and_reference_links(&colliding_datadir, &main_rs, &chainparams_rs)
                .is_err()
        );
    }

    let bogus_flag = html.replacen("--metrics 127.0.0.1:9332", "--bogus-flag", 1);
    assert_ne!(bogus_flag, html);
    assert!(check_quickstart_and_reference_links(&bogus_flag, &main_rs, &chainparams_rs).is_err());

    let bogus_docker_flag = html.replacen(
        "ghcr.io/lorenzolfm/elo:main signet",
        "ghcr.io/lorenzolfm/elo:main --bogus-flag signet",
        1,
    );
    assert_ne!(bogus_docker_flag, html);
    assert!(
        check_quickstart_and_reference_links(&bogus_docker_flag, &main_rs, &chainparams_rs)
            .is_err()
    );

    let bogus_network = html.replacen(
        "--metrics 127.0.0.1:9332 signet",
        "--metrics 127.0.0.1:9332 testnet3",
        1,
    );
    assert_ne!(bogus_network, html);
    assert!(
        check_quickstart_and_reference_links(&bogus_network, &main_rs, &chainparams_rs).is_err()
    );

    let missing_reference = html.replace(
        "href=\"https://github.com/lorenzolfm/elo/blob/main/docs/reference.md\"",
        "href=\"https://github.com/lorenzolfm/elo\"",
    );
    assert_ne!(missing_reference, html);
    assert!(
        check_quickstart_and_reference_links(&missing_reference, &main_rs, &chainparams_rs)
            .is_err()
    );

    let duplicate_id = html.replacen("id=\"step-2-heading\"", "id=\"step-1-heading\"", 1);
    assert_ne!(duplicate_id, html);
    assert!(check_code_blocks_and_links_accessibility(&duplicate_id).is_err());

    let whitespace_id = html.replacen("id=\"step-2-heading\"", "id=\"step 2 heading\"", 1);
    assert_ne!(whitespace_id, html);
    assert!(check_code_blocks_and_links_accessibility(&whitespace_id).is_err());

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

    let wrapped_pre = html.replacen(
        "<pre tabindex=\"0\" role=\"region\" aria-labelledby=\"step-1-heading\">",
        "<span><pre tabindex=\"0\" role=\"region\" aria-labelledby=\"step-1-heading\">",
        1,
    );
    assert_ne!(wrapped_pre, html);
    assert!(check_code_blocks_and_links_accessibility(&wrapped_pre).is_err());

    let excessive_labelledby = html.replacen(
        "aria-labelledby=\"step-1-heading\"",
        "aria-labelledby=\"step-1-heading step-2-heading why-heading database-heading start-heading\"",
        1,
    );
    assert_ne!(excessive_labelledby, html);
    assert!(check_code_blocks_and_links_accessibility(&excessive_labelledby).is_err());

    let dangling_ref = html.replacen(
        "aria-labelledby=\"step-1-heading\"",
        "aria-labelledby=\"missing-heading\"",
        1,
    );
    assert_ne!(dangling_ref, html);
    assert!(check_code_blocks_and_links_accessibility(&dangling_ref).is_err());

    let dangling_anchor = html.replacen("href=\"#database\"", "href=\"#missing-section\"", 1);
    assert_ne!(dangling_anchor, html);
    assert!(check_code_blocks_and_links_accessibility(&dangling_anchor).is_err());

    let missing_live_region = html.replacen("id=\"copy-status\"", "id=\"other-status\"", 1);
    assert_ne!(missing_live_region, html);
    assert!(check_code_blocks_and_links_accessibility(&missing_live_region).is_err());

    let duplicate_region_ref = html.replacen(
        "aria-labelledby=\"step-2-heading step-2-regtest-label\"",
        "aria-labelledby=\"step-2-heading step-2-signet-label\"",
        1,
    );
    assert_ne!(duplicate_region_ref, html);
    assert!(check_code_blocks_and_links_accessibility(&duplicate_region_ref).is_err());

    let unfocusable_pre = html.replacen(
        "<pre tabindex=\"0\" role=\"region\" aria-labelledby=\"step-1-heading\">",
        "<pre role=\"region\" aria-labelledby=\"step-1-heading\">",
        1,
    );
    assert_ne!(unfocusable_pre, html);
    assert!(check_code_blocks_and_links_accessibility(&unfocusable_pre).is_err());

    let duplicate_copy_label = html.replacen(
        "data-copy-label=\"Verify Nix build reproducibility\"",
        "data-copy-label=\"Run the rootless OCI image (signet)\"",
        1,
    );
    assert_ne!(duplicate_copy_label, html);
    assert!(check_code_blocks_and_links_accessibility(&duplicate_copy_label).is_err());
}

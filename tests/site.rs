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

fn check_facts_and_claims_parity(
    html: &str,
    cargo_toml: &str,
    lib_rs: &str,
    fuzz_cargo_toml: &str,
    chainparams_rs: &str,
) -> Result<(), String> {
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

    for (label, expected) in [
        ("Direct deps", deps.len()),
        ("Unsafe code", 0),
        ("Fuzz targets", fuzz_count),
        ("Networks", networks.len()),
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
    let parse = find_block(main_rs, "fn parse(args:");
    if !parse.contains("let mut force_v1 = false;")
        || !parse.contains("elo::net::Transport::V2FallbackV1")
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

fn check_quickstart_and_reference_links(html: &str, main_rs: &str) -> Result<(), String> {
    let valid_flags = extract_main_parse_flags(main_rs);
    let start_section = extract_tag_inner(
        html,
        "<section class=\"section section-alt\" id=\"start\"",
        "</section>",
    )?;

    let mut saw_elo_command = false;
    for chunk in start_section.split("<div class=\"code-wrap\"").skip(1) {
        let code_text = extract_tag_inner(chunk, "<code>", "</code>")?;
        for line in code_text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("./result/bin/elo ") || trimmed.starts_with("elo ") {
                saw_elo_command = true;
                if trimmed.contains("--datadir ./data") {
                    return Err(
                        "site/index.html quickstart uses --datadir ./data which collides with data/ip_asn.dat"
                            .to_owned(),
                    );
                }
                for flag in extract_long_flags(trimmed) {
                    if !valid_flags.contains(&flag) {
                        return Err(format!(
                            "site/index.html quickstart uses unknown elo flag '{flag}'"
                        ));
                    }
                }
            }
        }
    }
    if !saw_elo_command {
        return Err("site/index.html quickstart has no elo command".to_owned());
    }

    let reference_url = "https://github.com/lorenzolfm/elo/blob/main/docs/reference.md";
    if !html.contains(reference_url) {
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

fn check_code_blocks_and_links_accessibility(html: &str) -> Result<(), String> {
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
            let trimmed = id.trim();
            if trimmed.is_empty() {
                return Err("empty id attribute in site/index.html".to_owned());
            }
            if !ids.insert(trimmed.to_owned()) {
                return Err(format!("duplicate id '{trimmed}' in site/index.html"));
            }
            if trimmed == "copy-status"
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
    check_quickstart_and_reference_links(&html, &main_rs).unwrap();
}

#[test]
fn site_code_blocks_and_links_have_valid_accessibility() {
    let html = manifest_file("site/index.html");
    check_code_blocks_and_links_accessibility(&html).unwrap();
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
    assert!(parse_hero_facts(&duplicate_fact).is_err());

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
    assert!(check_transport_and_status_parity(&html, &forced_v1).is_err());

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

    let colliding_datadir = html.replacen("--datadir /tmp/elo-data", "--datadir ./data", 1);
    assert_ne!(colliding_datadir, html);
    assert!(check_quickstart_and_reference_links(&colliding_datadir, &main_rs).is_err());

    let bogus_flag = html.replacen("--metrics 127.0.0.1:9332", "--bogus-flag", 1);
    assert_ne!(bogus_flag, html);
    assert!(check_quickstart_and_reference_links(&bogus_flag, &main_rs).is_err());

    let missing_reference = html.replace(
        "https://github.com/lorenzolfm/elo/blob/main/docs/reference.md",
        "https://github.com/lorenzolfm/elo",
    );
    assert_ne!(missing_reference, html);
    assert!(check_quickstart_and_reference_links(&missing_reference, &main_rs).is_err());

    let duplicate_id = html.replacen("id=\"step-2-heading\"", "id=\"step-1-heading\"", 1);
    assert_ne!(duplicate_id, html);
    assert!(check_code_blocks_and_links_accessibility(&duplicate_id).is_err());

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
        "aria-labelledby=\"step-2-heading step-2-repro-label\"",
        "aria-labelledby=\"step-2-heading step-2-container-label\"",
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
        "data-copy-label=\"Run the rootless OCI image\"",
        1,
    );
    assert_ne!(duplicate_copy_label, html);
    assert!(check_code_blocks_and_links_accessibility(&duplicate_copy_label).is_err());
}

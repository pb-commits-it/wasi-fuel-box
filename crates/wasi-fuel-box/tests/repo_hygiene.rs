use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

const DISALLOWED_TOKEN_SHA256: &[&str] = &[
    "7c82602500857aa6ed0cf38c4c3e4ec645bdcaa82c00b9155eb08be100c778a9",
    "c70eca6b0f88f44d81a41311647e50fda1ac454ec04ffd442b0eb4743a993131",
    "c857d09db23e6822e3600bc06ad8d58f92ed62bc8efd81c753f77048662cb97d",
    "7d3194f79e645c42e4396dda38be04766810ec6a00d00aced3ffc2a0a1f1a9ef",
    "60965168ce762e949600281ba6d01fee136e5b6e8257b1f216f9025ed324474c",
    "3ea125d0bff386e6754b3782b300016fc79a9cf8f8669c0a5c3db64467ddb681",
    "5d72436256ada53828b51895a94bb8489e9f1ac4fe937a8024ef1594e7045ff6",
];

fn workspace_root() -> PathBuf {
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    let root = manifest_dir
        .parent()
        .expect("crates/ parent")
        .parent()
        .expect("workspace root");
    let manifest = fs::read_to_string(root.join("Cargo.toml"))
        .expect("workspace Cargo.toml must exist at repository root");
    assert!(
        manifest.contains("[workspace]"),
        "expected workspace manifest at {}",
        root.display()
    );
    root.to_path_buf()
}

fn validate_xml_1_0_strict(src: &str, label: &str) {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut stack: Vec<String> = Vec::new();
    let mut root_seen: Option<String> = None;

    while i < len {
        if bytes[i] == b'<' {
            if src[i..].starts_with("<!--") {
                let body_start = i + 4;
                let end_rel = src[body_start..]
                    .find("-->")
                    .unwrap_or_else(|| panic!("{label}: unclosed XML comment at byte {i}"));
                let body = &src[body_start..body_start + end_rel];
                assert!(
                    !body.contains("--"),
                    "{label}: XML 1.0 section 2.5 forbids `--` inside comments"
                );
                assert!(
                    !body.ends_with('-'),
                    "{label}: XML 1.0 section 2.5 forbids `--->` comment terminator"
                );
                i = body_start + end_rel + 3;
                continue;
            }
            if src[i..].starts_with("<?") {
                let end_rel = src[i + 2..]
                    .find("?>")
                    .unwrap_or_else(|| panic!("{label}: unclosed processing instruction at {i}"));
                i = i + 2 + end_rel + 2;
                continue;
            }
            if src[i..].starts_with("<![CDATA[") {
                let end_rel = src[i + 9..]
                    .find("]]>")
                    .unwrap_or_else(|| panic!("{label}: unclosed CDATA section at {i}"));
                i = i + 9 + end_rel + 3;
                continue;
            }
            if src[i..].starts_with("</") {
                let name_start = i + 2;
                let close_rel = src[name_start..]
                    .find('>')
                    .unwrap_or_else(|| panic!("{label}: unclosed end tag at {i}"));
                let name = src[name_start..name_start + close_rel].trim();
                let open = stack
                    .pop()
                    .unwrap_or_else(|| panic!("{label}: unexpected closing tag </{name}>"));
                assert_eq!(
                    open, name,
                    "{label}: mismatched closing tag </{name}> for <{open}>"
                );
                i = name_start + close_rel + 1;
                continue;
            }

            // Start or self-closing tag
            let mut j = i + 1;
            let mut quote: Option<u8> = None;
            while j < len {
                let b = bytes[j];
                if let Some(q) = quote {
                    if b == q {
                        quote = None;
                    }
                } else {
                    match b {
                        b'"' | b'\'' => quote = Some(b),
                        b'>' => break,
                        b'<' => panic!("{label}: stray `<` inside tag starting at byte {i}"),
                        _ => {}
                    }
                }
                j += 1;
            }
            assert!(j < len, "{label}: unclosed start tag at byte {i}");
            assert!(
                quote.is_none(),
                "{label}: unclosed attribute quote inside tag at byte {i}"
            );
            let inner = src[i + 1..j].trim();
            assert!(!inner.is_empty(), "{label}: empty tag <> at byte {i}");
            let self_closing = inner.ends_with('/');
            let name = inner
                .trim_end_matches('/')
                .split(|c: char| c.is_ascii_whitespace())
                .next()
                .unwrap_or("");
            assert!(
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-')),
                "{label}: invalid XML tag name `{name}`"
            );
            if stack.is_empty() {
                assert!(
                    root_seen.is_none(),
                    "{label}: multiple root XML elements detected"
                );
                root_seen = Some(name.to_string());
            }
            if !self_closing {
                stack.push(name.to_string());
            }
            i = j + 1;
        } else {
            let in_style = stack.last().is_some_and(|t| t == "style");
            if !in_style && bytes[i] == b'&' {
                let rest = &src[i..];
                let semi = rest
                    .find(';')
                    .unwrap_or_else(|| panic!("{label}: unescaped `&` at byte {i}"));
                let entity = &rest[1..semi];
                let valid = matches!(entity, "amp" | "lt" | "gt" | "quot" | "apos")
                    || entity
                        .strip_prefix("#x")
                        .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
                    || entity
                        .strip_prefix('#')
                        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()));
                assert!(
                    valid,
                    "{label}: invalid XML entity `&{entity};` at byte {i}"
                );
            }
            i += 1;
        }
    }

    assert!(
        stack.is_empty(),
        "{label}: unclosed XML tags at EOF: {stack:?}"
    );
    assert_eq!(
        root_seen.as_deref(),
        Some("svg"),
        "{label}: expected root <svg> element"
    );
}

fn collect_workspace_text_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for top in ["README.md", "LICENSE", "Cargo.toml"] {
        let p = root.join(top);
        if p.is_file() {
            out.push(p);
        }
    }
    for dir in ["scripts", "assets", "crates", "guests"] {
        let base = root.join(dir);
        if base.is_dir() {
            walk_dir(&base, &mut out);
        }
    }
    out.sort();
    out
}

fn walk_dir(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).expect("read directory");
    for entry in entries {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        let name = entry.file_name();
        if name == "target" || name == ".git" {
            continue;
        }
        if path.is_dir() {
            walk_dir(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

#[test]
fn no_github_actions_directory_exists() {
    let root = workspace_root();
    assert!(
        !root.join(".github").exists(),
        ".github/ directory must not exist in repository"
    );
}

#[test]
fn offline_verify_script_exists_and_forbids_github_dir() {
    let root = workspace_root();
    let script = root.join("scripts/verify.sh");
    assert!(script.is_file(), "scripts/verify.sh must exist");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&script)
            .expect("stat verify.sh")
            .permissions()
            .mode();
        assert_ne!(mode & 0o111, 0, "scripts/verify.sh must be executable");
    }

    let text = fs::read_to_string(&script).expect("read scripts/verify.sh");
    assert!(
        text.contains(".github"),
        "scripts/verify.sh must explicitly forbid .github/"
    );
    assert!(
        text.contains("CARGO_NET_OFFLINE"),
        "scripts/verify.sh must default CARGO_NET_OFFLINE for offline execution"
    );
    assert!(
        text.contains("--locked"),
        "scripts/verify.sh must pass --locked to cargo commands"
    );
    assert!(
        text.contains("--offline"),
        "scripts/verify.sh must pass --offline to cargo commands"
    );
    assert!(
        text.contains("all_contained"),
        "scripts/verify.sh must assert adversarial-check JSON all_contained == true"
    );
    assert!(
        text.contains("wasi-fuel-box/run-receipt/v2"),
        "scripts/verify.sh must verify v2 SandboxRunReceipt JSON end-to-end"
    );
    assert!(
        text.contains("--disable-wall-timeout") && text.contains("--policy-json"),
        "scripts/verify.sh must verify --disable-wall-timeout and fail-closed --policy-json"
    );
}

#[test]
fn readme_and_svgs_have_no_ci_badges_or_external_cdn_fetches() {
    let root = workspace_root();
    let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");
    for forbidden in ["workflows/", "img.shields.io", "/actions/workflows"] {
        assert!(
            !readme.contains(forbidden),
            "README.md must not reference CI badge/workflow string `{forbidden}`"
        );
    }

    for rel in [
        "assets/wasi-fuel-box-plate.svg",
        "assets/wasi-fuel-box-plate-dark.svg",
    ] {
        let svg = fs::read_to_string(root.join(rel)).expect("read SVG");
        validate_xml_1_0_strict(&svg, rel);

        for forbidden in [
            "workflows/",
            "img.shields.io",
            "/actions/workflows",
            "@import",
            "<link",
            "@font-face",
            "data:font",
        ] {
            assert!(
                !svg.contains(forbidden),
                "{rel} must not contain `{forbidden}`"
            );
        }

        // Allow only the mandatory root SVG XML namespace; forbid all other http(s) URLs.
        let stripped = svg.replacen("xmlns=\"http://www.w3.org/2000/svg\"", "", 1);
        assert!(
            !stripped.contains("http://") && !stripped.contains("https://"),
            "{rel} must not contain external http:// or https:// URLs"
        );
    }
}

#[test]
fn readme_and_svgs_match_verified_claims_and_units() {
    let root = workspace_root();
    let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");

    // Decimal kB vs binary KiB alignment for recorded v0.2 artifact byte lengths.
    assert!(
        !readme.contains("80.7 KiB") && !readme.contains("529.2 KiB"),
        "README.md must use decimal kB (not KiB) for 80.7 kB / 529.2 kB artifact sizes"
    );
    assert!(
        readme.contains("80.7 kB") && readme.contains("529.2 kB"),
        "README.md must report freshly measured 80.7 kB and 529.2 kB v0.2 artifact sizes"
    );

    // v0.2 feature & migration disclosures (incl. F3 vfs_diff_sha256 semantics change).
    assert!(
        readme.contains("wasi-fuel-box/run-receipt/v2")
            && readme.contains("engine-config/v2")
            && readme.contains("15 / 15")
            && readme.contains("--disable-wall-timeout")
            && readme.contains("no-op-elided"),
        "README.md must document v0.2 receipt schema, engine-config/v2, 15/15 probes, --disable-wall-timeout, and vfs_diff_sha256 semantics change"
    );

    // Wizer dependency version accuracy (wizer 10.0.0, not stale 9.x).
    assert!(
        !readme.contains("`wizer` `9.x`") && !readme.contains("wizer 9.x"),
        "README.md must not cite stale wizer 9.x"
    );
    assert!(
        readme.contains("10.0.0"),
        "README.md must cite current wizer 10.0.0 behavior"
    );

    // Stack-buffer sizing accuracy (`random_get` uses 4 KiB, not 8 KiB).
    assert!(
        !readme.contains(
            "`fd_readdir`, `random_get`) is bounds-checked against guest linear memory (`ERRNO_FAULT`) before streaming through fixed `8 KiB` stack buffers"
        ),
        "README.md must not attribute fixed 8 KiB stack buffers to random_get or fd_readdir"
    );
    assert!(
        readme.contains("4 KiB"),
        "README.md must document the 4 KiB stack buffer used by random_get"
    );

    // Transparent build-time C shim disclosure (no "pure unprivileged Rust" overstatement).
    assert!(
        !readme.contains("pure unprivileged Rust"),
        "README.md must not claim `pure unprivileged Rust` while default wasmtime features compile C shims via cc"
    );
    assert!(
        readme.contains("`cc`"),
        "README.md must note build-time C shims compiled via `cc` in default wasmtime features"
    );

    for rel in [
        "assets/wasi-fuel-box-plate.svg",
        "assets/wasi-fuel-box-plate-dark.svg",
    ] {
        let svg = fs::read_to_string(root.join(rel)).expect("read SVG");
        assert!(
            !svg.contains("80.7 KiB"),
            "{rel} must use decimal `80.7 kB` instead of `80.7 KiB`"
        );
        assert!(svg.contains("80.7 kB"), "{rel} must contain `80.7 kB`");
        assert!(
            !svg.contains("(`--quick`)"),
            "{rel} subtitle must not contain literal Markdown backticks"
        );
        assert!(
            svg.contains("<metadata>") && svg.contains("</metadata>"),
            "{rel} must include an XML-safe <metadata> provenance block"
        );
        assert!(
            svg.contains("<version>0.2.0</version>") && svg.contains("REV: 0.2.0"),
            "{rel} must report version 0.2.0"
        );
        assert!(
            svg.contains("15 / 15"),
            "{rel} must report the 15 / 15 adversarial containment matrix"
        );
        assert!(
            svg.contains("SIL OFL 1.1"),
            "{rel} metadata must record the SIL OFL 1.1 font-embedding notice rule"
        );
    }
}

#[test]
fn test_harness_avoids_predictable_shared_tmp_paths() {
    let root = workspace_root();
    let fb = fs::read_to_string(root.join("guests/fixture-builder/src/lib.rs"))
        .expect("read fixture-builder");
    assert!(
        !fb.contains("temp_dir().join(\"wasi-fuel-box-guest-cache\")"),
        "fixture-builder must not use fixed shared temp_dir/wasi-fuel-box-guest-cache"
    );
    assert!(
        !fb.contains("fnv1a64"),
        "fixture-builder must key guest cache with SHA-256 rather than fnv1a64"
    );

    let adv = fs::read_to_string(root.join("crates/wasi-fuel-box/tests/adversarial_suite.rs"))
        .expect("read adversarial_suite.rs");
    assert!(
        !adv.contains("wfbx-cli-e2e-{}"),
        "adversarial_suite.rs must not use predictable PID-only wfbx-cli-e2e temp dir"
    );
    assert!(
        !adv.contains("wfbx-disguised-{}"),
        "adversarial_suite.rs must not use predictable PID-only wfbx-disguised temp dir"
    );
}

#[test]
fn workspace_files_have_no_host_paths_or_attribution_markers() {
    let root = workspace_root();
    let users_prefix = concat!("/", "Users", "/");
    let home_prefix = concat!("/", "home", "/");
    let co_author_trailer = concat!("co-authored-", "by:");

    for path in collect_workspace_text_files(&root) {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let lower = text.to_ascii_lowercase();
        assert!(
            !lower.contains(co_author_trailer),
            "{} must not contain co-author attribution trailers",
            path.display()
        );
        assert!(
            !text.contains(users_prefix) && !text.contains(home_prefix),
            "{} must not embed personal host filesystem paths",
            path.display()
        );

        for token in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
            if token.len() < 4 || token.len() > 20 {
                continue;
            }
            let digest = hex::encode(Sha256::digest(token.as_bytes()));
            assert!(
                !DISALLOWED_TOKEN_SHA256.contains(&digest.as_str()),
                "{} contains a disallowed attribution or internal identifier token",
                path.display()
            );
        }
    }
}

use nixi_store::bundler::sanitize_dev_env_script;
use nixi_store::nar::{NarBuilder, rewrite_nar_stream};
use nixi_store::self_update::parse_github_release_json;
use proptest::prelude::*;

proptest! {
    #[test]
    fn github_release_json_parser_never_panics(input in any::<String>()) {
        let _ = parse_github_release_json(&input);
    }

    #[test]
    fn github_release_json_parses_arbitrary_semver_tags(
        major in 0u64..100,
        minor in 0u64..100,
        patch in 0u64..100,
    ) {
        let tag = format!("v{major}.{minor}.{patch}");
        let json = format!(r#"{{"tag_name": "{tag}", "assets": []}}"#);
        let parsed = parse_github_release_json(&json);
        prop_assert!(parsed.is_ok());
        if let Ok(rel) = parsed {
            prop_assert_eq!(rel.tag_name, tag);
            prop_assert!(rel.assets.is_empty());
        }
    }

    #[test]
    fn nar_rewriter_preserves_length_and_rewrites_all_nix_store_prefixes(
        prefix in prop::collection::vec(any::<u8>(), 0..=256),
        suffix in prop::collection::vec(any::<u8>(), 0..=256),
    ) {
        let mut payload = prefix;
        payload.extend_from_slice(b"/nix/store/00000000000000000000000000000000-prop");
        payload.extend_from_slice(&suffix);

        let nar = NarBuilder::single_regular(false, &payload);
        let mut out = Vec::with_capacity(nar.len());
        let res = rewrite_nar_stream(nar.as_slice(), &mut out, b"/tmp/nProp", 4 * 1024 * 1024);
        prop_assert!(res.is_ok());
        prop_assert_eq!(out.len(), nar.len());
        prop_assert!(out.windows(10).all(|w| w != b"/nix/store"));
    }

    #[test]
    fn sanitize_dev_env_preserves_non_host_assignments(
        suffix_bytes in prop::collection::vec(b'A'..=b'Z', 1..=16),
        val_bytes in prop::collection::vec(b'a'..=b'z', 0..=32),
    ) {
        let suffix = String::from_utf8(suffix_bytes).unwrap_or_default();
        let val = String::from_utf8(val_bytes).unwrap_or_default();
        let line = format!("CUSTOM_{suffix}='{val}'");
        let script = format!("HOME='/strip'\n{line}\nexport TMPDIR='/strip'\n");
        let cleaned = sanitize_dev_env_script(&script);
        prop_assert!(cleaned.contains(&line));
        prop_assert!(!cleaned.contains("HOME='/strip'"));
        prop_assert!(!cleaned.contains("TMPDIR='/strip'"));
    }
}

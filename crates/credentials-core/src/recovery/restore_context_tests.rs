use super::*;
use crate::store::module_secrets::MODULE_SECRET_MAX_NAME_BYTES;

const PLAN: &str = "abababababababababababababababababababababababababababababababab";
const DOCUMENT: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

fn map(entries: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
    entries
        .iter()
        .map(|(owner, prefixes)| {
            (
                (*owner).to_owned(),
                prefixes.iter().map(|prefix| (*prefix).to_owned()).collect(),
            )
        })
        .collect()
}

fn run_with(
    run: &str,
    plan: &str,
    document: &str,
    source: &str,
    target: &str,
    prefixes: RestoreModulePrefixes,
) -> Result<RestoreRunContext, RestoreContextError> {
    RestoreRunContext::new(
        RestoreRunId::new(run)?,
        RestorePlanDigest::from_hex(plan)?,
        RestoreDocumentDigest::from_hex(document)?,
        Some(RestoreMachineId::new(source)?),
        RestoreMachineId::new(target)?,
        prefixes,
    )
}

fn run(entries: &[(&str, &[&str])]) -> RestoreRunContext {
    run_with(
        "rr_known",
        PLAN,
        DOCUMENT,
        "old",
        "new",
        RestoreModulePrefixes::new(map(entries)).unwrap(),
    )
    .unwrap()
}

#[test]
fn receipt_bindings_distinguish_unknown_other_and_this_computer() {
    let unknown = RestoreRunContext::new(
        RestoreRunId::new("rr_known").unwrap(),
        RestorePlanDigest::from_hex(PLAN).unwrap(),
        RestoreDocumentDigest::from_hex(DOCUMENT).unwrap(),
        None,
        RestoreMachineId::new("new").unwrap(),
        RestoreModulePrefixes::new(map(&[])).unwrap(),
    )
    .unwrap();
    // Independent restore receipt vector: zero-length source field, target "new", no prefixes.
    assert_eq!(
        unknown.receipt_binding(),
        &decode_lower_hex_32("5e38c027adc39d1919c9edaf7e8d3585d1f741e9444d193156666a68ce3f0467")
            .unwrap(),
    );
    let here = RestoreRunContext::for_this_computer(
        RestoreRunId::new("rr_known").unwrap(),
        RestorePlanDigest::from_hex(PLAN).unwrap(),
        RestoreDocumentDigest::from_hex(DOCUMENT).unwrap(),
        RestoreMachineId::new("new").unwrap(),
        RestoreModulePrefixes::new(map(&[])).unwrap(),
    );
    assert_eq!(here.this_computer_machine_id(), Some("new"));
    assert_eq!(unknown.this_computer_machine_id(), None);
    // Independent vector: both machine fields contain "new", with no prefixes.
    assert_eq!(
        here.receipt_binding(),
        &decode_lower_hex_32("61c98dff120dcf77eaaa2a6e2d5cd29845356c6570b3c3b9c5c39c9e69eeb555")
            .unwrap(),
    );
    assert_ne!(here.receipt_binding(), unknown.receipt_binding());
    for source in ["old", "unknown", "0"] {
        let known = run_with(
            "rr_known",
            PLAN,
            DOCUMENT,
            source,
            "new",
            RestoreModulePrefixes::new(map(&[])).unwrap(),
        )
        .unwrap();
        assert_eq!(known.this_computer_machine_id(), None);
        assert_ne!(here.receipt_binding(), known.receipt_binding());
        assert_ne!(unknown.receipt_binding(), known.receipt_binding());
    }
}

#[test]
fn run_and_machine_ids_accept_1_through_128_bytes() {
    for valid in ["x".to_owned(), "x".repeat(128), "é".repeat(64)] {
        assert!(RestoreRunId::new(&valid).is_ok());
        assert!(RestoreMachineId::new(&valid).is_ok());
    }
    for invalid in [
        String::new(),
        "x".repeat(129),
        format!("{}x", "é".repeat(64)),
    ] {
        assert_eq!(
            RestoreRunId::new(&invalid).unwrap_err(),
            RestoreContextError::InvalidRestoreRunId,
        );
        assert_eq!(
            RestoreMachineId::new(&invalid).unwrap_err(),
            RestoreContextError::InvalidMachineId,
        );
    }
    assert_eq!(
        run_with(
            "rr_known",
            PLAN,
            DOCUMENT,
            "one-machine",
            "one-machine",
            RestoreModulePrefixes::new(BTreeMap::new()).unwrap(),
        )
        .unwrap_err(),
        RestoreContextError::SameMachine,
    );
}

#[test]
fn both_restore_digests_require_exactly_64_lowercase_hex_bytes() {
    let mixed = "0123456789abcdef".repeat(4);
    for valid in [PLAN, DOCUMENT, &mixed] {
        assert!(RestorePlanDigest::from_hex(valid).is_ok());
        assert!(RestoreDocumentDigest::from_hex(valid).is_ok());
    }
    for invalid in [
        "a".repeat(63),
        "a".repeat(65),
        format!("A{}", "a".repeat(63)),
        format!("{}g", "a".repeat(63)),
        "é".repeat(32),
    ] {
        assert_eq!(
            RestorePlanDigest::from_hex(&invalid).unwrap_err(),
            RestoreContextError::InvalidPlanDigest,
        );
        assert_eq!(
            RestoreDocumentDigest::from_hex(&invalid).unwrap_err(),
            RestoreContextError::InvalidDocumentDigest,
        );
    }
}

#[test]
fn map_keys_are_validated_even_when_their_lists_are_empty() {
    for invalid in ["", "Slack", ".slack", "slack|example", &"x".repeat(65)] {
        assert_eq!(
            RestoreModulePrefixes::new(map(&[(invalid, &[])])).unwrap_err(),
            RestoreContextError::InvalidModuleId,
        );
    }
    let longest = "x".repeat(64);
    assert!(RestoreModulePrefixes::new(map(&[(&longest, &["a."])])).is_ok());
}

#[test]
fn module_prefixes_accept_2_through_128_bytes_with_the_manifest_grammar() {
    let longest = format!("{}-", "a".repeat(127));
    let too_long = format!("{}-", "a".repeat(128));
    for valid in ["a.", "a-0_b.", "..", &longest] {
        assert!(RestoreModulePrefixes::new(map(&[("slack", &[valid])])).is_ok());
    }
    for invalid in [
        "", ".", "SLACK.", "a!.", "a/.", "a .", "é.", "slack", "a_", &too_long,
    ] {
        assert_eq!(
            RestoreModulePrefixes::new(map(&[("slack", &[invalid])])).unwrap_err(),
            RestoreContextError::InvalidPrefix,
        );
    }
}

#[test]
fn module_id_and_name_matching_use_exact_bytes_without_truncating_prefixes() {
    let prefix_65 = format!("{}.", "x".repeat(64));
    let prefix_128 = format!("{}.", "y".repeat(127));
    let context = run(&[("slack", &["slack.", &prefix_65, &prefix_128])]);

    assert!(context.allows_module_item("slack", "slack.token"));
    // Admission does not replace the store's separate name validation.
    assert!(context.allows_module_item("slack", "slack.TOKEN"));
    assert!(!context.allows_module_item("slack", "SLACK.token"));
    assert!(!context.allows_module_item("Slack", "slack.token"));
    assert!(!context.allows_module_item("slackbot", "slack.token"));
    assert!(!context.allows_module_item("slack", "slackbot.token"));
    assert!(!run(&[]).allows_module_item("slack", "slack.token"));

    for prefix in [prefix_65, prefix_128] {
        let longest_item_name = &prefix[..MODULE_SECRET_MAX_NAME_BYTES];
        assert!(!context.allows_module_item("slack", longest_item_name));
        // A malformed source name cannot make an overlong prefix usable.
        assert!(!context.allows_module_item("slack", &format!("{prefix}token")));
    }
}

#[test]
fn module_prefix_count_accepts_16_and_refuses_17_before_deduplication() {
    let mut prefixes: Vec<_> = (0..16).map(|i| format!("app-{i}.")).collect();
    assert!(RestoreModulePrefixes::new(BTreeMap::from([("app".into(), prefixes.clone())])).is_ok());

    prefixes.push(prefixes[0].clone());
    assert_eq!(
        RestoreModulePrefixes::new(BTreeMap::from([("app".into(), prefixes)])).unwrap_err(),
        RestoreContextError::TooManyPrefixes,
    );
}

#[test]
fn module_prefix_map_accepts_262144_bytes_and_refuses_262145_before_canonicalization() {
    // 128 four-byte ids and 2044 128-byte prefixes, all repeated within their module.
    let prefix = format!("{}.", "x".repeat(127));
    let mut map: BTreeMap<_, _> = (0..128)
        .map(|i| {
            (
                format!("m{i:03}"),
                vec![prefix.clone(); if i == 127 { 12 } else { 16 }],
            )
        })
        .collect();
    let size = |map: &BTreeMap<String, Vec<String>>| {
        map.iter()
            .map(|(owner, prefixes)| owner.len() + prefixes.iter().map(String::len).sum::<usize>())
            .sum::<usize>()
    };
    assert_eq!(size(&map), 262_144);
    assert!(RestoreModulePrefixes::new(map.clone()).is_ok());

    // The added id counts against the incoming budget despite its empty list.
    map.insert("z".into(), vec![]);
    assert_eq!(size(&map), 262_145);
    assert_eq!(
        RestoreModulePrefixes::new(map).unwrap_err(),
        RestoreContextError::PrefixMapTooLarge,
    );
}

#[test]
fn receipt_binding_matches_the_v1_vector_and_canonicalizes_prefixes() {
    let context = run(&[("a", &["b.", "c."]), ("d.", &["e."])]);
    assert_eq!(context.restore_run_id(), "rr_known");
    // SHA-256 of the manually framed synthetic inputs (lengths and counts are u32 BE).
    assert_eq!(
        context.receipt_binding(),
        &decode_lower_hex_32("0f5f3d023fae1178e57cbd4506720eb6d9de524189f7e42c90de445c723cefe1")
            .unwrap(),
    );
    assert_eq!(
        context.receipt_binding(),
        run(&[("d.", &["e."]), ("empty", &[]), ("a", &["c.", "b.", "c."])]).receipt_binding(),
    );
    assert!(context.allows_module_item("a", "b.key"));
    assert!(context.allows_module_item("a", "c.key"));
    assert!(!context.allows_module_item("d.", "c.key"));
}

#[test]
fn receipt_binding_distinguishes_shifted_field_and_prefix_list_boundaries() {
    assert_ne!(
        run(&[("a", &["bc."])]).receipt_binding(),
        run(&[("ab", &["c."])]).receipt_binding(),
    );
    assert_ne!(
        run(&[("a", &["b.", "c."]), ("d.", &["e."])]).receipt_binding(),
        run(&[("a", &["b."]), ("c.", &["d.", "e."])]).receipt_binding(),
    );
}

#[test]
fn receipt_binding_changes_when_any_bound_value_changes() {
    let entries: &[(&str, &[&str])] = &[("app", &["app."])];
    let original = run(entries);
    let other_digest = "ef".repeat(32);
    for (run_id, plan, document, source, target, prefixes) in [
        ("rr_other", PLAN, DOCUMENT, "old", "new", entries),
        ("rr_known", &other_digest, DOCUMENT, "old", "new", entries),
        ("rr_known", PLAN, &other_digest, "old", "new", entries),
        ("rr_known", PLAN, DOCUMENT, "another", "new", entries),
        ("rr_known", PLAN, DOCUMENT, "old", "another", entries),
        (
            "rr_known",
            PLAN,
            DOCUMENT,
            "old",
            "new",
            &[("app", &["other."])],
        ),
    ] {
        let other = run_with(
            run_id,
            plan,
            document,
            source,
            target,
            RestoreModulePrefixes::new(map(prefixes)).unwrap(),
        )
        .unwrap();
        assert_ne!(original.receipt_binding(), other.receipt_binding());
    }
}

#[test]
fn context_components_and_refusals_do_not_render_input() {
    let run_id = RestoreRunId::new("rr_private_sentinel").unwrap();
    let source = RestoreMachineId::new("private-source-sentinel").unwrap();
    let target = RestoreMachineId::new("private-target-sentinel").unwrap();
    let plan = RestorePlanDigest::from_hex(PLAN).unwrap();
    let document = RestoreDocumentDigest::from_hex(DOCUMENT).unwrap();
    let prefixes =
        RestoreModulePrefixes::new(map(&[("module-sentinel", &["prefix-sentinel."])])).unwrap();
    let refusal = RestoreModulePrefixes::new(map(&[("Invalid-Sentinel", &[])])).unwrap_err();
    let components = format!("{run_id:?} {source:?} {target:?} {plan:?} {document:?} {prefixes:?}");
    let context =
        RestoreRunContext::new(run_id, plan, document, Some(source), target, prefixes).unwrap();
    let diagnostics = format!("{components} {context:#?} {refusal:?} {refusal}");
    for sentinel in ["sentinel", "Sentinel", PLAN, DOCUMENT] {
        assert!(!diagnostics.contains(sentinel));
    }
}

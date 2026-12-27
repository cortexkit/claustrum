const INSTALL: &str = "ensure_tls_provider();";
const DAEMON: &str = include_str!("../../claustrum-daemon/src/lib.rs");
const CLI: &str = include_str!("../../claustrum-cli/src/lib.rs");
const APNS: &str = include_str!("../examples/apns_hand_send.rs");
const VAULT_PROBE: &str = include_str!("../examples/vault_read_probe.rs");
const PROTOCOL_PROBE: &str = include_str!("../../credentials-core/examples/negotiated_protocol.rs");
const HTTP_TRANSPORT: &str = include_str!("../../claustrum-providers/src/http.rs");

fn after_opening_brace<'a>(source: &'a str, signature: &str) -> &'a str {
    let (_, declaration) = source.split_once(signature).expect("find function");
    let (_, body) = declaration.split_once('{').expect("find function body");
    body
}

#[test]
fn https_entry_points_install_aws_lc_before_other_work() {
    // Both offline commands run without the provider. Install it first on the path
    // that serves requests and refreshes sign-ins.
    for (name, source, entry) in [
        ("ck-claustrum", DAEMON, "fn daemon_main("),
        ("ck-auth", CLI, "fn main("),
        ("apns_hand_send", APNS, "fn main("),
        ("vault_read_probe", VAULT_PROBE, "fn main("),
        ("negotiated_protocol", PROTOCOL_PROBE, "fn main("),
    ] {
        assert!(
            after_opening_brace(source, entry)
                .trim_start()
                .starts_with(INSTALL),
            "{name} must install the AWS-LC provider as the first statement of {entry}",
        );
    }
    for offline in [
        include_str!("../../claustrum-daemon/src/doctor.rs"),
        include_str!("../../claustrum-daemon/src/copied.rs"),
    ] {
        assert!(!offline.contains("reqwest") && !offline.contains("ensure_tls_provider"));
    }
}

fn client_constructors(source: &str) -> usize {
    source.matches("reqwest::Client::builder()").count()
        + source.matches("reqwest::Client::new()").count()
}

#[test]
fn reqwest_constructors_install_aws_lc_before_building_the_client() {
    for (name, source, functions) in [
        ("HTTP transport", HTTP_TRANSPORT, &["    pub fn new("][..]),
        ("APNs hand send", APNS, &["async fn main("][..]),
        ("protocol probe", PROTOCOL_PROBE, &["async fn main("][..]),
        (
            "vault read probe",
            VAULT_PROBE,
            &[
                "async fn print_anthropic_headers(",
                "async fn probe_meta_cache(",
                "async fn print_meta_models(",
            ][..],
        ),
    ] {
        let source = source.replace("\r\n", "\n");
        let production = source
            .split_once("\n#[cfg(test)]\nmod tests")
            .map_or(source.as_str(), |(production, _)| production);
        let mut guarded = 0;
        for signature in functions {
            let closing = if signature.starts_with(' ') {
                "\n    }"
            } else {
                "\n}"
            };
            let (body, _) = after_opening_brace(production, signature)
                .split_once(closing)
                .expect("find function's closing brace");
            assert!(
                body.trim_start().starts_with(INSTALL),
                "{name}: {signature} must install AWS-LC before constructing a client",
            );
            guarded += client_constructors(body);
        }
        assert_eq!(
            guarded,
            client_constructors(production),
            "{name}: unguarded reqwest constructor"
        );
    }
}

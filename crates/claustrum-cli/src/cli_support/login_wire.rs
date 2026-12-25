//! Regression tests for the CLI's browser wire plan.

#[cfg(test)]
mod tests {
    use credentials_core::catalog::{login_provider, LOGIN_PROVIDERS};

    use crate::login_shared::{plan_login_wire, resolve_redirect};

    /// Read the CLI command and the shared exchange it calls. The source checks
    /// pin their use of the redirect selected at authorization.
    fn cmd_login_source() -> String {
        const CLI: &str = include_str!("login_cli.rs");
        const SHARED: &str = include_str!("../../../claustrum-outbound/src/login_shared.rs");
        let start = CLI
            .find("\npub(super) fn cmd_login(")
            .expect("cmd_login is defined");
        let body = &CLI[start + 1..];
        let end = body[1..]
            .find("\npub(super) fn ")
            .map(|offset| offset + 1)
            .unwrap_or(body.len());
        let (_, exchange) = SHARED
            .split_once("pub(crate) async fn exchange_code(")
            .unwrap();
        let (exchange, _) = exchange
            .split_once("pub(crate) fn uses_device_login(")
            .unwrap();
        [&body[..end], exchange].concat()
    }

    /// Pull `redirect_uri` back out of a built authorize URL and undo the
    /// percent-encoding the query serializer applied. Written here because the CLI
    /// binary has no URL crate, and comparing against a hand-encoded expectation
    /// would test the test's encoder.
    fn redirect_param(authorize_url: &str) -> String {
        let query = authorize_url
            .split_once('?')
            .expect("an authorize URL carries a query")
            .1;
        let raw = query
            .split('&')
            .find_map(|pair| pair.strip_prefix("redirect_uri="))
            .expect("the authorize URL carries redirect_uri");
        let bytes = raw.as_bytes();
        let mut decoded = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            match bytes[index] {
                b'%' => {
                    let hex =
                        std::str::from_utf8(&bytes[index + 1..index + 3]).expect("hex digits");
                    decoded.push(u8::from_str_radix(hex, 16).expect("hex escape"));
                    index += 3;
                }
                b'+' => {
                    decoded.push(b' ');
                    index += 1;
                }
                byte => {
                    decoded.push(byte);
                    index += 1;
                }
            }
        }
        String::from_utf8(decoded).expect("a redirect is utf-8")
    }

    /// THE LOAD-BEARING ONE. The provider refuses the token exchange unless the
    /// `redirect_uri` it replays byte-matches the one in the authorize URL, and that
    /// refusal lands after the operator has approved — so one redirect has to reach
    /// the authorize build and both exchange arms. The first half proves the built
    /// URL carries the plan's own value on both the listener and no-listener paths;
    /// the second proves the exchange arms read that plan rather than re-deriving
    /// the redirect from the catalog row.
    #[test]
    fn the_authorize_url_and_both_exchange_arms_replay_one_redirect() {
        for key in ["anthropic", "openai", "xai", "google"] {
            let wire = login_provider(key).expect("a catalog row");
            for listener_bound in [true, false] {
                let plan = plan_login_wire(wire, listener_bound, "challenge", "state", &[])
                    .expect("authorize url");
                assert_eq!(
                    redirect_param(&plan.authorize_url),
                    plan.redirect_uri,
                    "{key} (listener_bound={listener_bound}): the authorize URL must carry the \
                     exact redirect the exchange replays, or the exchange fails with \
                     invalid_grant after the operator has already approved"
                );
            }
        }

        let source = cmd_login_source();
        assert_eq!(
            source.matches("plan.redirect_uri").count(),
            3,
            "the callback check and both exchange arms (AnthropicJson and RfcForm) must \
             pass plan.redirect_uri; a re-derived redirect there is an invalid_grant \
             after browser approval"
        );
        assert_eq!(
            source.matches("wire.redirect_uri").count(),
            1,
            "the ONLY read of wire.redirect_uri left in cmd_login is the loopback bind \
             (the socket is always the loopback one); everything on the wire comes from \
             the plan"
        );
        assert!(
            source.contains("loopback_bind_addr(wire.redirect_uri)"),
            "the single wire.redirect_uri read must be the listener bind"
        );
    }

    /// Defect the operator hit: with no listener the authorize URL still pointed at a
    /// socket nobody was holding, so approving on a second machine produced a failed
    /// page and no usable artifact.
    #[test]
    fn a_provider_with_a_code_redirect_uses_it_only_when_no_listener_is_bound() {
        let anthropic = login_provider("anthropic").expect("the anthropic row");

        let pasting = plan_login_wire(anthropic, false, "challenge", "state", &[]).expect("url");
        assert_eq!(
            pasting.redirect_uri,
            "https://platform.claude.com/oauth/code/callback"
        );
        assert!(
            !pasting.authorize_url.contains("54545"),
            "no listener means no socket to redirect to: {}",
            pasting.authorize_url
        );
        assert_eq!(pasting.paste_prompt, anthropic.code_paste_prompt.unwrap());

        let listening = plan_login_wire(anthropic, true, "challenge", "state", &[]).expect("url");
        assert_eq!(listening.redirect_uri, anthropic.redirect_uri);
        assert!(
            listening.authorize_url.contains("54545"),
            "a bound listener must be sent the loopback redirect it is holding: {}",
            listening.authorize_url
        );
        assert_eq!(listening.paste_prompt, anthropic.paste_prompt);
    }

    /// Every other row has no verified code-display redirect, so both paths keep the
    /// loopback redirect and the address-bar prompt. Asserted on the choice rather
    /// than on a built URL, so it covers the rows whose authorize endpoint is a
    /// template or empty (snowflake, kimi) alongside the rest.
    #[test]
    fn a_provider_without_a_code_redirect_keeps_its_loopback_redirect_on_both_paths() {
        let without_a_code_redirect: Vec<_> = LOGIN_PROVIDERS
            .iter()
            .filter(|entry| entry.code_redirect_uri.is_none())
            .collect();
        assert!(
            without_a_code_redirect.len() >= 10,
            "most of the table has no code-display redirect; a shrunken population here \
             would make this assertion cover nothing"
        );
        for wire in without_a_code_redirect {
            for listener_bound in [true, false] {
                assert_eq!(
                    resolve_redirect(wire, listener_bound),
                    (wire.redirect_uri, wire.paste_prompt),
                    "{} (listener_bound={listener_bound})",
                    wire.key
                );
            }
        }
    }
}

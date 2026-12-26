# cingulate-grant

Canonical grant payloads and deterministic card rendering. The crate decodes
[`grant-payload/v1`](../../docs/contracts/grant-payload-v1.md) and
[`grant-payload/v2`](../../docs/contracts/grant-payload-v2.md) against the facts
of a carrying fleet grant record. It does not verify signatures or enforce
permissions.

It also decodes [`deny-payload/v1`](../../docs/contracts/deny-payload-v1.md), what
a person doesn't allow, and answers whether such a refusal stands against a request:

```rust
use cingulate_grant::{
    covers, resource_label, AccessRequest, Covers, DenyComputers, DenyHolder, DenyInput,
    DenyPayload, DenyRowInput, DenySubject, RequestedResource, RequestedSubject, Resource,
    ResourceKind, SubjectKind,
};

let key = "domain:example.com";
let deny = DenyPayload::encode(DenyInput {
    deny_id: "d0".repeat(16),
    issuer: "example-guard".into(),
    computers: DenyComputers::Fleet,
    rows: vec![DenyRowInput {
        holder: DenyHolder::EveryAgent,
        subject: DenySubject { kind: SubjectKind::Ability, id: "browser".into() },
        resource: Some(Resource {
            kind: ResourceKind::Website,
            key: key.into(),
            label: resource_label(ResourceKind::Website, key).unwrap(),
        }),
        actions: None,
    }],
})
.unwrap();

let answer = covers(&deny, &AccessRequest {
    agent_id: "agent-cedar",
    project_root: Some("/work/garden"),
    subject: RequestedSubject { kind: SubjectKind::Ability, id: "browser" },
    resource: Some(RequestedResource {
        kind: ResourceKind::Website,
        key: "site:https://www.example.com",
    }),
    action_id: "browser.browse",
});
// Go on only after `No`. `CannotTell` refuses the request like `Yes`.
assert_eq!(answer, Covers::Yes);
```

Version 0.4.0 changes three things:

- A `keep_existing` card is titled “Keep what your bots can do today?” only
  when every row has `subject.kind: "bot"`; otherwise it is “Keep these
  permissions?”. This changes the rendered card, not the signed payload.
- A `credential` subject held by an automation (`flow` holder) requires a signed
  `destination`, limited to the `agent_api_key` kind and checked exactly like a
  secret's. The card shows it as `subject.destination` and
  `subject.destination_line` (“Sent only to …”), next to the credential's
  served name. Credentials held by anything else are unchanged.
- `short_id` is public: the display-only short machine ID used on cards.

Version 0.4.1 also accepts GitHub Enterprise Managed User owners in repository
keys: the owner may end with `_` and a 3–8 character lowercase alphanumeric
company code, with the whole owner still at most 39 characters.

Version 0.5.0 accepts a `port` and IP addresses in the rules of an API key, and
makes `rule_text` public: the text that a card shows for one rule, such as
`nas.home.example:8443/api` or `[2001:db8::1]/v1`.

Version 0.6.0 adds the resource kinds `email` and `website`, refusals
(`DenyPayload`, `covers`, `render_deny`), and `permission_lines`, one plain sentence
for each row of a permission, such as "Cedar may send email with Gmail to
anna@example.com." `picked` builds the records to sign for what a person ticked in a
list, so that the program that shows them and the one that files them get the same
bytes.

Version 0.6.2 adds `everyday`: whether a signature by a key that doesn't check the
person is enough for a permission.

See the [changelog](CHANGELOG.md) for other version changes.

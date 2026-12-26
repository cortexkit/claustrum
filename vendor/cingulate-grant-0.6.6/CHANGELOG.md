# Changelog

## Unreleased

- **0.6.6:** A saved login's row may have the action `sign_in`, "Sign in with this login", in the
  place of `use`. It also covers pressing the website's sign-in button, only for a `site_login` held
  by an agent or a package. `permission_lines` says "Cedar may sign in to https://login.example.com
  with the secret example-login.", and `requires_sign_in_feature` finds such a payload. Earlier
  versions refuse it, so an app declares `secret-sign-in` once it has this version.
- **0.6.5:** `everyday` also says yes to all public websites in the agent's browser. It is the
  widest permission for websites, but it follows the person's setting like the others. A guard
  with an older version keeps such a permission waiting until it is updated.
- **0.6.4:** A refusal for an address at Yandex also covers its spelling with a hyphen for a dot
  and the provider's other domains, such as ya.ru and yandex.com, and one at Proton also covers
  protonmail.ch. `may_be_one_mailbox` answers this for two addresses alone.
- **0.6.3:** A section of a card can give up to 64 permissions instead of 32, as many as
  one signature covers from `cortexkit-fleet-records` 0.2.5 on.
- **0.6.3:** The sentence of a refusal for an address without named actions reads "Cedar may
  not email press@example.com with Gmail." instead of "Cedar may not use Gmail for …".
- **0.6.2:** `everyday` says whether a permission may be given with a tap, signed by a
  key that doesn't check the person: plugins, accounts connected through them, and
  single websites or domains in the browser. Everything else answers no.
- **0.6.2:** A refusal for one address or domain no longer stops mail to an address with
  letters outside ASCII before the `@`, such as `jörg@example.org`, at another domain:
  `covers` answers `no` there. At the same domain it still can't be told apart from a
  refused address.
- **0.6.2:** `resource_covers` answers the question of `covers` for one resource alone,
  for a guard that reads its own refusals like shared ones.
- **0.6.1:** `permission_lines` names first what a permission lets somebody read, then
  what it changes and what it sends. Commas set off a longer action, so that its end
  isn't read as part of the others: "Cedar may read, and change things after
  asking you, with Notes."
- **0.6.1:** A refusal for an address or a domain at iCloud or Proton also covers the
  provider's other domains (icloud.com, me.com and mac.com; proton.me, protonmail.com
  and pm.me), as it does at Gmail. At Proton, dots, hyphens and underscores before the
  `@` make no other mailbox.
- **0.6.1:** Permissions and refusals can name a project on a Windows computer:
  - `holder.project_root` (and `valid_row_key`) also takes `C:\…` with a capital
    drive letter, including a whole drive `C:\`, and `\\server\share\…`, still at
    most 1,024 UTF-8 bytes and without NUL. `/` paths keep their exact rule. Other
    spellings (`C:/demo`, `c:\demo`, `C:demo`, `C:\demo\`, `C:\a\..\b`, `\\?\C:\demo`,
    `\\server`, a colon inside a part) are refused with `invalid_field` at
    `rows[i].holder.project_root`.
  - The holder part of a row key is `project:<escaped project_root>` with the same
    escaping as before: `\` and `:` are not escaped. Two spellings of one Windows
    folder in different cases keep different row keys.
  - `covers` compares two Windows project folders ignoring case (`C:\Src\App`
    covers `c:\src\app`), `/` project folders byte for byte, and answers
    `cannot_tell` when the request's folder is not one plain absolute folder.
  - New public module `paths` (`is_absolute`, `same_place`, `is_plain_part` and
    `WindowsPath`), shared with `cingulate-decode`.
- **0.6.0:** Permissions for emails and websites, and refusals.
  - The resource kinds `email` (`exact:`, `domain:`, `anyone`) and `website`
    (`site:`, `domain:`, `public`) in both payload versions. Their `label` has to be
    the text that the new `resource_label` gives for the key; another one is refused at
    `rows[i].resource.label`.
  - [deny-payload/v1](../../docs/contracts/deny-payload-v1.md): `DenyPayload` encodes
    and decodes what a person doesn't allow, and `render_deny` gives its card with one
    sentence for each row. `covers` says whether a refusal stands against a request.
    Treat its `CannotTell` like `Yes`.
  - `permission_lines` gives one sentence for each row of a permission. `render` and
    its cards don't contain them.
  - `picked` and `PickedGrant` build the unsigned `fleet-grant/v1` records for what a
    person ticked in a list, such as which agents may use a service. Whoever has the
    same offer and the same ticks gets the same bytes. New dependency:
    `cortexkit-fleet-records` 0.2.
  - `allowed_on_ordinary_cards` says whether a row may stand behind an option of an
    ordinary card. Saved secrets and bots have a card of their own.
  - The ability `browser` is always named "Browser" on a card, with
    `name_source: "fixed"`.
  - Breaking: `ResourceKind` has two new variants. Every payload that was valid before
    keeps its bytes, digest and row keys, and its card unless it names `browser`.

- **0.5.0:** An API key's rule may name a `port`, and its host may be an IP address,
  in both `agent_api_key` forms. A missing port means 443; a written 443 is refused
  at the exact `port` member. `rule_text` gives the text for people,
  `<host>[:<port>]<path_prefix>` with IPv6 in brackets, and `destination_line` uses
  it. Payloads without a port keep their bytes, digests and text.
  Breaking: `secret_use::StatementRule` has the new member `port`, and
  `secret_use::flat_api_key` takes a `StatementRule` instead of a host and a prefix.
  The rules come from `aft-secret-rules` 0.74.1.

- **0.4.1:** Accept GitHub Enterprise Managed User owners in `github:` repository
  keys and derived row keys: an owner may end with one `_` and 3–8 lowercase
  letters or digits, and the whole owner stays at most 39 characters.

- **0.4.0:** Render `keep_existing` as “Keep these permissions?” unless every
  row names a bot subject. Bot-only cards keep “Keep what your bots can do
  today?”. Signed payload bytes and validation are unchanged by this title rule.
  A `credential` subject on a row held by a `flow` holder now requires a
  signed `destination` of kind `agent_api_key`, validated exactly like a
  secret's (`{host, path_prefix, location}` or `{rules, location}`). It is
  refused at `rows[i].subject.destination` when missing, and any other kind at
  `rows[i].subject.destination.kind`. It is not part of the row key. Cards
  render it as `subject.destination` and `subject.destination_line` beside the
  credential's served name. Credentials held by anything else, and every
  `grant-payload/v1` row, keep their destination-free shape. `short_id` is now
  public: it gives the short form of a machine ID for display and never
  changes signed data.

- **0.3.0:** Bind an automation's computer, install, version, and code in its
  holder and row key. Agent-held secrets require signed `workers` coverage in
  the holder, exposed in cards and grant facts. Head-and-workers grants do not
  expire, use distinct row keys, and cannot overlap head-only rows in the same
  payload. Render secret destinations and carry HTTP methods on automation rows
  for method-bound keys. Sudo targets follow
  the vault's limits, a local program's computer is named in
  `destination_computer`, and every short ID on a card comes from one set, so a
  machine shows the same short ID in the computer list and in row names. These
  additions use `grant-payload/v2`.

- **0.2.0:** Encode and decode [grant-payload/v2](../../docs/contracts/grant-payload-v2.md)
  action groups alongside version 1. `RowInput` takes a `groups` list. The fact
  projection exposes `(id, digest)` group references separately from action IDs;
  a guard must validate and expand them from its own vocabulary before enforcing
  a grant. A group-only row has no explicit action IDs.

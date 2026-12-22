# Turning on cloud backup: account service samples

These are requests and replies from the account service. A computer uses its installed key to exchange a signed challenge for a short-lived bearer. The backup-read bearer is for the page shown before the person decides. The backup-enable bearer is for the permission to write a specific first backup record. The service never returns an ordinary account JWT for either bearer.

`clock_ms` is the fixed test clock. `jwks` contains the public test key for verifying the worker bearers and the Engram-enable attestations offline. `computer_public_key_hex` is the computer's Ed25519 public key for verifying each exchange's signature over the exact UTF-8 `transcript`, with no trailing newline. All accounts, addresses, keys and tokens are test fixtures and cannot authorize production requests. The `body` fields inside each HTTP case are strings containing the bytes of the request or reply body, not nested JSON objects.

## Cases

- `exchanges.enable` and `exchanges.read`: challenge request and reply, the string the computer signs, and the token request and reply. The enable token lasts 300 seconds; the read token lasts 900.
- `cases.email`, `none`, and `repeat`: permission with a usable address, permission without one, and retrying an already bound token with the same values. The repeat returns a new attestation without scheduling another notice.
- `cases.exchange_disabled`, `auth_failed`, `invalid_request`, `machine_revoked`, `account_deleted`, and `account_not_active`: issuance switched off, wrong audience, missing request members, a removed computer, a deleted account, and a suspended account.
- `cases.token_bound`, `out_of_credit`, `backup_exists`, and `rate_limited`: the same token offered with a different tuple, no available credit, a recent backup report, and ten permissions in the last day. The credit case also has a recent report; the backup case also has ten permissions, showing which refusal takes precedence.
- `cases.get_clear`, `get_out_of_credit`, `get_backup_exists_unknown`, and `get_backup_exists_known`: the page can offer backup, the account is out of credit, or a backup exists. For the last two, the first computer is unknown until Engram reports the first record; then the reply includes its name and time.
- `cases.get_auth_failed`, `get_account_deleted`, and `get_account_not_active`: the credit/read bearer must be valid and the account usable before the page learns the backup state.
- `cases.machine_credit`: the balance, grants and published price schedule read with the backup-read bearer.
- `rpc`: calls to `EngramUsageIngest.backupStarted` over its service binding. The results show a matched permission, a harmless repeat, an unmatched hash, malformed input, a deleted account and a suspended account. `args` holds the account ID and genesis hash in call order.

## Recording and checking

From `workers/account` on the build server, run:

```sh
UPDATE_BACKUP_ENABLE_VECTORS=1 bunx vitest run --max-workers=1 --no-isolate test/backup-enable-vectors.test.ts
```

The test calls the real routes and service binding with the production D1 schema. It writes `samples.json` and `SHA256SUMS` only with the switch set; without it the same test compares the recorded bytes. To check the files without running the routes, run `shasum -a 256 -c SHA256SUMS` from this directory.

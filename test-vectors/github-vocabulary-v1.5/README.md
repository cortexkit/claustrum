# GitHub vocabulary v1.5

Vendor `github-vocabulary.json` and pin its SHA-256 from `SHA256SUMS`. The file
is RFC 8785 canonical JSON, with no trailing newline. Its `kind` is
`github-vocabulary/v1.5`.

v1.5 publishes the selectable rules release
[`cortexkit-defaults-2026.12.9`](../../crates/credentials-core/policy-defaults/github-2026.12.9.json)
(revision 12). It keeps every kind, action and group from
[v1.4](../github-vocabulary-v1.4/README.md) unchanged, including their digests.
It adds six actions and two groups. Their effect is `send`, but none of the six
actions belongs to `github.group.send`.

## The workflow actions

Each action adds a kind with the same ID. All six kinds are `speech` by an
`agent`, with `approval: none`, no ownership or consent check, and only
`actions: write` as the credential permission. All six requests are REST `POST`
at `api.github.com`, under `/repos/{owner}/{repo}/`:

| Kind and action | Path | Label | Pre-reads in the action definition |
| --- | --- | --- | --- |
| `github.actions.run.cancel` | `actions/runs/{id}/cancel` | Cancel a test run | None |
| `github.actions.run.force_cancel` | `actions/runs/{id}/force-cancel` | Force a test run to stop | None |
| `github.actions.run.rerun` | `actions/runs/{id}/rerun` | Repeat a test run | `github.actions.run.get` |
| `github.actions.run.rerun_failed` | `actions/runs/{id}/rerun-failed-jobs` | Repeat the failed jobs of a test run | `github.actions.run.get` |
| `github.actions.job.rerun` | `actions/jobs/{id}/rerun` | Repeat one job of a test run | `github.actions.job.get`, `github.actions.run.get` |
| `github.actions.workflow.dispatch` | `actions/workflows/{name}/dispatches` | Start a workflow | None |

The repeat actions include pre-reads so the gateway can refuse to repeat a run
whose code comes from a fork. For a job, read the job to find its run, then read
the run before requesting the repeat.

Run and job IDs are numeric. The workflow path accepts a numeric ID or a file
name. Cancel and force-cancel accept no body keys. All three repeat requests
allow only the optional `enable_debug_logging` field. The job repeat does not
allow `enable_debugger`, which opens a live session into the runner. Dispatch
requires `ref` and allows optional `inputs` and `return_run_details`; their values
are not constrained by the rules. `gh workflow run` sends `return_run_details`
with the older GitHub API version, so dispatch allows it for compatibility.

## Groups and grants

- `github.group.test_runs` (Cancel and repeat test runs) contains both cancel
  actions and all three repeat actions.
- `github.group.start_runs` (Start test runs and releases) contains only the
  dispatch action.

Read, Change and Send keep their members and digests. A bot with only those
groups cannot use any of the six new actions. The vault carries and resolves
v1.5. The policy migration offers only the three v1.4 groups. A bot's permission card
also offers the two new groups if the App's installation has the permission they need.
A grant authorizes an action only when the grant includes
the action or one of its groups. The installation must also have `actions: write`.

`github.repo.read_other` still requires every other action with effect `read`
in a carried version with the same fallback action. The six write actions do
not affect that condition.

## Digests and regeneration

Definition digests follow the
[v1 rule](../github-vocabulary-v1/README.md#definitions-and-digests), and group
digests follow the [v1.2 rule](../github-vocabulary-v1.2/README.md#group-digests).

From the repository root:

```sh
CK_EMIT_GITHUB_VOCABULARY=1 cargo test --locked -p credentials-core --features test-support --lib regenerates_github_vocabulary_with_workflow_writes_v1_5
```

Without the environment variable, the test compares both generated files byte
for byte. Publish a new vocabulary version rather than rewriting a published
one.

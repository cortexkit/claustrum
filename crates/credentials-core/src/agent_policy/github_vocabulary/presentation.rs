use super::Effect::{self, Change, Read, Send};

// Actions that can publish text, notify reviewers or assignees, or post a
// comment on an optional leg are sends even if some invocations do not notify.
pub(super) const V1: &[(&str, &str, Effect)] = &[
    ("close", "Close an issue or pull request", Send),
    ("comment", "Post a comment", Send),
    ("comment_edit", "Edit a comment", Send),
    ("comment_edit_last", "Edit the bot's last comment", Send),
    ("issue_create", "Open an issue", Send),
    ("issue_edit", "Edit an issue, its labels or assignees", Send),
    ("pr_create", "Open a pull request", Send),
    (
        "pr_dequeue",
        "Remove a pull request from the merge queue",
        Change,
    ),
    ("pr_draft", "Convert a pull request to a draft", Change),
    ("pr_edit", "Edit a pull request title or description", Send),
    (
        "pr_enqueue",
        "Add a pull request to the merge queue",
        Change,
    ),
    ("pr_ready", "Mark a pull request ready for review", Send),
    ("pr_review", "Submit a pull request review", Send),
    ("reaction", "Add a reaction", Send),
    ("reopen", "Reopen an issue or pull request", Send),
    ("resolve_thread", "Resolve a review thread", Change),
    ("review_reply", "Reply to a review comment", Send),
    ("stack_add", "Add pull requests to a stack", Change),
    ("stack_create", "Stack existing pull requests", Change),
    ("stack_unstack", "Unstack pull requests", Change),
    ("unresolve_thread", "Reopen a review thread", Change),
    (
        "github.actions.cache.usage",
        "Read Actions cache usage",
        Read,
    ),
    ("github.actions.caches.list", "List Actions caches", Read),
    ("github.actions.job.get", "Read an Actions job", Read),
    ("github.actions.job_log", "Read an Actions job log", Read),
    (
        "github.actions.run.artifacts",
        "List artifacts from an Actions run",
        Read,
    ),
    (
        "github.actions.run.attempt_jobs",
        "List jobs in an Actions run attempt",
        Read,
    ),
    ("github.actions.run.get", "Read an Actions run", Read),
    (
        "github.actions.run.jobs",
        "List jobs in an Actions run",
        Read,
    ),
    ("github.actions.runs.list", "List Actions runs", Read),
    (
        "github.actions.workflow.get",
        "Read an Actions workflow",
        Read,
    ),
    (
        "github.actions.workflow.runs",
        "List runs of an Actions workflow",
        Read,
    ),
    (
        "github.actions.workflows.list",
        "List Actions workflows",
        Read,
    ),
    ("github.commit.check_runs", "List checks on a commit", Read),
    ("github.commit.get", "Read a commit", Read),
    ("github.commit.status", "Read a commit's status", Read),
    (
        "github.git.matching_refs",
        "List matching Git references",
        Read,
    ),
    ("github.issue.get", "Read an issue or pull request", Read),
    ("github.issue_comment.get", "Read a comment", Read),
    (
        "github.issue_comments.list",
        "List issue or pull request comments",
        Read,
    ),
    ("github.issue_events.list", "List events on an issue", Read),
    ("github.issue_timeline.list", "Read an issue timeline", Read),
    (
        "github.pr.review_threads",
        "List pull request review threads",
        Read,
    ),
    (
        "github.pull_request.commits",
        "List commits in a pull request",
        Read,
    ),
    (
        "github.pull_request.files",
        "List changed files in a pull request",
        Read,
    ),
    ("github.pull_request.get", "Read a pull request", Read),
    (
        "github.pull_request.queue_state.get",
        "Read a pull request's merge queue status",
        Read,
    ),
    (
        "github.pull_request.review_comments",
        "List pull request review comments",
        Read,
    ),
    ("github.pulls.open", "List open pull requests", Read),
    ("github.repo.get", "Read repository information", Read),
    ("github.review_thread.get", "Read a review thread", Read),
    ("github.search.code", "Search repository code", Read),
    (
        "github.search.issues",
        "Search issues and pull requests",
        Read,
    ),
    ("github.stack.get", "Read a pull request stack", Read),
    ("github.workflow_file.get", "Read a workflow file", Read),
    (
        "node_repository",
        "Find the repository for a GitHub item",
        Read,
    ),
];

// Pre-reads are reads the gateway performs to carry out an action. They belong
// to the vocabulary, not the signed rules release. Equivalent GraphQL reads
// match identical requests, so adding one as a pre-read admits no request
// beyond what that read kind already matches.
pub(super) const V1_1_PRE_READS: &[(&str, &[&str])] = &[
    ("comment_edit", &["github.issue_comment.get"]),
    (
        "comment_edit_last",
        &["github.issue_comment.get", "github.issue_comments.list"],
    ),
    ("github.actions.job_log", &["github.actions.job.get"]),
    ("issue_edit", &["github.issue.get"]),
    ("pr_dequeue", &["github.pull_request.queue_state.get"]),
    ("pr_draft", &["github.pull_request.get"]),
    ("pr_edit", &["github.pull_request.get"]),
    ("pr_enqueue", &["github.pull_request.queue_state.get"]),
    ("pr_ready", &["github.pull_request.get"]),
    (
        "resolve_thread",
        &["github.pull_request.get", "github.review_thread.get"],
    ),
    ("stack_add", &["github.pull_request.get"]),
    ("stack_create", &["github.pull_request.get"]),
    ("stack_unstack", &["github.stack.get"]),
    ("unresolve_thread", &["github.review_thread.get"]),
];

pub(super) const V1_2_GROUPS: &[(&str, &str, Effect)] = &[
    ("github.group.change", "Change", Change),
    ("github.group.read", "Read", Read),
    ("github.group.send", "Send", Send),
];

pub(super) const V1_3_ADDED: &[(&str, &str, Effect)] = &[(
    "github.repo.read_other",
    "Read other information in the repository",
    Read,
)];

const TEST_RUNS: &str = "github.group.test_runs";
use super::{START_RUNS_ACTION, START_RUNS_GROUP as START_RUNS};
pub(super) const V1_5_GROUPS: &[super::DisplayEntry] = &[
    (TEST_RUNS, "Cancel and repeat test runs", Send),
    (START_RUNS, "Start test runs and releases", Send),
];

pub(super) const V1_5_ACTIONS: &[super::GroupedAction] = &[
    super::GroupedAction {
        display: ("github.actions.run.cancel", "Cancel a test run", Send),
        group: TEST_RUNS,
        pre_reads: &[],
    },
    super::GroupedAction {
        display: (
            "github.actions.run.force_cancel",
            "Force a test run to stop",
            Send,
        ),
        group: TEST_RUNS,
        pre_reads: &[],
    },
    super::GroupedAction {
        display: ("github.actions.run.rerun", "Repeat a test run", Send),
        group: TEST_RUNS,
        pre_reads: &["github.actions.run.get"],
    },
    super::GroupedAction {
        display: (
            "github.actions.run.rerun_failed",
            "Repeat the failed jobs of a test run",
            Send,
        ),
        group: TEST_RUNS,
        pre_reads: &["github.actions.run.get"],
    },
    super::GroupedAction {
        display: (
            "github.actions.job.rerun",
            "Repeat one job of a test run",
            Send,
        ),
        group: TEST_RUNS,
        pre_reads: &["github.actions.job.get", "github.actions.run.get"],
    },
    super::GroupedAction {
        display: (START_RUNS_ACTION, "Start a workflow", Send),
        group: START_RUNS,
        pre_reads: &[],
    },
];

use super::{DELETE_COMMENTS_GROUP as DELETE_COMMENTS, DELETE_ISSUE_ACTION, DELETE_REVIEW_ACTION};
pub(super) const V1_6_GROUPS: &[super::DisplayEntry] = &[(
    DELETE_COMMENTS,
    "Delete harmful comments from strangers",
    Change,
)];

// Only the existing discussion read has a standalone action. The review and
// permission reads are steps of the new actions, not additions to the Read group.
pub(super) const V1_6_ACTIONS: &[super::GroupedAction] = &[
    super::GroupedAction {
        display: (
            DELETE_ISSUE_ACTION,
            "Delete a harmful discussion comment from a stranger",
            Change,
        ),
        group: DELETE_COMMENTS,
        pre_reads: &["github.issue_comment.get"],
    },
    super::GroupedAction {
        display: (
            DELETE_REVIEW_ACTION,
            "Delete a harmful review comment from a stranger",
            Change,
        ),
        group: DELETE_COMMENTS,
        pre_reads: &[],
    },
];

pub(super) const V1_7_GROUPS: &[super::DisplayEntry] = &[(
    super::LABEL_ISSUES_GROUP,
    "Set labels on other people's issues",
    Change,
)];

pub(super) const V1_7_ACTIONS: &[super::GroupedAction] = &[super::GroupedAction {
    display: (
        super::LABEL_ISSUES_ACTION,
        "Set labels on another person's issue",
        Change,
    ),
    group: super::LABEL_ISSUES_GROUP,
    pre_reads: &["github.issue.get"],
}];

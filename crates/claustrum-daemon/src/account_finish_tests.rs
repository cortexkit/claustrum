use super::*;
use credentials_core::test_support::{
    log_capture::{CapturedLogs, LogLine},
    TestTempDir,
};
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicI64, AtomicU64, Ordering},
        Arc, Mutex,
    },
};
use tokio::task::JoinHandle;

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(60 * 60);
/// What the computer's clock shows when a test begins.
const START_MS: i64 = 1_800_000_000_000;
const WAITING: Answer = Answer::Waiting {
    by_itself_at_ms: None,
};

/// Stands in for `ck-account login --finish`.
#[derive(Default)]
struct Script {
    runs: Vec<Instant>,
    /// The next answers; the last one repeats.
    answers: VecDeque<Answer>,
    takes: Duration,
    active: usize,
    most_active: usize,
    missing: bool,
    /// The step writes this file while it runs.
    writes: Option<PathBuf>,
    /// Another program writes this file once, just after the step's run of this number has
    /// ended, counted from 1.
    replaced: Option<(usize, PathBuf)>,
}

struct Fake(Arc<Mutex<Script>>);

impl Step for Fake {
    async fn run(&mut self) -> Option<Outcome> {
        let (takes, answer) = {
            let mut script = self.0.lock().unwrap();
            if script.missing {
                return None;
            }
            script.runs.push(Instant::now());
            script.active += 1;
            script.most_active = script.most_active.max(script.active);
            if let Some(path) = &script.writes {
                touch(path);
            }
            let answer = if script.answers.len() > 1 {
                script.answers.pop_front()
            } else {
                script.answers.front().copied()
            };
            (script.takes, answer.unwrap())
        };
        sleep(takes).await;
        let mut script = self.0.lock().unwrap();
        script.active -= 1;
        let runs = script.runs.len();
        if let Some((_, path)) = script.replaced.take_if(|(run, _)| *run == runs) {
            touch(&path);
        }
        Some(Outcome {
            answer,
            stderr_bytes: 7,
        })
    }
}

/// Write the file with a modification time that no earlier write had.
fn touch(path: &Path) {
    static WRITES: AtomicU64 = AtomicU64::new(0);
    let file = std::fs::File::create(path).unwrap();
    let age = Duration::from_secs(WRITES.fetch_add(1, Ordering::Relaxed) + 1_000_000);
    file.set_modified(SystemTime::UNIX_EPOCH + age).unwrap();
}

struct Rig {
    root: TestTempDir,
    script: Arc<Mutex<Script>>,
    logs: CapturedLogs,
    /// How far the computer's clock is ahead of the timers.
    jump_ms: Arc<AtomicI64>,
}

impl Rig {
    fn new(answers: impl IntoIterator<Item = Answer>) -> Self {
        let script = Script {
            answers: answers.into_iter().collect(),
            ..Script::default()
        };
        let rig = Self {
            root: folder("schedule"),
            script: Arc::new(Mutex::new(script)),
            logs: CapturedLogs::new(),
            jump_ms: Arc::default(),
        };
        touch(&rig.request());
        rig
    }

    fn request(&self) -> PathBuf {
        self.root.join("enrollment.json")
    }

    fn start(&self) -> Task {
        let (start, jump) = (Instant::now(), Arc::clone(&self.jump_ms));
        let clock =
            move || START_MS + start.elapsed().as_millis() as i64 + jump.load(Ordering::Relaxed);
        let watch = Watch::new(self.request(), Fake(Arc::clone(&self.script)), clock);
        Task(tokio::spawn(self.logs.follow(watch.run())))
    }

    fn runs(&self) -> Vec<Instant> {
        self.script.lock().unwrap().runs.clone()
    }

    /// The states in the log. Every line has to be an INFO line about a state.
    fn states(&self) -> Vec<String> {
        let state = |line: &LogLine| {
            assert_eq!(line.level, tracing::Level::INFO, "{line}");
            assert_eq!(line.field("stderr_bytes"), "7", "{line}");
            line.field("state").to_owned()
        };
        self.logs
            .lines_where(|line| line.target.starts_with("claustrum"))
            .iter()
            .map(state)
            .collect()
    }
}

struct Task(JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn folder(name: &str) -> TestTempDir {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let next = NEXT.fetch_add(1, Ordering::Relaxed);
    TestTempDir::new(format!(
        "account-finish-{name}-{}-{next}",
        std::process::id()
    ))
}

#[track_caller]
fn assert_waits(runs: &[Instant], expected: &[Duration]) {
    let waits: Vec<_> = runs.windows(2).map(|pair| pair[1] - pair[0]).collect();
    assert_eq!(waits.len(), expected.len(), "{waits:?}");
    for (wait, expected) in waits.iter().zip(expected) {
        // Each look's timer rounds up to the next millisecond.
        let rounding = wait.checked_sub(*expected);
        assert!(
            rounding.is_some_and(|rounding| rounding < SECOND),
            "{waits:?}, not {expected:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn waiting_and_busy_are_asked_again_every_ten_minutes() {
    for answer in [WAITING, Answer::Busy] {
        let rig = Rig::new([answer]);
        let start = Instant::now();
        let _task = rig.start();
        sleep(35 * MINUTE).await;
        assert_eq!(rig.runs()[0], start, "the first look starts it");
        assert_waits(&rig.runs(), &[10 * MINUTE; 3]);
        assert_eq!(rig.states(), [answer.name()]);
    }
}

/// The other tests' clock is far ahead of the file's time, so their request is an old one.
#[tokio::test(start_paused = true)]
async fn a_new_request_is_asked_every_minute_for_half_an_hour() {
    let rig = Rig::new([WAITING]);
    let made_ms = epoch_ms(modified(&rig.request()).unwrap().unwrap());
    // The step writes the file, which doesn't make the request new again.
    rig.script.lock().unwrap().writes = Some(rig.request());
    rig.jump_ms.store(made_ms - START_MS, Ordering::Relaxed);
    let _task = rig.start();
    sleep(51 * MINUTE).await;
    let mut waits = vec![MINUTE; 30];
    waits.extend([10 * MINUTE; 2]);
    assert_waits(&rig.runs(), &waits);

    // A clock that shows a time before the request says nothing about its age.
    let rig = Rig::new([WAITING]);
    let made_ms = epoch_ms(modified(&rig.request()).unwrap().unwrap());
    rig.jump_ms
        .store(made_ms - START_MS - 60 * 60 * 1000, Ordering::Relaxed);
    let _task = rig.start();
    sleep(11 * MINUTE).await;
    assert_waits(&rig.runs(), &[10 * MINUTE]);
}

#[tokio::test(start_paused = true)]
async fn waiting_is_also_asked_a_minute_after_the_announced_time() {
    let by_itself_at_ms = Some(START_MS + 15 * 60 * 1000);
    let rig = Rig::new([Answer::Waiting { by_itself_at_ms }]);
    let _task = rig.start();
    sleep(40 * MINUTE).await;
    assert_waits(
        &rig.runs(),
        &[10 * MINUTE, 6 * MINUTE, 10 * MINUTE, 10 * MINUTE],
    );
}

#[tokio::test(start_paused = true)]
async fn the_announced_time_counts_at_the_first_look_after_the_computer_slept_past_it() {
    let by_itself_at_ms = Some(START_MS + 8 * 60 * 60 * 1000);
    let rig = Rig::new([Answer::Waiting { by_itself_at_ms }]);
    let _task = rig.start();
    sleep(3 * MINUTE + 15 * SECOND).await;
    assert_eq!(rig.runs().len(), 1);
    // The timers stood still while the clock went on.
    let nine_hours = 9 * 60 * 60 * 1000;
    rig.jump_ms.store(nine_hours, Ordering::Relaxed);
    sleep(16 * SECOND).await;
    assert_waits(&rig.runs(), &[3 * MINUTE + 30 * SECOND]);
    // It asked once for that time, and not at every look from then on.
    sleep(20 * MINUTE).await;
    assert_waits(&rig.runs()[1..], &[10 * MINUTE; 2]);
    // A clock that is set back again doesn't stop it.
    rig.jump_ms.store(0, Ordering::Relaxed);
    sleep(20 * MINUTE).await;
    assert_waits(&rig.runs()[3..], &[10 * MINUTE; 2]);
}

#[tokio::test(start_paused = true)]
async fn unfinished_is_tried_five_times_a_minute_later_and_then_every_ten_minutes() {
    let rig = Rig::new([Answer::Unfinished]);
    let _task = rig.start();
    sleep(27 * MINUTE).await;
    let mut waits = vec![MINUTE; 5];
    waits.extend([10 * MINUTE; 2]);
    assert_waits(&rig.runs(), &waits);
    assert_eq!(rig.states(), ["unfinished"]);
}

#[tokio::test(start_paused = true)]
async fn unreachable_and_failed_wait_longer_each_time_until_the_file_changes() {
    let rig = Rig::new([Answer::Unreachable, Answer::Failed, Answer::Unreachable]);
    let _task = rig.start();
    sleep(155 * MINUTE).await;
    let waits = [10 * MINUTE, 20 * MINUTE, HOUR, HOUR];
    assert_waits(&rig.runs(), &waits);
    assert_eq!(rig.states(), ["unreachable", "failed", "unreachable"]);

    touch(&rig.request());
    sleep(12 * MINUTE).await;
    assert_waits(&rig.runs()[5..], &[10 * MINUTE]);

    // Another answer ends the row of failures, too.
    rig.script.lock().unwrap().answers = [WAITING, Answer::Failed].into();
    sleep(42 * MINUTE).await;
    assert_waits(&rig.runs()[7..], &[10 * MINUTE; 2]);
}

#[tokio::test(start_paused = true)]
async fn none_finished_and_cancelled_are_final_until_the_file_changes() {
    for answer in [Answer::None, Answer::Finished, Answer::Cancelled] {
        let rig = Rig::new([answer]);
        let _task = rig.start();
        sleep(72 * HOUR).await;
        assert_eq!(rig.runs().len(), 1, "{answer:?}");
        assert_eq!(rig.states(), [answer.name()]);

        touch(&rig.request());
        let changed = Instant::now();
        sleep(72 * HOUR).await;
        let runs = rig.runs();
        assert_eq!(runs.len(), 2, "{answer:?}");
        assert!(runs[1] - changed <= LOOK_INTERVAL);
        assert_eq!(rig.states().len(), 2, "another request has its own line");
    }
}

/// The watcher can't tell a file that the step wrote from a new request, so it never stops
/// looking. But it looks less and less often.
#[tokio::test(start_paused = true)]
async fn a_file_that_the_step_always_writes_itself_is_soon_looked_at_only_once_an_hour() {
    let rig = Rig::new([Answer::Cancelled]);
    rig.script.lock().unwrap().writes = Some(rig.request());
    let _task = rig.start();
    sleep(5 * HOUR).await;
    let waits = [
        LOOK_INTERVAL,
        10 * MINUTE,
        20 * MINUTE,
        HOUR,
        HOUR,
        HOUR,
        HOUR,
    ];
    assert_waits(&rig.runs(), &waits);
    assert_eq!(rig.states(), ["cancelled"]);

    // Once it leaves the file alone, it comes to rest.
    rig.script.lock().unwrap().writes = None;
    sleep(72 * HOUR).await;
    assert_eq!(rig.runs().len(), waits.len() + 2);
}

/// The first run of the step writes the file while it ends a request, so the watcher runs the
/// step once more. Just after that second run a person starts a new request.
#[tokio::test(start_paused = true)]
async fn a_request_written_just_after_the_second_look_is_finished_too() {
    for answer in [Answer::None, Answer::Finished, Answer::Cancelled] {
        let rig = Rig::new([answer, answer, WAITING]);
        {
            let mut script = rig.script.lock().unwrap();
            script.writes = Some(rig.request());
            script.replaced = Some((2, rig.request()));
        }
        let _task = rig.start();
        // The step stops writing the file before its second run.
        sleep(LOOK_INTERVAL / 2).await;
        rig.script.lock().unwrap().writes = None;
        sleep(35 * MINUTE).await;
        assert_waits(
            &rig.runs(),
            &[LOOK_INTERVAL, 10 * MINUTE, 10 * MINUTE, 10 * MINUTE],
        );
        assert_eq!(rig.states(), [answer.name(), "waiting"]);
    }
}

#[tokio::test(start_paused = true)]
async fn a_request_written_just_after_the_step_ended_the_old_one_is_finished_too() {
    for answer in [Answer::None, Answer::Finished, Answer::Cancelled] {
        let rig = Rig::new([answer, WAITING]);
        rig.script.lock().unwrap().replaced = Some((1, rig.request()));
        let _task = rig.start();
        sleep(25 * MINUTE).await;
        assert_waits(&rig.runs(), &[LOOK_INTERVAL, 10 * MINUTE, 10 * MINUTE]);
        assert_eq!(rig.states(), [answer.name(), "waiting"]);
    }
}

/// `ck account` pins this name as well.
#[tokio::test(start_paused = true)]
async fn a_request_for_connected_devices_alone_is_finished_too() {
    let rig = Rig::new([Answer::Finished]);
    let alone = rig.root.join("connected-devices-request.json");
    touch(&alone);
    let _task = rig.start();
    sleep(5 * MINUTE).await;
    assert_eq!(
        rig.runs().len(),
        1,
        "one look for the request of the account"
    );
    std::fs::remove_file(rig.request()).unwrap();
    sleep(5 * MINUTE).await;
    assert_eq!(rig.runs().len(), 2, "the other one is left");
    std::fs::remove_file(&alone).unwrap();
    sleep(20 * MINUTE).await;
    assert_eq!(rig.runs().len(), 2);
    touch(&alone);
    sleep(MINUTE).await;
    assert_eq!(rig.runs().len(), 3, "and it can be the only one");
}

#[tokio::test(start_paused = true)]
async fn without_the_file_nothing_runs() {
    let rig = Rig::new([Answer::Failed]);
    std::fs::remove_file(rig.request()).unwrap();
    let _task = rig.start();
    sleep(HOUR).await;
    assert!(rig.runs().is_empty());

    touch(&rig.request());
    sleep(MINUTE).await;
    assert_eq!(rig.runs().len(), 1);
    std::fs::remove_file(rig.request()).unwrap();
    sleep(HOUR).await;
    assert_eq!(rig.runs().len(), 1);
    // What was known about the old request doesn't delay the next one.
    touch(&rig.request());
    sleep(MINUTE).await;
    assert_eq!(rig.runs().len(), 2);
    // A program that is too old fails for every request. That is said only once.
    assert_eq!(rig.states(), ["failed"]);
}

#[tokio::test(start_paused = true)]
async fn a_second_run_never_starts_beside_a_running_one() {
    let rig = Rig::new([Answer::Waiting {
        by_itself_at_ms: Some(START_MS + 60 * 1000),
    }]);
    rig.script.lock().unwrap().takes = 25 * MINUTE;
    let _task = rig.start();
    sleep(5 * MINUTE).await;
    touch(&rig.request());
    sleep(2 * HOUR).await;
    let script = rig.script.lock().unwrap();
    assert!(script.runs.len() > 2);
    assert_eq!(script.most_active, 1);
}

#[tokio::test(start_paused = true)]
async fn a_missing_program_gives_one_line_and_a_later_one_is_used() {
    let rig = Rig::new([Answer::Finished]);
    rig.script.lock().unwrap().missing = true;
    let _task = rig.start();
    sleep(3 * HOUR).await;
    let lines = rig.logs.take_lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].level, tracing::Level::INFO);
    assert!(lines[0].message().contains("isn't installed"), "{lines:?}");
    rig.script.lock().unwrap().missing = false;
    sleep(MINUTE).await;
    assert_eq!(rig.runs().len(), 1);
    assert_eq!(rig.states(), ["finished"]);
}

#[tokio::test(start_paused = true)]
async fn only_a_change_of_the_state_is_logged() {
    let waiting = Answer::Waiting {
        by_itself_at_ms: Some(START_MS + 48 * 60 * 60 * 1000),
    };
    let rig = Rig::new([
        waiting,
        WAITING,
        Answer::Busy,
        WAITING,
        WAITING,
        Answer::Unreachable,
        Answer::Finished,
    ]);
    let _task = rig.start();
    sleep(3 * HOUR).await;
    assert_eq!(rig.runs().len(), 7);
    assert_eq!(
        rig.states(),
        ["waiting", "busy", "waiting", "unreachable", "finished"]
    );
}

/// The request holds a bearer token. Reading a folder fails, so this step only runs if
/// nothing tries to read the request.
#[tokio::test(start_paused = true)]
async fn a_request_that_can_not_be_read_is_finished_all_the_same() {
    let rig = Rig::new([WAITING]);
    std::fs::remove_file(rig.request()).unwrap();
    std::fs::create_dir(rig.request()).unwrap();
    let _task = rig.start();
    sleep(MINUTE).await;
    assert_eq!(rig.runs().len(), 1);
}

/// Linux tells who opens a file, so here even a read whose result is thrown away shows.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn the_request_is_never_opened() {
    use rustix::fs::inotify;
    let rig = Rig::new([WAITING, Answer::Failed, Answer::Finished]);
    let watch = inotify::init(inotify::CreateFlags::NONBLOCK | inotify::CreateFlags::CLOEXEC);
    let watch = watch.unwrap();
    inotify::add_watch(
        &watch,
        rig.request(),
        inotify::WatchFlags::OPEN | inotify::WatchFlags::ACCESS,
    )
    .unwrap();
    let mut buffer = [const { std::mem::MaybeUninit::uninit() }; 4096];
    let mut events = inotify::Reader::new(&watch, &mut buffer);
    let _task = rig.start();
    sleep(3 * HOUR).await;
    assert_eq!(rig.runs().len(), 3);
    assert_eq!(events.next().err(), Some(rustix::io::Errno::WOULDBLOCK));
    // Control: opening the file does show.
    std::fs::read(rig.request()).unwrap();
    assert!(events.next().is_ok());
}

#[test]
fn every_printed_state_is_understood_and_anything_else_counts_as_failed() {
    let waiting = |by_itself_at_ms| Answer::Waiting { by_itself_at_ms };
    for (printed, answer) in [
        (r#"{"state":"none"}"#, Answer::None),
        (r#"{"state":"busy"}"#, Answer::Busy),
        (r#"{"state":"waiting"}"#, waiting(None)),
        (
            r#"{"state":"waiting","by_itself_at_ms":1800000000000}"#,
            waiting(Some(1_800_000_000_000)),
        ),
        (
            "{\"state\":\"finished\",\"account_id\":\"01K00000000000000000000F02\"}\n",
            Answer::Finished,
        ),
        (r#"{"state":"unfinished","later":[1]}"#, Answer::Unfinished),
        (r#"{"state":"cancelled"}"#, Answer::Cancelled),
        (r#"{"state":"unreachable"}"#, Answer::Unreachable),
        (
            r#"{"state":"failed","code":"service_refused"}"#,
            Answer::Failed,
        ),
        // A later program may add states and members.
        (r#"{"state":"teleported","later":[1]}"#, waiting(None)),
        (
            r#"{"state":"waiting","by_itself_at_ms":5,"later":[1]}"#,
            waiting(Some(5)),
        ),
        (r#"{"by_itself_at_ms":1}"#, Answer::Failed),
        (
            r#"{"state":"waiting","by_itself_at_ms":"soon"}"#,
            Answer::Failed,
        ),
        (
            "{\"state\":\"none\"}\n{\"state\":\"none\"}\n",
            Answer::Failed,
        ),
        (
            "error: unexpected argument '--finish' found",
            Answer::Failed,
        ),
        ("", Answer::Failed),
    ] {
        assert_eq!(Answer::read(printed.as_bytes()), answer, "{printed}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_run_may_take_just_under_120_seconds_and_not_longer() {
    let work = |time| async move {
        sleep(time).await;
        true
    };
    let limit = 120 * SECOND;
    let moment = Duration::from_millis(1);
    assert_eq!(within_run_limit(work(limit - moment)).await, Some(true));
    assert_eq!(within_run_limit(work(limit + moment)).await, None);
}

#[test]
fn the_request_and_the_program_are_found_like_ck_account_and_setup_do() {
    let resolve = |variables: &[(&str, &str)]| {
        let var = |name: &str| {
            let found = variables.iter().find(|(known, _)| *known == name)?;
            Some(OsString::from(found.1))
        };
        let place = Place::resolve(cfg!(windows), var)?;
        Some((place.request, place.program))
    };
    let paths = |request: &str, program: &str| -> Option<(PathBuf, PathBuf)> {
        Some((request.into(), program.into()))
    };
    #[cfg(not(windows))]
    {
        assert_eq!(
            resolve(&[("HOME", "/home/ada")]),
            paths(
                "/home/ada/.local/state/cortexkit/account/enrollment.json",
                "/home/ada/.local/share/cortexkit/bin/ck-account"
            )
        );
        assert_eq!(
            resolve(&[
                ("HOME", "/home/ada"),
                ("XDG_DATA_HOME", "/data"),
                ("XDG_STATE_HOME", "/state")
            ]),
            paths(
                "/state/cortexkit/account/enrollment.json",
                "/data/cortexkit/bin/ck-account"
            )
        );
        assert_eq!(resolve(&[("HOME", "relative")]), None);
        assert_eq!(resolve(&[("XDG_STATE_HOME", "/state")]), None);
    }
    #[cfg(windows)]
    assert_eq!(
        resolve(&[
            ("LOCALAPPDATA", r"C:\Users\ada\AppData\Local"),
            ("XDG_DATA_HOME", r"D:\data"),
        ]),
        paths(
            r"C:\Users\ada\AppData\Local\cortexkit\account\enrollment.json",
            r"C:\Users\ada\AppData\Local\cortexkit\bin\ck-account.exe"
        )
    );
    assert_eq!(resolve(&[]), None);
}

/// The real child process, with a shell script in place of `ck-account`.
#[cfg(unix)]
mod process {
    use super::*;
    use std::{collections::BTreeMap, io::Read, process};

    /// Another process writes the script. If this one did, a child that another test
    /// starts at that moment would hold it open, and starting it would fail with "text
    /// file busy".
    fn stand_in(root: &Path, body: &str) -> Place {
        let program = root.join("stand-in");
        let written = process::Command::new("/bin/sh")
            .args(["-c", "printf %s \"$2\" >\"$1\" && chmod 700 \"$1\"", "sh"])
            .arg(&program)
            .arg(format!("#!/bin/sh\n{body}\n"))
            .status()
            .unwrap();
        assert!(written.success());
        Place::new(root.join("enrollment.json"), program)
    }

    async fn run(body: &str) -> Outcome {
        let root = folder("process");
        Program::new(stand_in(&root, body)).run().await.unwrap()
    }

    #[tokio::test]
    async fn the_quiet_step_is_called_without_input_and_its_answer_is_read() {
        let outcome = run(r#"
            [ "$*" = "login --finish" ] || exit 1
            read -r line && exit 1
            echo "a secret for the log" >&2
            echo '{"state":"waiting","by_itself_at_ms":5}'"#)
        .await;
        let by_itself_at_ms = Some(5);
        assert_eq!(outcome.answer, Answer::Waiting { by_itself_at_ms });
        assert_eq!(outcome.stderr_bytes, 21);
    }

    #[tokio::test]
    async fn an_exit_code_or_an_output_that_does_not_fit_counts_as_failed() {
        for body in [
            r#"echo '{"state":"failed","code":"service_refused"}'; exit 1"#,
            r#"echo '{"state":"finished"}'; exit 1"#,
            // An older program that doesn't know the option.
            "echo 'error: unexpected argument' >&2; exit 2",
            "echo finished",
            "true",
            "kill -9 $$",
        ] {
            assert_eq!(run(body).await.answer, Answer::Failed, "{body}");
        }
    }

    #[tokio::test]
    async fn a_program_that_can_not_be_started_counts_as_failed_and_a_missing_one_is_no_run() {
        let root = folder("process");
        let program = root.join("stand-in");
        let place = Place::new(root.join("enrollment.json"), program.clone());
        assert!(Program::new(place.clone()).run().await.is_none());
        std::fs::write(&program, "no program").unwrap();
        let outcome = Program::new(place).run().await.unwrap();
        assert_eq!(outcome.answer, Answer::Failed);
    }

    #[tokio::test]
    async fn the_answer_may_have_4096_bytes_and_not_4097() {
        // `printf` fills up the answer with spaces.
        let print = |length: usize| format!("printf '%-{length}s' '{{\"state\":\"finished\"}}'");
        assert_eq!(run(&print(STDOUT_LIMIT)).await.answer, Answer::Finished);
        assert_eq!(run(&print(STDOUT_LIMIT + 1)).await.answer, Answer::Failed);
    }

    #[tokio::test]
    async fn stderr_may_have_65536_bytes_and_not_65537() {
        let print = |length: usize| {
            format!("printf '%-{length}s' x >&2; printf '{{\"state\":\"finished\"}}'")
        };
        let outcome = run(&print(STDERR_LIMIT)).await;
        assert_eq!(outcome.answer, Answer::Finished);
        assert_eq!(outcome.stderr_bytes, 65_536);
        assert_eq!(run(&print(STDERR_LIMIT + 1)).await.answer, Answer::Failed);
    }

    /// Starts a step that never ends. `gone` ends when its process does, because that
    /// process holds the only writing end of a named pipe.
    async fn endless(root: &Path) -> (JoinHandle<Option<Outcome>>, u32, JoinHandle<()>) {
        let pipe = root.join("pipe");
        let made = process::Command::new("mkfifo").arg(&pipe).status().unwrap();
        assert!(made.success());
        let place = stand_in(
            root,
            "exec 3>\"${0%/*}/pipe\"; echo $$ >&3; exec sleep 1000",
        );
        let mut program = Program::new(place);
        let step = tokio::spawn(async move { program.run().await });
        let (pid, started) = tokio::sync::oneshot::channel();
        let gone = tokio::task::spawn_blocking(move || {
            use std::io::BufRead;
            let mut pipe = std::io::BufReader::new(std::fs::File::open(pipe).unwrap());
            let mut line = String::new();
            pipe.read_line(&mut line).unwrap();
            pid.send(line.trim().parse().unwrap()).unwrap();
            pipe.read_to_string(&mut line).unwrap();
        });
        (step, started.await.unwrap(), gone)
    }

    #[tokio::test]
    async fn a_program_that_never_ends_is_ended_and_collected() {
        let root = folder("process");
        let (step, pid, gone) = endless(&root).await;
        tokio::time::pause();
        tokio::time::advance(RUN_LIMIT + SECOND).await;
        let outcome = step.await.unwrap().unwrap();
        assert_eq!(outcome.answer, Answer::Failed);
        gone.await.unwrap();
        // A process that has ended keeps its number until its parent collects it.
        let pid = rustix::process::Pid::from_raw(pid as i32).unwrap();
        assert_eq!(
            rustix::process::test_kill_process(pid),
            Err(rustix::io::Errno::SRCH)
        );
    }

    #[tokio::test]
    async fn a_running_program_ends_with_the_vault() {
        let root = folder("process");
        let (step, _, gone) = endless(&root).await;
        // The vault drops its tasks when it stops.
        step.abort();
        gone.await.unwrap();
    }

    /// The parent of this test plants the vault's secrets and all passed variables, so
    /// that the test process has a known environment without changing its own.
    #[tokio::test]
    async fn the_program_gets_the_listed_variables_and_nothing_of_the_vaults() {
        const FOLDER: &str = "CK_TEST_ACCOUNT_FINISH_FOLDER";
        let passed = [
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
            "USER",
            "LOGNAME",
            "TMPDIR",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "no_proxy",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
        ];
        if let Some(root) = std::env::var_os(FOLDER) {
            let place = stand_in(
                Path::new(&root),
                "env >\"$0.env\"; echo '{\"state\":\"none\"}'",
            );
            let outcome = Program::new(place).run().await.unwrap();
            assert_eq!(outcome.answer, Answer::None);
            return;
        }
        let root = folder("process");
        let path = std::env::var("PATH").unwrap();
        let test = "account_finish::tests::process::the_program_gets_the_listed_variables_and_nothing_of_the_vaults";
        let output = process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture"])
            .env_clear()
            .envs(passed.map(|name| (name, format!("planted {name}"))))
            .env("PATH", &path)
            .env(FOLDER, root.as_os_str())
            // Another test refuses the whole name of `LAUNCH_NONCE`, the secret with which
            // the service recognises the vault, anywhere in the vault's source, because only
            // the library `subc_os` may read it. Here it is only planted.
            .envs(
                [
                    "LAUNCH_NONCE",
                    "LAUNCH_NONCE_FD",
                    "MODULE_ID",
                    "CONNECTION_FILE",
                ]
                .map(|name| (format!("SUBC_{name}"), "the vault's own")),
            )
            .envs(
                ["CK_MASTER_KEY_PATH", "CK_LOG", "ANTHROPIC_API_KEY"]
                    .map(|name| (name, "the vault's own")),
            )
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let printed = std::fs::read_to_string(root.join("stand-in.env")).unwrap();
        let mut got: BTreeMap<_, _> = printed
            .lines()
            .map(|line| line.split_once('=').unwrap())
            .collect();
        // The shell and macOS add these themselves.
        for own in ["PWD", "OLDPWD", "SHLVL", "_", "__CF_USER_TEXT_ENCODING"] {
            got.remove(own);
        }
        let planted = passed.map(|name| (name, format!("planted {name}")));
        let mut expected: BTreeMap<_, _> = planted
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        expected.insert("PATH", &path);
        assert_eq!(got, expected);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_program_inherits_no_open_file_of_the_vault() {
        let links = |folder: &str| -> Vec<String> {
            std::fs::read_dir(folder)
                .unwrap()
                .filter_map(|entry| std::fs::read_link(entry.unwrap().path()).ok())
                .map(|link| link.to_string_lossy().into_owned())
                .collect()
        };
        // An open store, and a connection as the one to the service.
        let (_surface, _, _store, _, store_root) = crate::tests::scoped_rig_with_db(173);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let _connection = tokio::net::TcpStream::connect(address).await.unwrap();
        let store = store_root.canonicalize().unwrap();
        let store = store.to_str().unwrap();
        let own = links("/proc/self/fd");
        assert!(own.iter().any(|link| link.starts_with(store)), "{own:?}");
        assert!(own.iter().any(|link| link.starts_with("socket:")));

        let root = folder("process");
        let body = "for file in /proc/$$/fd/*; do readlink \"$file\"; done >\"$0.files\"
            echo '{\"state\":\"none\"}'";
        let outcome = Program::new(stand_in(&root, body)).run().await.unwrap();
        assert_eq!(outcome.answer, Answer::None);
        let files = std::fs::read_to_string(root.join("stand-in.files")).unwrap();
        // The shell itself opens the script and the list.
        let script = root.canonicalize().unwrap().join("stand-in");
        let script = script.to_str().unwrap();
        assert!(files.lines().any(|link| link == "/dev/null"), "{files}");
        for link in files.lines() {
            assert!(
                link == "/dev/null" || link.starts_with("pipe:") || link.starts_with(script),
                "{files}"
            );
        }
    }
}

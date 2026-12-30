//! Drive a real controlling terminal for interactive CLI tests.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Ends a wait that would never end. It isn't a measurement: a machine that runs two test
/// programs at once may take seconds to start one more process.
const HANG_GUARD: Duration = Duration::from_secs(60);

/// Wait for each prompt before sending its answer. Hidden answers also wait for
/// terminal echo to be disabled, so the harness cannot echo a value before the
/// password widget has started reading it.
pub fn run(command: Command, steps: &[(&str, &[u8], bool)]) -> (ExitStatus, String) {
    let (status, terminal, _) = run_terminal(command, steps, false, HANG_GUARD, |_| {}, |_, _| {});
    (status, terminal)
}

/// As [`run`], for a command that waits for more than its prompts.
#[allow(dead_code)] // Only tests with another party in the conversation need it.
pub fn run_for(
    command: Command,
    steps: &[(&str, &[u8], bool)],
    deadline: Duration,
) -> (ExitStatus, String) {
    let (status, terminal, _) = run_terminal(command, steps, false, deadline, |_| {}, |_, _| {});
    (status, terminal)
}

/// Keep stdin and stderr on the terminal, but capture stdout separately.
/// Only use this for bounded receipts, which fit in the pipe without a reader.
#[allow(dead_code)] // Not all tests that include this helper need a separate stdout.
pub fn run_with_stdout(
    command: Command,
    steps: &[(&str, &[u8], bool)],
    deadline: Duration,
) -> (ExitStatus, String, Vec<u8>) {
    run_terminal(command, steps, true, deadline, |_| {}, |_, _| {})
}

/// Change the fixture after an input prompt appears, but before answering it.
#[allow(dead_code)] // Only tests that change a fixture during input need this driver.
pub fn run_with_stdout_before_answer(
    command: Command,
    steps: &[(&str, &[u8], bool)],
    deadline: Duration,
    before_answer: impl FnMut(usize),
) -> (ExitStatus, String, Vec<u8>) {
    run_terminal(command, steps, true, deadline, before_answer, |_, _| {})
}

/// Let a test share the controlling terminal with its simulated peer. Mark the
/// command as having an agent so terminal confirmation uses the PTY without
/// starting a real polkit agent.
#[cfg(target_os = "linux")]
#[allow(dead_code)] // Only tests observing terminal confirmation need this driver.
pub fn run_with_terminal_agent(
    command: Command,
    setup: impl FnOnce(&File, &File),
) -> (ExitStatus, String, Vec<u8>) {
    let mut shell = Command::new("/bin/sh");
    shell
        .arg("-c")
        .arg(format!(
            "export {}=$$; exec \"$@\"",
            subc_client_rs::terminal_confirm::AGENT_ENV
        ))
        .arg("ck-auth-terminal-confirm")
        .arg(command.get_program())
        .args(command.get_args());
    for (name, value) in command.get_envs() {
        if let Some(value) = value {
            shell.env(name, value);
        } else {
            shell.env_remove(name);
        }
    }
    if let Some(dir) = command.get_current_dir() {
        shell.current_dir(dir);
    }
    run_terminal(shell, &[], true, HANG_GUARD, |_| {}, setup)
}

#[cfg(target_os = "macos")]
fn stream_long_input(slave: &File) {
    let mut settings = std::mem::MaybeUninit::<libc::termios>::uninit();
    let fd = slave.as_raw_fd();
    // SAFETY: fd is a live PTY slave; settings points to writable storage.
    assert_eq!(unsafe { libc::tcgetattr(fd, settings.as_mut_ptr()) }, 0);
    // SAFETY: the successful call initialized settings.
    let mut settings = unsafe { settings.assume_init() };
    settings.c_lflag &= !libc::ICANON;
    settings.c_cc[libc::VMIN] = 1;
    settings.c_cc[libc::VTIME] = 0;
    // SAFETY: fd is a live PTY slave; settings is initialized.
    assert_eq!(unsafe { libc::tcsetattr(fd, libc::TCSANOW, &settings) }, 0);
}

#[cfg(target_os = "macos")]
fn input_drained(slave: &File) -> bool {
    let mut pending: libc::c_int = 0;
    // SAFETY: fd belongs to a live PTY slave and FIONREAD writes a c_int.
    assert_eq!(
        unsafe { libc::ioctl(slave.as_raw_fd(), libc::FIONREAD, &mut pending) },
        0
    );
    pending == 0
}

fn run_terminal(
    mut command: Command,
    steps: &[(&str, &[u8], bool)],
    pipe_stdout: bool,
    timeout: Duration,
    mut before_answer: impl FnMut(usize),
    setup: impl FnOnce(&File, &File),
) -> (ExitStatus, String, Vec<u8>) {
    let (mut master_fd, mut slave_fd) = (-1, -1);
    // SAFETY: both output pointers are valid; optional arguments request defaults.
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        },
        0,
        "openpty: {}",
        io::Error::last_os_error()
    );
    // SAFETY: openpty returned two distinct owned descriptors.
    let (mut master, slave) =
        unsafe { (File::from_raw_fd(master_fd), File::from_raw_fd(slave_fd)) };
    // A long scripted answer can fill macOS's line buffer before the newline
    // reaches the CLI. Let it read chunks immediately, without changing echo.
    #[cfg(target_os = "macos")]
    let long_input = steps.iter().any(|(_, answer, _)| answer.len() > 1024);
    #[cfg(target_os = "macos")]
    if long_input {
        stream_long_input(&slave);
    }
    for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
        // SAFETY: fd is owned by a live File.
        assert_ne!(
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
            -1
        );
    }
    // SAFETY: master is an open blocking PTY descriptor with no other status flags.
    assert_ne!(
        unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
        -1
    );
    // The harness keeps one slave descriptor open until it has read everything. On
    // macOS the last close of a PTY slave can discard output the master has not read
    // yet, so a CLI that prints an error and exits at once could otherwise leave an
    // empty screen. With this copy open, the child's exit is never the last close.
    let held_slave = slave.try_clone().unwrap();
    setup(&master, &slave);
    let stdout = if pipe_stdout {
        Stdio::piped()
    } else {
        Stdio::from(slave.try_clone().unwrap())
    };
    command
        .stdin(slave.try_clone().unwrap())
        .stdout(stdout)
        .stderr(slave);
    // SAFETY: after fork only async-signal-safe calls and nonallocating error
    // bookkeeping run. Stdin is already attached to the slave.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1
                || libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY as _, 0) == -1
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().expect("spawn terminal CLI");
    // Command retains Stdio handles after spawn; release all parent slave copies.
    drop(command);
    let deadline = Instant::now() + timeout;
    let mut bytes = Vec::new();
    let mut step = 0;
    let mut started = false;
    let mut written = 0;
    let mut prompt_start = 0;
    let mut status = None;
    loop {
        // Check for exit before reading. Once the child has exited, everything it
        // wrote is already queued on the PTY, so reading until the queue is empty
        // collects all of it.
        if status.is_none() {
            status = child.try_wait().expect("poll terminal CLI");
        }
        let mut buffer = [0; 4096];
        let drained = match master.read(&mut buffer) {
            Ok(0) => true,
            Ok(n) => {
                bytes.extend_from_slice(&buffer[..n]);
                false
            }
            // Linux reports EIO once every slave descriptor is closed. The harness
            // holds one until the loop ends, so this arm only guards an unexpected close.
            Err(error) if error.raw_os_error() == Some(libc::EIO) => true,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => true,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => false,
            Err(error) => panic!("read PTY: {error}"),
        };
        if status.is_some() {
            if drained {
                break;
            }
            continue;
        }
        if Instant::now() >= deadline {
            child.kill().expect("kill stuck terminal CLI");
            status = Some(child.wait().expect("reap stuck terminal CLI"));
        } else if let Some((prompt, answer, hidden)) = steps.get(step) {
            let seen = String::from_utf8_lossy(&bytes[prompt_start..]).contains(prompt);
            let echo_off = if *hidden {
                let mut termios = std::mem::MaybeUninit::<libc::termios>::uninit();
                // SAFETY: master is open and termios points to writable storage.
                assert_eq!(
                    unsafe { libc::tcgetattr(master.as_raw_fd(), termios.as_mut_ptr()) },
                    0
                );
                // SAFETY: successful tcgetattr initialized termios.
                unsafe { termios.assume_init() }.c_lflag & libc::ECHO == 0
            } else {
                true
            };
            if seen && echo_off {
                if !started {
                    before_answer(step);
                    started = true;
                }
                let remaining = &answer[written..];
                // Wait for the CLI to drain each chunk before filling the queue again.
                #[cfg(target_os = "macos")]
                let remaining = if long_input {
                    let chunk_len = if input_drained(&held_slave) {
                        remaining.len().min(256)
                    } else {
                        0
                    };
                    &remaining[..chunk_len]
                } else {
                    remaining
                };
                match master.write(remaining) {
                    Ok(n) => {
                        written += n;
                        if written == answer.len() {
                            step += 1;
                            started = false;
                            written = 0;
                            prompt_start = bytes.len();
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(error) => panic!("write PTY: {error}"),
                }
            }
        }
        let mut poll = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll points to one initialized descriptor. The timeout only
        // bounds waiting when a prompt has printed but echo has not yet changed.
        let result = unsafe { libc::poll(&mut poll, 1, 25) };
        assert!(result >= 0 || io::Error::last_os_error().kind() == io::ErrorKind::Interrupted);
    }
    drop(held_slave);
    let mut stdout = Vec::new();
    if let Some(mut pipe) = child.stdout.take() {
        pipe.read_to_end(&mut stdout).expect("read captured stdout");
    }
    (
        child.wait().expect("reap terminal CLI"),
        String::from_utf8_lossy(&bytes).into_owned(),
        stdout,
    )
}

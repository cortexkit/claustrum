//! Drive a real Windows console for interactive CLI tests.

use std::io::{Read, Write};
use std::process::Command;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use subc_os::windows_console_test::restore_ctrl_c;

/// This only stops a real hang; it isn't a speed check.
pub const HANG_GUARD: Duration = Duration::from_secs(120);

/// What a person can read of a console's output. The console draws with escape codes: those
/// that move or erase stand between two pieces of text, so they become a space.
fn readable(shown: &[u8]) -> String {
    let shown = String::from_utf8_lossy(shown);
    let mut text = String::new();
    let mut rest = shown.chars();
    while let Some(next) = rest.next() {
        if next != '\x1b' {
            text.push(next);
            continue;
        }
        match rest.next() {
            Some('[') => {
                let last = rest.find(|c| matches!(c, '@'..='~'));
                if !matches!(last, Some('m' | 'h' | 'l') | None) {
                    text.push(' ');
                }
            }
            // The window title.
            Some(']') => {
                rest.find(|c| *c == '\x07');
            }
            _ => {}
        }
    }
    text
}

/// The next piece of output, or `None` at its end.
pub fn next<T>(output: &Receiver<T>, deadline: Instant) -> Result<Option<T>, &'static str> {
    match output.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(piece) => Ok(Some(piece)),
        Err(RecvTimeoutError::Disconnected) => Ok(None),
        Err(RecvTimeoutError::Timeout) => Err("the command shows nothing more"),
    }
}

/// A command in a pseudo console.
pub struct Console {
    child: Box<dyn Child + Send + Sync>,
    /// `None` once the console is closed, which also ends its programs.
    master: Option<Box<dyn MasterPty + Send>>,
    keys: Box<dyn Write + Send>,
    output: Receiver<Vec<u8>>,
    shown: Vec<u8>,
    /// How much of `shown` belongs to earlier steps.
    done: usize,
}

impl Console {
    pub fn start(command: &Command) -> Self {
        // A build machine can start programs so that they ignore Ctrl-C.
        restore_ctrl_c().unwrap();
        // Wide enough that no line wraps, not even a sign-in link or 24 words.
        let pty = native_pty_system()
            .openpty(PtySize {
                rows: 60,
                cols: 1000,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();
        let mut builder = CommandBuilder::new(command.get_program());
        builder.args(command.get_args());
        builder.cwd(std::env::current_dir().unwrap());
        for (name, value) in command.get_envs() {
            match value {
                Some(value) => builder.env(name, value),
                None => builder.env_remove(name),
            }
        }
        let mut reader = pty.master.try_clone_reader().unwrap();
        let (sender, output) = mpsc::channel();
        // It reads to the end even when nobody listens: closing a console waits for that.
        thread::spawn(move || {
            let mut buffer = [0; 4096];
            while let Ok(read @ 1..) = reader.read(&mut buffer) {
                let _ = sender.send(buffer[..read].to_vec());
            }
        });
        let mut keys = pty.master.take_writer().unwrap();
        // A new console first asks where the cursor is, and waits for the answer.
        keys.write_all(b"\x1b[1;1R").unwrap();
        let child = pty.slave.spawn_command(builder).unwrap();
        Self {
            child,
            master: Some(pty.master),
            keys,
            output,
            shown: Vec::new(),
            done: 0,
        }
    }

    fn text(&self) -> String {
        readable(&self.shown[self.done..])
    }

    /// Wait for `needle` in what was shown since the last call.
    pub fn until(&mut self, needle: &str) -> String {
        let deadline = Instant::now() + HANG_GUARD;
        loop {
            let text = self.text();
            if text.contains(needle) {
                self.done = self.shown.len();
                return text;
            }
            match next(&self.output, deadline) {
                Ok(Some(piece)) => self.shown.extend(piece),
                end => panic!("{end:?} instead of {needle:?}: {text}"),
            }
        }
    }

    pub fn press(&mut self, keys: &str) {
        self.keys.write_all(keys.as_bytes()).unwrap();
        self.keys.flush().unwrap();
    }

    /// Wait until the program ends by itself. Returns its exit code and everything shown.
    pub fn finish(mut self) -> (u32, String) {
        let deadline = Instant::now() + HANG_GUARD;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                self.shown.extend(self.output.try_iter().flatten());
                panic!("the command still waits for a key: {}", self.text());
            }
            thread::sleep(Duration::from_millis(10));
        };
        drop(self.master.take());
        while let Some(piece) = next(&self.output, deadline).unwrap() {
            self.shown.extend(piece);
        }
        self.done = 0;
        (status.exit_code(), self.text())
    }
}

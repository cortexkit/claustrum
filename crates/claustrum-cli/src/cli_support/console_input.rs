//! The only reader of the Windows console for browser sign-ins, the question after them
//! and everything that is typed without being shown.
//!
//! A read of the console can't be interrupted. When the browser finishes a sign-in, the
//! read that waited for a pasted code therefore stays behind and takes the next key. A
//! question that started its own read would compete with it, and the person would have to
//! answer twice. So one thread reads single keys, one only when somebody asks for it, and
//! whoever asks next gets the key that the waiting read brings.
//!
//! Nothing here shows what is typed; each caller decides that. Hidden prompts don't use
//! the `console` library's own line reader, for two reasons: after a browser sign-in it
//! would lose its first key to the waiting read, and it ignores Backspace, so a corrected
//! typing mistake would stay in the password without a sign.

use std::io;
use std::sync::mpsc::{channel, Sender};

use console::{Key, Term};
use dialoguer::theme::{SimpleTheme, Theme};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
use tokio::sync::Mutex;

struct Reader {
    wanted: Sender<()>,
    keys: UnboundedReceiver<io::Result<Key>>,
    /// A key was asked for and nobody has taken it yet.
    waiting: bool,
}

static READER: Mutex<Option<Reader>> = Mutex::const_new(None);

impl Reader {
    fn start() -> Self {
        let (wanted, requests) = channel();
        let (found, keys) = unbounded_channel();
        std::thread::spawn(move || {
            while requests.recv().is_ok() {
                if found
                    .send(output().and_then(|term| term.read_key()))
                    .is_err()
                {
                    break;
                }
            }
        });
        Self {
            wanted,
            keys,
            waiting: false,
        }
    }
}

/// The next key. A caller that stops waiting loses nothing: the next caller gets the key.
/// Ctrl-C isn't among the keys. It arrives as a signal, which ends the command unless
/// something listens for it.
pub(crate) async fn next_key() -> io::Result<Key> {
    let ended = || io::Error::other("the console reader ended");
    let mut reader = READER.lock().await;
    let reader = reader.get_or_insert_with(Reader::start);
    if !reader.waiting {
        reader.wanted.send(()).map_err(|_| ended())?;
        reader.waiting = true;
    }
    let key = reader.keys.recv().await.ok_or_else(ended)?;
    reader.waiting = false;
    key
}

/// The console that shows the line break after a hidden line.
///
/// Without one, not even a key can be read here, so a sign-in must not wait for a paste.
pub(crate) fn output() -> io::Result<Term> {
    [Term::stdout(), Term::stderr()]
        .into_iter()
        .find(Term::is_term)
        .ok_or_else(|| io::Error::other("hidden callback input needs a console output"))
}

/// A line that is typed or pasted without being shown. Dropping it forgets an unfinished
/// line, so that a half-typed code never answers a later question.
#[derive(Default)]
pub(crate) struct HiddenLine {
    typed: String,
}

impl HiddenLine {
    /// A caller that stops waiting can call this again and goes on with the same line.
    pub(crate) async fn read(&mut self) -> io::Result<String> {
        while type_key(&mut self.typed, next_key().await?) {}
        output()?.write_line("")?;
        Ok(std::mem::take(&mut self.typed))
    }
}

/// Add a key to a line that isn't shown. False when the key ended the line.
fn type_key(line: &mut String, key: Key) -> bool {
    match key {
        Key::Enter => return false,
        Key::Backspace => {
            line.pop();
        }
        Key::Char(typed) => line.push(typed),
        // Words copied from a table have tabs between them.
        Key::Tab => line.push('\t'),
        _ => {}
    }
    true
}

/// Add one typed line to `line`, without its end and without showing anything, also no
/// line break.
pub(crate) fn read_hidden_line(line: &mut String) -> io::Result<()> {
    // Some callers already run in an async command, where this thread can't wait for a
    // second runtime.
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                crate::tokio_block_on(async {
                    while type_key(line, next_key().await?) {}
                    Ok::<(), io::Error>(())
                })
            })
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("the console reader ended")))
    })
}

/// `dialoguer::Password`, drawn the same way, but answered with keys from this module's
/// reader.
pub(crate) fn password(
    theme: &dyn Theme,
    prompt: &str,
    allow_empty: bool,
) -> dialoguer::Result<String> {
    let term = Term::stderr();
    if !term.is_term() {
        return Err(io::Error::new(io::ErrorKind::NotConnected, "not a terminal").into());
    }
    let mut text = String::new();
    theme
        .format_password_prompt(&mut text, prompt)
        .map_err(io::Error::other)?;
    let mut value = String::new();
    let mut lines = 0;
    loop {
        term.write_str(&text)?;
        read_hidden_line(&mut value)?;
        term.write_line("")?;
        lines += 1;
        if allow_empty || !value.is_empty() {
            break;
        }
    }
    let mut done = String::new();
    theme
        .format_password_prompt_selection(&mut done, prompt)
        .map_err(io::Error::other)?;
    term.clear_last_lines(lines)?;
    term.write_line(&done)?;
    Ok(value)
}

/// `dialoguer::Confirm` with No as the default, drawn the same way, but answered with keys
/// from this module's reader.
pub(crate) fn confirm(question: &str) -> dialoguer::Result<bool> {
    let term = Term::stderr();
    if !term.is_term() {
        return Err(io::Error::new(io::ErrorKind::NotConnected, "not a terminal").into());
    }
    let draw = |write: &dyn Fn(&mut String) -> std::fmt::Result| {
        let mut text = String::new();
        write(&mut text).map(|()| text).map_err(io::Error::other)
    };
    term.write_str(&draw(&|text| {
        SimpleTheme.format_confirm_prompt(text, question, Some(false))
    })?)?;
    term.hide_cursor()?;
    let yes = loop {
        match crate::tokio_block_on(next_key())? {
            Key::Char('y' | 'Y') => break true,
            Key::Char('n' | 'N') | Key::Enter => break false,
            _ => {}
        }
    };
    term.clear_line()?;
    term.write_line(&draw(&|text| {
        SimpleTheme.format_confirm_prompt_selection(text, question, Some(yes))
    })?)?;
    term.show_cursor()?;
    Ok(yes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(keys: &[Key]) -> (String, usize) {
        let mut line = String::new();
        let read = keys
            .iter()
            .take_while(|key| type_key(&mut line, (*key).clone()))
            .count();
        (line, read)
    }

    #[test]
    fn a_hidden_line_takes_back_a_whole_character_and_keeps_tabs() {
        use Key::*;
        let keys = [
            Backspace,
            Char('a'),
            Char('ü'),
            Backspace,
            ArrowLeft,
            Tab,
            Char('€'),
            Enter,
            Char('x'),
        ];
        assert_eq!(typed(&keys), ("a\t€".into(), 7));
    }
}

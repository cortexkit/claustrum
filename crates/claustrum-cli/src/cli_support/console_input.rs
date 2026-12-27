//! The only reader of the Windows console for browser sign-ins, the question after them
//! and everything that is typed without being shown.
//!
//! A blocking read can't be interrupted. When a browser or Ctrl-C can end a prompt,
//! read only events already in the console. That leaves no background read to steal
//! the next answer or hand over part of a pasted code as a yes or a no.
//!
//! Nothing here shows what is typed; each caller decides that. Hidden prompts don't use
//! the `console` library's line reader because it ignores Backspace.

use std::io;
use std::time::Duration;

use console::{Key, Term};
use crossterm_winapi::{Console, Handle, InputRecord};
use dialoguer::theme::{SimpleTheme, Theme};

/// Windows may combine several repeats of a held key into one event. Apply them
/// to the current line only: a held Enter must never answer the next prompt.
struct Keystroke {
    key: Key,
    count: u16,
}

impl Keystroke {
    fn type_into(self, line: &mut String) -> bool {
        (0..self.count).all(|_| type_key(line, self.key.clone()))
    }
}

fn input() -> io::Result<Console> {
    output()?;
    Ok(Console::from(Handle::input_handle()?))
}

/// A callback can win while part of a paste is still queued in Windows.
/// Discard that input *before* showing a new question, never after it.
pub(crate) fn begin_question() -> io::Result<()> {
    input()?.read_console_input()?;
    Ok(())
}

#[derive(Default)]
struct Decoder {
    high: Option<(u16, u16)>,
}

/// A Windows pseudo console can paste a character outside the keyboard layout
/// as an Alt code. Its text arrives only on release of Alt. `Term::read_key`
/// skips all releases, silently changing even two matching password entries.
impl Decoder {
    fn decode(&mut self, record: InputRecord) -> io::Result<Option<Keystroke>> {
        const VK_MENU: u16 = 0x12;
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid console input");
        let InputRecord::KeyEvent(event) = record else {
            return Ok(None);
        };
        if event.u_char == 0 || (!event.key_down && event.virtual_key_code != VK_MENU) {
            return Ok(None);
        }
        let unit = event.u_char;
        let count = event.repeat_count.max(1);
        let character = if let Some((first, repeats)) = self.high.take() {
            if count != repeats {
                return Err(invalid());
            }
            char::decode_utf16([first, unit])
                .next()
                .and_then(Result::ok)
        } else if (0xd800..=0xdbff).contains(&unit) {
            self.high = Some((unit, count));
            return Ok(None);
        } else {
            char::from_u32(u32::from(unit))
        };
        // Never put a code unit from hidden input into the diagnostic.
        let key = match character.ok_or_else(invalid)? {
            '\r' => Key::Enter,
            '\t' => Key::Tab,
            '\x08' => Key::Backspace,
            '\x1b' => Key::Escape,
            c => Key::Char(c),
        };
        Ok(Some(Keystroke { key, count }))
    }

    fn blocking(&mut self, input: &Console) -> io::Result<Keystroke> {
        loop {
            if let Some(stroke) = self.decode(input.read_single_input_event()?)? {
                return Ok(stroke);
            }
        }
    }

    async fn interruptible(&mut self, input: &Console) -> io::Result<Keystroke> {
        loop {
            while input.number_of_console_input_events()? == 0 {
                tokio::time::sleep(Duration::from_millis(16)).await;
            }
            if let Some(stroke) = self.decode(input.read_single_input_event()?)? {
                return Ok(stroke);
            }
        }
    }
}

/// Ctrl-C arrives separately as a signal.
pub(crate) async fn next_key() -> io::Result<Key> {
    Ok(Decoder::default().interruptible(&input()?).await?.key)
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
    decoder: Decoder,
}

impl HiddenLine {
    /// A caller that stops waiting can call this again and goes on with the same line.
    pub(crate) async fn read(&mut self) -> io::Result<String> {
        let input = input()?;
        while self
            .decoder
            .interruptible(&input)
            .await?
            .type_into(&mut self.typed)
        {}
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
    let input = input()?;
    let mut decoder = Decoder::default();
    while decoder.blocking(&input)?.type_into(line) {}
    Ok(())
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
    let input = input()?;
    let mut decoder = Decoder::default();
    begin_question()?;
    term.write_str(&draw(&|text| {
        SimpleTheme.format_confirm_prompt(text, question, Some(false))
    })?)?;
    term.hide_cursor()?;
    let yes = loop {
        match decoder.blocking(&input)?.key {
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
    fn a_repeated_key_edits_the_whole_character_and_ends_only_one_line() {
        let mut line = String::new();
        let mut enter = |key, count| Keystroke { key, count }.type_into(&mut line);
        assert!(enter(Key::Char('🙂'), 3));
        assert!(enter(Key::Backspace, 2));
        assert!(enter(Key::Char('€'), 2));
        assert!(!enter(Key::Enter, 2));
        assert_eq!(line, "🙂€€");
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

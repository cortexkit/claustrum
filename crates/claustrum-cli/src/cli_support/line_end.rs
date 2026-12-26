//! The end of a line in what a person pipes in or keeps in a file.
//!
//! A Windows editor or shell ends a line with `\r\n`. That counts exactly like `\n`. A
//! carriage return anywhere else belongs to the value: nobody may change the inside of a
//! secret without a word.

/// `bytes` without the one line end that they may finish with.
pub(crate) fn cut_bytes(bytes: &[u8]) -> &[u8] {
    match bytes {
        [text @ .., b'\r', b'\n'] | [text @ .., b'\n'] => text,
        text => text,
    }
}

/// `text` without the one line end that it may finish with.
pub(crate) fn cut(text: &str) -> &str {
    &text[..cut_bytes(text.as_bytes()).len()]
}

/// The lines of `text`, as `text.split('\n')` counts them: after a line end there is
/// another line, which may be empty.
pub(crate) fn lines(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(text);
    std::iter::from_fn(move || {
        let text = rest?;
        let end = text.find('\n').map(|at| at + 1);
        rest = end.map(|end| &text[end..]);
        Some(cut(&text[..end.unwrap_or(text.len())]))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_line_end_is_cut_and_no_other_carriage_return() {
        for (text, left) in [
            ("key\n", "key"),
            ("key\r\n", "key"),
            ("key", "key"),
            ("key\r", "key\r"),
            ("key\n\r", "key\n\r"),
            ("k\rey\r\r\n", "k\rey\r"),
            ("key\r\n\r\n", "key\r\n"),
            ("\r\n", ""),
            ("", ""),
        ] {
            assert_eq!(cut(text), left, "{text:?}");
        }
    }

    #[test]
    fn both_line_ends_split_the_same_lines() {
        for text in ["", "a", "a\n", "a\nb", "a\n\nb\n", "\n"] {
            let expected: Vec<_> = text.split('\n').collect();
            assert_eq!(lines(text).collect::<Vec<_>>(), expected, "{text:?}");
            let windows = text.replace('\n', "\r\n");
            assert_eq!(lines(&windows).collect::<Vec<_>>(), expected, "{windows:?}");
        }
        assert_eq!(lines("a\rb\r\nc\r").collect::<Vec<_>>(), ["a\rb", "c\r"]);
    }
}

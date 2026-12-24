use std::{fmt, io};

use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::{bip39_english::ENGLISH, key::RecoveryWords, RecoveryKey, SECRET_BYTES};

const WORD_COUNT: usize = 24;
const WORD_BITS: usize = 11;
const PACKED_BYTES: usize = SECRET_BYTES + 1;
const LONGEST_WORD_BYTES: usize = 8;

/// The words, or the PRF output used on a file, are not the right ones.
///
/// It says nothing about which word was wrong and keeps none of the input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryInputInvalid;

impl fmt::Display for RecoveryInputInvalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("recovery_input_invalid")
    }
}

impl std::error::Error for RecoveryInputInvalid {}

/// Encode the key as 24 lowercase English BIP39 words. This encodes entropy
/// and its checksum only; there is no BIP39 seed derivation.
pub fn encode_words(key: &RecoveryKey) -> RecoveryWords {
    let mut packed = Zeroizing::new([0; PACKED_BYTES]);
    packed[..SECRET_BYTES].copy_from_slice(key.expose());
    packed[SECRET_BYTES] = checksum(key.expose());

    // Reserve room for every word so growing the string never abandons a copy.
    let mut words = String::with_capacity(WORD_COUNT * (LONGEST_WORD_BYTES + 1) - 1);
    for word in 0..WORD_COUNT {
        let start = word * WORD_BITS;
        let index = (start..start + WORD_BITS).fold(0, |index, bit| {
            let value = (packed[bit / 8] >> (7 - bit % 8)) & 1;
            (index << 1) | usize::from(value)
        });
        if word != 0 {
            words.push(' ');
        }
        words.push_str(ENGLISH[index]);
    }
    RecoveryWords(Zeroizing::new(words))
}

/// Read a recovery key from words that a person typed or pasted into one text field.
///
/// Upper and lower case and any white space between the words are accepted. The text must
/// hold exactly 24 words of the list with the right checksum. The caller owns `text` and
/// should wipe it.
pub fn parse_words(text: &str) -> Result<RecoveryKey, RecoveryInputInvalid> {
    let mut text = Some(text);
    read_words(|line| {
        let text = text.take().unwrap_or_default();
        line.push_str(text);
        Ok(text.len())
    })
}

/// Read a recovery key using the caller's no-echo line reader. The callback
/// fills an empty string with one line and returns the number of bytes read,
/// with `Ok(0)` denoting EOF. Blank lines must return a nonzero count. The
/// reader stops after the first line that brings the count to at least 24.
pub fn read_words(
    mut read_hidden_line: impl FnMut(&mut String) -> io::Result<usize>,
) -> Result<RecoveryKey, RecoveryInputInvalid> {
    let mut packed = Zeroizing::new([0; PACKED_BYTES]);
    let mut count = 0;
    let mut known_words = true;
    let mut line = Zeroizing::new(String::new());
    while count < WORD_COUNT {
        if read_hidden_line(&mut line).map_err(|_| RecoveryInputInvalid)? == 0 {
            break;
        }
        for token in line.split_whitespace() {
            if count == WORD_COUNT {
                return Err(RecoveryInputInvalid);
            }
            match ENGLISH.binary_search_by(|word| {
                word.bytes()
                    .cmp(token.bytes().map(|b| b.to_ascii_lowercase()))
            }) {
                Ok(index) => {
                    for offset in 0..WORD_BITS {
                        let bit = count * WORD_BITS + offset;
                        let value = ((index >> (WORD_BITS - 1 - offset)) & 1) as u8;
                        packed[bit / 8] |= value << (7 - bit % 8);
                    }
                }
                Err(_) => known_words = false,
            }
            count += 1;
        }
        line.zeroize();
    }

    let entropy = &packed[..SECRET_BYTES];
    if count != WORD_COUNT || !known_words || checksum(entropy) != packed[SECRET_BYTES] {
        return Err(RecoveryInputInvalid);
    }
    Ok(RecoveryKey::new(
        entropy.try_into().expect("fixed recovery entropy length"),
    ))
}

fn checksum(entropy: &[u8]) -> u8 {
    let mut digest = Sha256::digest(entropy);
    let first_byte = digest[0];
    digest[..].zeroize();
    first_byte
}

#[cfg(test)]
mod tests {
    use super::*;

    // The test vectors linked from BIP-0039:
    // https://github.com/trezor/python-mnemonic/blob/v0.21/vectors.json
    const REFERENCE_PHRASE: &str = "hamster diagram private dutch cause delay private meat slide \
        toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length";
    const REFERENCE_ENTROPY: [u8; 32] = [
        0x68, 0xa7, 0x9e, 0xac, 0xa2, 0x32, 0x48, 0x73, 0xea, 0xcc, 0x50, 0xcb, 0x9c, 0x6e, 0xca,
        0x8c, 0xc6, 0x8e, 0xa5, 0xd9, 0x36, 0xf9, 0x87, 0x87, 0xc6, 0x0c, 0x7e, 0xbc, 0x74, 0xe6,
        0xce, 0x7c,
    ];

    fn from_lines(lines: &[&str]) -> Result<RecoveryKey, RecoveryInputInvalid> {
        let mut lines = lines.iter();
        read_words(|line| {
            if let Some(text) = lines.next() {
                line.push_str(text);
                line.push('\n');
            }
            Ok(line.len())
        })
    }

    #[test]
    fn english_list_matches_the_upstream_file() {
        let mut hasher = Sha256::new();
        for &word in &ENGLISH {
            assert!(word.len() <= LONGEST_WORD_BYTES);
            hasher.update(word);
            hasher.update(b"\n");
        }
        assert_eq!(
            format!("{:x}", hasher.finalize()),
            "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
        );
    }

    #[test]
    fn words_are_the_bip39_reference_entropy_encoding() {
        let key = RecoveryKey::new(REFERENCE_ENTROPY);
        let phrase = encode_words(&key);
        assert!(phrase.expose() == REFERENCE_PHRASE);
        assert_eq!(parse_words(REFERENCE_PHRASE), Ok(key.clone()));
        assert_eq!(from_lines(&[REFERENCE_PHRASE]), Ok(key));
        assert_eq!(format!("{phrase:?}"), "<redacted>");
    }

    #[test]
    fn read_words_handles_mixed_case_and_unicode_whitespace_across_lines() {
        let prefix = "\tHAMSTER DiagRam\u{2003}private DUTCH cause delay private meat slide";
        let rest = "toddler razor book happy fancy gospel tennis maple dilemma loan word \
                    shrug inflict delay length\r\n";
        let mut lines = [prefix, "\n", rest].into_iter();
        let key = read_words(|line| {
            assert!(line.is_empty());
            line.push_str(lines.next().expect("stop at 24 words"));
            Ok(line.len())
        });
        assert_eq!(key, Ok(RecoveryKey::new(REFERENCE_ENTROPY)));
        assert_eq!(lines.next(), None);
    }

    #[test]
    fn read_words_rejects_bad_counts_unknown_words_and_wrong_checksum() {
        let (prefix, _) = REFERENCE_PHRASE.rsplit_once(' ').unwrap();
        let too_many = format!("{REFERENCE_PHRASE} abandon");
        let unknown_word = format!("{prefix} not-a-bip39-word");
        // All 264 bits are zero, but SHA-256 of 32 zero bytes starts with 0x66.
        let wrong_checksum = "abandon ".repeat(24);

        assert_eq!(RecoveryInputInvalid.to_string(), "recovery_input_invalid");
        for invalid in ["", prefix, &too_many, &unknown_word, &wrong_checksum] {
            assert_eq!(from_lines(&[invalid]), Err(RecoveryInputInvalid));
            assert_eq!(parse_words(invalid), Err(RecoveryInputInvalid));
        }
    }

    #[test]
    fn parse_words_uses_a_short_text_only_once() {
        // Find twelve words that form a valid phrase when they are read twice.
        let half = ENGLISH
            .iter()
            .map(|last| format!("{}{last}", "abandon ".repeat(11)))
            .find(|half| parse_words(&format!("{half} {half}")).is_ok())
            .expect("one in 256 endings has the right checksum");
        assert_eq!(parse_words(&half), Err(RecoveryInputInvalid));
    }

    #[test]
    fn read_words_does_not_expose_a_reader_error() {
        let result = read_words(|line| {
            line.push_str("not-for-display");
            Err(io::Error::other("not-for-display"))
        });
        assert_eq!(result, Err(RecoveryInputInvalid));
        assert_eq!(format!("{result:?}"), "Err(RecoveryInputInvalid)");
    }
}

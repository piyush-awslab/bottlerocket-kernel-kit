use crate::Error;
use alloc::{string::String, vec::Vec};

pub(super) struct Line {
    pub(super) words: Vec<String>,
    pub(super) number: usize,
}

pub(super) fn lines(text: &str) -> Result<Vec<Line>, Error> {
    let mut lines = Vec::new();
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut comment = false;
    let mut chars = text.chars().peekable();
    let mut line = 1;
    let mut statement_line = 1;
    while let Some(ch) = chars.next() {
        if comment && ch != '\n' {
            continue;
        }
        match ch {
            '\\' if chars.peek() == Some(&'\n') => {
                chars.next();
                line += 1;
            }
            '\\' | '\'' | '`' | ';' => return Err(Error::Syntax { line }),
            '"' => {
                quoted = !quoted;
                word.push(ch);
            }
            '\n' if quoted => return Err(Error::Syntax { line }),
            '\n' => {
                flush_word(&mut words, &mut word);
                if !words.is_empty() {
                    lines.push(Line {
                        words: core::mem::take(&mut words),
                        number: statement_line,
                    });
                }
                line += 1;
                statement_line = line;
                comment = false;
            }
            '#' if !quoted && word.is_empty() => comment = true,
            ' ' | '\t' | '\r' if !quoted => flush_word(&mut words, &mut word),
            _ => word.push(ch),
        }
    }
    if quoted {
        return Err(Error::Syntax { line });
    }
    flush_word(&mut words, &mut word);
    if !words.is_empty() {
        lines.push(Line {
            words,
            number: statement_line,
        });
    }
    Ok(lines)
}

fn flush_word(words: &mut Vec<String>, word: &mut String) {
    if !word.is_empty() {
        words.push(core::mem::take(word));
    }
}

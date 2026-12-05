//! Strict dotenv parsing with multiline quoted values and conservative unsafe-input rejection.

use std::collections::{BTreeMap, BTreeSet};

use crate::modules::project::model::{
    MAX_ENV_VALUE_BYTES, MAX_VARIABLES_PER_ENVIRONMENT, valid_environment_variable_name,
};

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub(crate) enum DotenvParseError {
    #[error("dotenv input exceeds the 1 MiB bound")]
    TooLarge,
    #[error("dotenv input is not valid UTF-8")]
    InvalidUtf8,
    #[error("line {line}: invalid variable name")]
    InvalidName { line: usize },
    #[error("line {line}: malformed assignment")]
    MalformedAssignment { line: usize },
    #[error("line {line}: unterminated quoted value")]
    UnterminatedQuote { line: usize },
    #[error("line {line}: unsupported interpolation")]
    UnsupportedInterpolation { line: usize },
    #[error("duplicate variable `{name}`")]
    Duplicate { name: String },
    #[error("dotenv variable count exceeds the per-environment bound")]
    TooManyVariables,
    #[error("line {line}: value exceeds the per-variable bound or contains NUL")]
    InvalidValue { line: usize },
}

fn strip_inline_comment(raw: &str) -> &str {
    let mut escaped = false;
    let mut previous_whitespace = true;
    for (index, character) in raw.char_indices() {
        if character == '#' && previous_whitespace && !escaped {
            return &raw[..index];
        }
        previous_whitespace = character.is_whitespace();
        escaped = character == '\\' && !escaped;
        if character != '\\' {
            escaped = false;
        }
    }
    raw
}

fn parse_double_quoted(
    lines: &[&str],
    index: &mut usize,
    initial: &str,
) -> Result<(String, usize), DotenvParseError> {
    let start_line = *index + 1;
    let mut text = initial.to_owned();
    let mut output = String::new();
    loop {
        let chars = text.char_indices().collect::<Vec<_>>();
        let mut cursor = 0;
        while cursor < chars.len() {
            let (_, character) = chars[cursor];
            if character == '"' {
                let trailing = chars
                    .get(cursor + 1)
                    .map_or("", |_| &text[chars[cursor + 1].0..]);
                if strip_inline_comment(trailing).trim().is_empty() {
                    return Ok((output, *index));
                }
                return Err(DotenvParseError::MalformedAssignment { line: start_line });
            }
            if character == '\\' {
                cursor += 1;
                let Some((_, escaped)) = chars.get(cursor).copied() else {
                    output.push('\\');
                    break;
                };
                output.push(match escaped {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    '\\' => '\\',
                    '"' => '"',
                    '$' => '$',
                    other => other,
                });
            } else {
                output.push(character);
            }
            cursor += 1;
        }
        *index += 1;
        let Some(next) = lines.get(*index) else {
            return Err(DotenvParseError::UnterminatedQuote { line: start_line });
        };
        output.push('\n');
        (*next).clone_into(&mut text);
    }
}

fn parse_single_quoted(
    lines: &[&str],
    index: &mut usize,
    initial: &str,
) -> Result<(String, usize), DotenvParseError> {
    let start_line = *index + 1;
    let mut text = initial.to_owned();
    let mut output = String::new();
    loop {
        if let Some(position) = text.find('\'') {
            output.push_str(&text[..position]);
            let trailing = &text[position + 1..];
            if strip_inline_comment(trailing).trim().is_empty() {
                return Ok((output, *index));
            }
            return Err(DotenvParseError::MalformedAssignment { line: start_line });
        }
        output.push_str(&text);
        *index += 1;
        let Some(next) = lines.get(*index) else {
            return Err(DotenvParseError::UnterminatedQuote { line: start_line });
        };
        output.push('\n');
        (*next).clone_into(&mut text);
    }
}

/// Parses one bounded dotenv document. Values are never interpolated and never
/// executed. `export` prefixes are accepted as syntax, not authority.
pub(crate) fn parse_dotenv(input: &[u8]) -> Result<BTreeMap<String, String>, DotenvParseError> {
    if input.len() > MAX_ENV_VALUE_BYTES {
        return Err(DotenvParseError::TooLarge);
    }
    let text = std::str::from_utf8(input).map_err(|_| DotenvParseError::InvalidUtf8)?;
    let lines = text.lines().collect::<Vec<_>>();
    let mut output = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut index = 0;
    while index < lines.len() {
        let original = lines[index];
        let line_number = index + 1;
        let trimmed = original.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            index += 1;
            continue;
        }
        let content = trimmed
            .strip_prefix("export ")
            .map_or(trimmed, |rest| rest.trim_start());
        let Some(equal) = content.find('=') else {
            return Err(DotenvParseError::MalformedAssignment { line: line_number });
        };
        let name = content[..equal].trim();
        if !valid_environment_variable_name(name) {
            return Err(DotenvParseError::InvalidName { line: line_number });
        }
        if !seen.insert(name.to_ascii_lowercase()) {
            return Err(DotenvParseError::Duplicate {
                name: name.to_owned(),
            });
        }
        let remainder = content[equal + 1..].trim_start();
        let value = if let Some(rest) = remainder.strip_prefix('"') {
            parse_double_quoted(&lines, &mut index, rest)?.0
        } else if let Some(rest) = remainder.strip_prefix('\'') {
            parse_single_quoted(&lines, &mut index, rest)?.0
        } else {
            strip_inline_comment(remainder).trim_end().to_owned()
        };
        if value.len() > MAX_ENV_VALUE_BYTES || value.contains('\0') {
            return Err(DotenvParseError::InvalidValue { line: line_number });
        }
        if value.contains("${") || value.contains("$(") {
            return Err(DotenvParseError::UnsupportedInterpolation { line: line_number });
        }
        output.insert(name.to_owned(), value);
        index += 1;
        if output.len() > MAX_VARIABLES_PER_ENVIRONMENT {
            return Err(DotenvParseError::TooManyVariables);
        }
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::{DotenvParseError, parse_dotenv};

    #[test]
    fn multiline_and_comments_parse_without_interpolation() {
        let parsed =
            parse_dotenv(b"# hi\nA=one # trailing\nexport B='x\ny'\nC=\"line\\nnext\"\nEMPTY=\n")
                .unwrap();
        assert_eq!(parsed["A"], "one");
        assert_eq!(parsed["B"], "x\ny");
        assert_eq!(parsed["C"], "line\nnext");
        assert_eq!(parsed["EMPTY"], "");
    }

    #[test]
    fn interpolation_and_duplicates_fail_closed() {
        assert!(matches!(
            parse_dotenv(b"A=${B}"),
            Err(DotenvParseError::UnsupportedInterpolation { .. })
        ));
        assert!(matches!(
            parse_dotenv(b"A=1\na=2"),
            Err(DotenvParseError::Duplicate { .. })
        ));
    }
}

//! Small text helpers shared by the providers.
//!
//! All ranges handed to the host are UTF-16 based (like LSP), while the
//! scanners work on bytes. The conversions live here.

use openidea_plugin::{Position, Range};

/// Byte offsets where every line starts.
pub fn line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for (i, b) in text.bytes().enumerate() {
        if b == b'\n' {
            starts.push(i + 1);
        }
    }
    starts
}

pub fn line_of(starts: &[usize], offset: usize) -> usize {
    match starts.binary_search(&offset) {
        Ok(line) => line,
        Err(next) => next.saturating_sub(1),
    }
}

pub fn position(text: &str, starts: &[usize], offset: usize) -> Position {
    let mut offset = offset.min(text.len());
    while offset > 0 && !text.is_char_boundary(offset) {
        offset -= 1;
    }
    let line = line_of(starts, offset);
    let start = starts[line];
    let character = text[start..offset].encode_utf16().count() as u32;
    Position {
        line: line as u32,
        character,
    }
}

pub fn range(text: &str, starts: &[usize], start: usize, end: usize) -> Range {
    Range {
        start: position(text, starts, start),
        end: position(text, starts, end),
    }
}

/// Byte offset of a UTF-16 position, clamped into the line.
pub fn offset(text: &str, starts: &[usize], at: Position) -> usize {
    let line = at.line as usize;
    if line >= starts.len() {
        return text.len();
    }
    let start = starts[line];
    let mut end = starts
        .get(line + 1)
        .map(|&next| next.saturating_sub(1).max(start))
        .unwrap_or(text.len());
    if end > start && text.as_bytes().get(end - 1) == Some(&b'\r') {
        end -= 1;
    }
    let mut utf16 = 0u32;
    for (i, ch) in text[start..end].char_indices() {
        if utf16 >= at.character {
            return start + i;
        }
        utf16 += ch.len_utf16() as u32;
    }
    end
}

pub fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

pub fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// The identifier-like word around `at`, ignoring dots so `foo.bar` yields
/// `bar`; useful for hovers.
pub fn word_at(text: &str, at: Position) -> Option<(usize, usize, String)> {
    let starts = line_starts(text);
    let off = offset(text, &starts, at);
    let bytes = text.as_bytes();
    let mut start = off.min(bytes.len());
    let mut end = start;
    while start > 0 && is_ident(bytes[start - 1]) {
        start -= 1;
    }
    while end < bytes.len() && is_ident(bytes[end]) {
        end += 1;
    }
    if start == end {
        return None;
    }
    Some((start, end, text[start..end].to_string()))
}

/// The dotted FQDN/word around `at` (`ansible.builtin.copy`).
pub fn dotted_word_at(text: &str, at: Position) -> Option<(usize, usize, String)> {
    let starts = line_starts(text);
    let off = offset(text, &starts, at);
    let bytes = text.as_bytes();
    let is_word = |b: u8| is_ident(b) || b == b'.';
    let mut start = off.min(bytes.len());
    let mut end = start;
    while start > 0 && is_word(bytes[start - 1]) {
        start -= 1;
    }
    while end < bytes.len() && is_word(bytes[end]) {
        end += 1;
    }
    while start < end && bytes[start] == b'.' {
        start += 1;
    }
    while end > start && bytes[end - 1] == b'.' {
        end -= 1;
    }
    if start == end {
        return None;
    }
    Some((start, end, text[start..end].to_string()))
}

fn can_open_quote(line: &str, index: usize) -> bool {
    index == 0
        || line[..index]
            .chars()
            .next_back()
            .is_none_or(|ch| !ch.is_alphanumeric() && ch != '_')
}

/// Strips a trailing comment (`#` outside quotes) and returns the code part.
pub fn strip_comment(line: &str) -> &str {
    let mut single = false;
    let mut double = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if double && escaped {
            escaped = false;
            continue;
        }
        if double && ch == '\\' {
            escaped = true;
            continue;
        }
        match ch {
            '\'' if !double && (single || can_open_quote(line, i)) => single = !single,
            '"' if !single && (double || can_open_quote(line, i)) => double = !double,
            '#' if !single
                && !double
                && (i == 0 || line[..i].chars().next_back().is_some_and(char::is_whitespace)) =>
            {
                return &line[..i];
            }
            _ => {}
        }
    }
    line
}

/// Strips a leading `;` INI comment, or a `#` comment outside quotes.
pub fn strip_ini_comment(line: &str) -> &str {
    let mut single = false;
    let mut double = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if double && escaped {
            escaped = false;
            continue;
        }
        if double && ch == '\\' {
            escaped = true;
            continue;
        }
        match ch {
            '\'' if !double && (single || can_open_quote(line, i)) => single = !single,
            '"' if !single && (double || can_open_quote(line, i)) => double = !double,
            '#' if !single && !double => return &line[..i],
            ';' if !single && !double && line[..i].trim().is_empty() => return &line[..i],
            _ => {}
        }
    }
    line
}

/// Relative path for display; falls back to the absolute path.
pub fn display_path(root: &str, path: &str) -> String {
    let root = root.trim_end_matches('/');
    if path == root {
        return String::new();
    }
    path.strip_prefix(root)
        .and_then(|p| p.strip_prefix('/'))
        .map(|p| p.to_string())
        .unwrap_or_else(|| path.to_string())
}

/// Joins a project-relative path on a root without doubling separators.
pub fn join(root: &str, rel: &str) -> String {
    format!(
        "{}/{}",
        root.trim_end_matches('/'),
        rel.trim_start_matches('/')
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_positions_account_for_surrogate_pairs() {
        let text = "a😀b\nx";
        assert_eq!(
            position(text, &line_starts(text), 5),
            Position {
                line: 0,
                character: 3
            }
        );
        assert_eq!(
            position(text, &line_starts(text), 6),
            Position {
                line: 0,
                character: 4
            }
        );
        assert_eq!(
            position(text, &line_starts(text), 7),
            Position {
                line: 1,
                character: 0
            }
        );
        assert_eq!(
            offset(
                text,
                &line_starts(text),
                Position {
                    line: 0,
                    character: 3
                }
            ),
            5
        );
    }

    #[test]
    fn comments_only_count_outside_quotes() {
        assert_eq!(strip_comment("a: 'x # y' # z").trim_end(), "a: 'x # y'");
        assert_eq!(strip_comment("a: b"), "a: b");
        assert_eq!(strip_comment("url: http://x/#frag"), "url: http://x/#frag");
        assert_eq!(
            strip_comment("msg: \"a \\\" # b\" # tail").trim_end(),
            "msg: \"a \\\" # b\""
        );
    }

    #[test]
    fn ini_comments_must_start_the_line() {
        assert_eq!(strip_ini_comment("; disabled"), "");
        assert_eq!(strip_ini_comment("  ; disabled").trim(), "");
        assert_eq!(strip_ini_comment("host ; trailing"), "host ; trailing");
        assert_eq!(strip_ini_comment("host # trailing"), "host ");
        assert_eq!(strip_ini_comment("host1#comment"), "host1");
        assert_eq!(
            strip_ini_comment("var=\"/x#y\""),
            "var=\"/x#y\""
        );
        assert_eq!(strip_ini_comment("var='/x#y'"), "var='/x#y'");
    }

    #[test]
    fn positions_clamp_inside_multibyte_characters() {
        let text = "a≤b";
        let starts = line_starts(text);
        assert_eq!(
            position(text, &starts, 2),
            Position {
                line: 0,
                character: 1
            }
        );
    }

    #[test]
    fn dotted_words_include_fqdns() {
        let text = "  ansible.builtin.copy:";
        let (_, _, word) = dotted_word_at(
            text,
            Position {
                line: 0,
                character: 10,
            },
        )
        .unwrap();
        assert_eq!(word, "ansible.builtin.copy");
    }

    #[test]
    fn display_path_checks_the_path_boundary() {
        assert_eq!(display_path("/p", "/p/site.yml"), "site.yml");
        assert_eq!(
            display_path("/p/", "/p/roles/web/tasks/main.yml"),
            "roles/web/tasks/main.yml"
        );
        assert_eq!(display_path("/p", "/p2/site.yml"), "/p2/site.yml");
    }
}

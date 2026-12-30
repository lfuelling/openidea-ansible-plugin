//! Jinja2 scanning: delimiters, variable references and local definitions.
//!
//! The scanner is deliberately forgiving: templates in an editor are often
//! incomplete, so an unterminated block ends at the end of its line.

use crate::util::{is_ident, is_ident_start};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpanKind {
    Expression,
    Statement,
    Comment,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    /// Where the inner text begins/ends (after `{{` and before `}}`).
    pub content_start: usize,
    pub content_end: usize,
    pub kind: SpanKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name {
    pub name: String,
    pub start: usize,
    pub end: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JinjaInfo {
    pub refs: Vec<Name>,
    pub defs: Vec<Name>,
}

/// The first `close` outside a single- or double-quoted Jinja string.
fn find_unquoted_close(text: &str, close: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\n' {
                quote = None;
                i += 1;
                continue;
            }
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(close.as_bytes()) {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// The matching `{% endraw %}` after a `{% raw %}` statement.
fn find_endraw(text: &str, from: usize) -> Option<(usize, usize, usize)> {
    let mut search = from;
    while let Some(offset) = text[search..].find("{%") {
        let start = search + offset;
        let content_start = start + 2;
        let Some(close) = text[content_start..].find("%}") else {
            return None;
        };
        let content_end = content_start + close;
        let content = text[content_start..content_end]
            .trim_matches(|ch: char| ch == '-' || ch.is_whitespace());
        if content == "endraw" {
            return Some((start, content_start, content_end));
        }
        search = start + 2;
    }
    None
}

fn has_new_block_opener(text: &str) -> bool {
    for line in text.split('\n').skip(1) {
        let trimmed = line.trim_start();
        if trimmed.starts_with("{{") || trimmed.starts_with("{%") || trimmed.starts_with("{#") {
            return true;
        }
    }
    false
}

/// All Jinja blocks in `text`.
pub fn spans(text: &str) -> Vec<Span> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut missing_closers: Vec<&str> = Vec::new();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let (kind, close) = match (bytes[i], bytes[i + 1]) {
            (b'{', b'{') => (SpanKind::Expression, "}}"),
            (b'{', b'%') => (SpanKind::Statement, "%}"),
            (b'{', b'#') => (SpanKind::Comment, "#}"),
            _ => {
                i += 1;
                continue;
            }
        };
        let content_start = i + 2;
        let rest = &text[content_start..];
        let found = if missing_closers.contains(&close) {
            None
        } else {
            let found = if kind == SpanKind::Comment {
                rest.find(close)
            } else {
                find_unquoted_close(rest, close)
            };
            match found {
                Some(pos) => {
                    if has_new_block_opener(&rest[..pos]) {
                        None
                    } else {
                        Some(pos)
                    }
                }
                None => {
                    missing_closers.push(close);
                    None
                }
            }
        };
        let (content_end, end) = match found {
            Some(pos) => (content_start + pos, content_start + pos + 2),
            None => {
                let line_end = text[content_start..]
                    .find('\n')
                    .map(|p| content_start + p)
                    .unwrap_or(text.len());
                (line_end, line_end)
            }
        };
        out.push(Span {
            start: i,
            end,
            content_start,
            content_end,
            kind,
        });
        if kind == SpanKind::Statement
            && text[content_start..content_end]
                .trim_matches(|ch: char| ch == '-' || ch.is_whitespace())
                == "raw"
        {
            if let Some((endraw_start, endraw_content_start, endraw_content_end)) =
                find_endraw(text, end)
            {
                out.push(Span {
                    start: endraw_start,
                    end: endraw_content_end + 2,
                    content_start: endraw_content_start,
                    content_end: endraw_content_end,
                    kind: SpanKind::Statement,
                });
                i = endraw_content_end + 2;
            } else {
                i = text.len();
            }
            continue;
        }
        i = end.max(i + 2);
    }
    out
}

/// Ranges outside every Jinja block (non-empty once trimmed).
pub fn outside(text: &str, spans: &[Span]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut cursor = 0;
    for span in spans {
        if span.start > cursor {
            push_trimmed(text, cursor, span.start, &mut out);
        }
        cursor = cursor.max(span.end);
    }
    if cursor < text.len() {
        push_trimmed(text, cursor, text.len(), &mut out);
    }
    out
}

fn push_trimmed(text: &str, start: usize, end: usize, out: &mut Vec<(usize, usize)>) {
    let slice = &text[start..end];
    let lead = slice.len() - slice.trim_start().len();
    let trail = slice.len() - slice.trim_end().len();
    if start + lead < end.saturating_sub(trail) {
        out.push((start + lead, end - trail));
    }
}

const KEYWORDS: &[&str] = &[
    "and",
    "as",
    "block",
    "call",
    "context",
    "do",
    "elif",
    "else",
    "endblock",
    "endcall",
    "endfilter",
    "endfor",
    "endif",
    "endmacro",
    "endraw",
    "endset",
    "endwith",
    "extends",
    "false",
    "filter",
    "for",
    "from",
    "if",
    "ignore",
    "import",
    "in",
    "include",
    "is",
    "macro",
    "none",
    "not",
    "or",
    "pluralize",
    "raw",
    "recursive",
    "scoped",
    "set",
    "trans",
    "true",
    "with",
    "without",
    "defined",
    "undefined",
    "mapping",
    "sequence",
    "string",
    "number",
    "boolean",
    "iterable",
    "integer",
    "float",
    "sameas",
    "escaped",
    "lower",
    "upper",
    "even",
    "odd",
    "divisibleby",
    "truthy",
    "falsy",
    "success",
    "failure",
    "changed",
    "skipped",
    "unreachable",
    "reachable",
    "version",
    "version_compare",
    "contains",
    "subset",
    "superset",
    "startswith",
    "endswith",
    "regex",
    "match",
    "search",
];

fn is_keyword(word: &str) -> bool {
    KEYWORDS.iter().any(|k| k.eq_ignore_ascii_case(word))
}

/// References and local definitions inside all blocks.
pub fn analyze(text: &str) -> JinjaInfo {
    let mut info = JinjaInfo::default();
    for span in spans(text) {
        if span.kind == SpanKind::Comment {
            continue;
        }
        analyze_block(text, span, &mut info);
    }
    info
}

fn followed_by_single_equals(text: &str, mut index: usize) -> bool {
    let bytes = text.as_bytes();
    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    index < bytes.len()
        && bytes[index] == b'='
        && bytes.get(index + 1) != Some(&b'=')
}

fn analyze_block(text: &str, span: Span, info: &mut JinjaInfo) {
    let content = &text[span.content_start..span.content_end];
    let bytes = content.as_bytes();
    let mut i = 0;
    let mut prev: Option<char> = None;
    // Statement words seen so far, used for `set x =`, `for x in`, `with x =`.
    let mut words: Vec<String> = Vec::new();
    let mut expect_def = false;
    let mut in_for = false;
    let mut assign_targets = false;
    let mut with_mode = false;
    let mut after_is = false;
    let mut import_mode = false;
    let mut macro_signature = false;
    let mut depth = 0i32;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            let quote = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i < bytes.len()
                        && let Some(ch) = content[i..].chars().next()
                    {
                        i = (i + ch.len_utf8()).min(bytes.len());
                    }
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            prev = Some('s');
            continue;
        }
        if b == b'#' {
            break;
        }
        if b.is_ascii_digit() {
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            prev = Some('n');
            continue;
        }
        if is_ident_start(b) {
            let start = i;
            while i < bytes.len() && is_ident(bytes[i]) {
                i += 1;
            }
            let word = &content[start..i];
            let after_dot = prev == Some('.');
            let after_pipe = prev == Some('|');
            let keyword_arg = followed_by_single_equals(content, i);
            let is_def = expect_def
                || (in_for && words.iter().any(|w| w == "for") && !words.iter().any(|w| w == "in"))
                || import_mode
                || macro_signature;
            if is_def && !is_keyword(word) {
                info.defs.push(Name {
                    name: word.to_string(),
                    start: span.content_start + start,
                    end: span.content_start + i,
                });
            } else if !after_dot
                && !after_pipe
                && !after_is
                && !keyword_arg
                && !is_keyword(word)
            {
                info.refs.push(Name {
                    name: word.to_string(),
                    start: span.content_start + start,
                    end: span.content_start + i,
                });
            }
            if word.eq_ignore_ascii_case("is") {
                after_is = true;
            } else if after_is && word.eq_ignore_ascii_case("not") {
            } else {
                after_is = false;
            }
            if span.kind == SpanKind::Statement {
                if word == "for" {
                    in_for = true;
                    expect_def = true;
                    assign_targets = false;
                    with_mode = false;
                    import_mode = false;
                } else if word == "in" {
                    expect_def = false;
                } else if word == "set" {
                    expect_def = true;
                    assign_targets = true;
                    with_mode = false;
                    import_mode = false;
                } else if word == "with" {
                    expect_def = true;
                    assign_targets = true;
                    with_mode = true;
                    import_mode = false;
                } else if word == "macro" || word == "block" {
                    expect_def = true;
                    assign_targets = false;
                    import_mode = false;
                    if word == "macro" {
                        macro_signature = true;
                    }
                } else if word == "import" {
                    expect_def = false;
                    assign_targets = false;
                    import_mode = true;
                } else if word == "from" {
                    expect_def = false;
                    assign_targets = false;
                    import_mode = false;
                } else if word == "as" {
                    expect_def = true;
                } else if expect_def {
                    expect_def = false;
                }
                words.push(word.to_string());
            }
            prev = Some('w');
            continue;
        }
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth = (depth - 1).max(0);
                if b == b')' && depth == 0 {
                    macro_signature = false;
                }
            }
            b',' if span.kind == SpanKind::Statement
                && depth == 0
                && (assign_targets || import_mode) =>
            {
                expect_def = true;
            }
            b'=' if span.kind == SpanKind::Statement => {
                expect_def = false;
                if !with_mode {
                    assign_targets = false;
                }
            }
            _ => {}
        }
        prev = Some(b as char);
        i += 1;
    }
}

/// Analyze a range as one Jinja expression/statement without delimiters.
pub fn analyze_range(text: &str, start: usize, end: usize, kind: SpanKind) -> JinjaInfo {
    let span = Span {
        start,
        end,
        content_start: start,
        content_end: end,
        kind,
    };
    let mut info = JinjaInfo::default();
    analyze_block(text, span, &mut info);
    info
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenClass {
    Keyword,
    Operator,
    String,
    Number,
    Comment,
    Filter,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JinjaToken {
    pub start: usize,
    pub end: usize,
    pub class: TokenClass,
}

fn tokenize_expr(text: &str, start: usize, end: usize, _kind: SpanKind, out: &mut Vec<JinjaToken>) {
    let bytes = text.as_bytes();
    let mut start = start.min(bytes.len());
    while start > 0 && !text.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = end.min(bytes.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut i = start;
    let mut after_pipe = false;
    let mut after_is = false;
    while i < end {
        let b = bytes[i];
        if !b.is_ascii() {
            let Some(ch) = text[i..].chars().next() else {
                break;
            };
            if ch.is_whitespace() {
                i += ch.len_utf8();
                continue;
            }
            let s = i;
            i = (i + ch.len_utf8()).min(end);
            after_pipe = false;
            after_is = false;
            out.push(JinjaToken {
                start: s,
                end: i,
                class: TokenClass::Operator,
            });
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'#' {
            out.push(JinjaToken {
                start: i,
                end,
                class: TokenClass::Comment,
            });
            break;
        }
        if b == b'\'' || b == b'"' {
            let s = i;
            let quote = b;
            i += 1;
            while i < end {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i < end
                        && let Some(ch) = text[i..].chars().next()
                    {
                        i = (i + ch.len_utf8()).min(end);
                    }
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(JinjaToken {
                start: s,
                end: i,
                class: TokenClass::String,
            });
            after_pipe = false;
            after_is = false;
            continue;
        }
        if b.is_ascii_digit() {
            let s = i;
            i += 1;
            while i < end && (bytes[i].is_ascii_digit() || bytes[i] == b'.' || bytes[i] == b'_') {
                i += 1;
            }
            out.push(JinjaToken {
                start: s,
                end: i,
                class: TokenClass::Number,
            });
            after_pipe = false;
            after_is = false;
            continue;
        }
        if is_ident_start(b) {
            let s = i;
            i += 1;
            while i < end && is_ident(bytes[i]) {
                i += 1;
            }
            let word = &text[s..i];
            if word.eq_ignore_ascii_case("is") {
                out.push(JinjaToken {
                    start: s,
                    end: i,
                    class: TokenClass::Keyword,
                });
                after_is = true;
                after_pipe = false;
            } else if after_is && word.eq_ignore_ascii_case("not") {
                out.push(JinjaToken {
                    start: s,
                    end: i,
                    class: TokenClass::Keyword,
                });
            } else if after_pipe || after_is {
                out.push(JinjaToken {
                    start: s,
                    end: i,
                    class: TokenClass::Filter,
                });
                after_pipe = false;
                after_is = false;
            } else if is_keyword(word) {
                out.push(JinjaToken {
                    start: s,
                    end: i,
                    class: TokenClass::Keyword,
                });
                after_pipe = false;
                after_is = false;
            } else {
                after_pipe = false;
                after_is = false;
            }
            continue;
        }
        let s = i;
        let two = if i + 1 < end {
            Some((bytes[i], bytes[i + 1]))
        } else {
            None
        };
        if matches!(
            two,
            Some((b'=', b'='))
                | Some((b'!', b'='))
                | Some((b'<', b'='))
                | Some((b'>', b'='))
                | Some((b'*', b'*'))
                | Some((b'/', b'/'))
                | Some((b'|', b'|'))
        ) {
            i += 2;
        } else {
            i += 1;
        }
        let ch = bytes[s];
        if ch == b'|' {
            after_pipe = true;
        } else if ch != b'.' {
            after_pipe = false;
        }
        if ch != b'(' && ch != b'.' {
            after_is = false;
        }
        out.push(JinjaToken {
            start: s,
            end: i,
            class: TokenClass::Operator,
        });
    }
}

pub fn block_tokens(text: &str, span: Span) -> Vec<JinjaToken> {
    let mut out = Vec::new();
    if span.kind == SpanKind::Comment {
        if span.end > span.start {
            out.push(JinjaToken {
                start: span.start,
                end: span.end,
                class: TokenClass::Comment,
            });
        }
        return out;
    }
    if span.end >= span.start + 2 {
        out.push(JinjaToken {
            start: span.start,
            end: span.start + 2,
            class: TokenClass::Operator,
        });
    }
    tokenize_expr(
        text,
        span.content_start,
        span.content_end,
        span.kind,
        &mut out,
    );
    if span.end >= span.content_end + 2 {
        out.push(JinjaToken {
            start: span.content_end,
            end: span.content_end + 2,
            class: TokenClass::Operator,
        });
    }
    out
}

pub fn expression_tokens(text: &str, start: usize, end: usize) -> Vec<JinjaToken> {
    let mut out = Vec::new();
    tokenize_expr(text, start, end, SpanKind::Expression, &mut out);
    out
}

/// Whether `start..end` names a filter, test or function inside one expression.
pub fn callable_kind_in_range(
    text: &str,
    range_start: usize,
    range_end: usize,
    start: usize,
    end: usize,
) -> Option<crate::jinja_docs::CallableKind> {
    if start < range_start || end > range_end || start >= end {
        return None;
    }
    let mut tokens = Vec::new();
    tokenize_expr(
        text,
        range_start,
        range_end,
        SpanKind::Expression,
        &mut tokens,
    );
    if tokens.iter().any(|token| {
        matches!(token.class, TokenClass::String | TokenClass::Comment)
            && token.start < end
            && start < token.end
    }) {
        return None;
    }
    let before = &text[range_start..start];
    let trimmed = before.trim_end();
    if let Some(prev) = trimmed.chars().next_back()
        && prev == '|'
    {
        return Some(crate::jinja_docs::CallableKind::Filter);
    }
    if let Some(previous) = last_word(trimmed) {
        if previous.eq_ignore_ascii_case("is") {
            return Some(crate::jinja_docs::CallableKind::Test);
        }
        if previous.eq_ignore_ascii_case("not") {
            let rest = trimmed[..trimmed.len() - previous.len()].trim_end();
            if last_word(rest).is_some_and(|word| word.eq_ignore_ascii_case("is")) {
                return Some(crate::jinja_docs::CallableKind::Test);
            }
        }
    }
    let word = &text[start..end];
    if !word.contains('.') && text[end..range_end].trim_start().starts_with('(') {
        return Some(crate::jinja_docs::CallableKind::Function);
    }
    None
}

fn last_word(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    let mut start = bytes.len();
    while start > 0 && is_ident(bytes[start - 1]) {
        start -= 1;
    }
    (start < bytes.len()).then(|| &text[start..])
}

/// The identifier at `offset` if it lies in a reference, plus the reference.
pub fn ref_at(text: &str, offset: usize) -> Option<Name> {
    analyze(text)
        .refs
        .into_iter()
        .find(|r| r.start <= offset && offset <= r.end)
}

/// The identifier at `offset` if it lies in a local definition.
pub fn def_at(text: &str, offset: usize) -> Option<Name> {
    analyze(text)
        .defs
        .into_iter()
        .find(|r| r.start <= offset && offset <= r.end)
}

/// Whether the text at `offset` is inside a Jinja block.
pub fn in_block(text: &str, offset: usize) -> bool {
    spans(text)
        .iter()
        .any(|s| s.start <= offset && offset <= s.end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_blocks_and_inner_ranges() {
        let text = "a {{ x }} b {% if y %}c{% endif %} {# z #}";
        let spans = spans(text);
        assert_eq!(spans.len(), 4);
        assert_eq!(&text[spans[0].content_start..spans[0].content_end], " x ");
        assert_eq!(spans[0].kind, SpanKind::Expression);
    }

    #[test]
    fn delimiters_inside_strings_do_not_end_blocks() {
        let text = "{{ \"}}\" }}";
        let blocks = spans(text);
        assert_eq!(blocks.len(), 1);
        assert_eq!(&text[blocks[0].content_start..blocks[0].content_end], " \"}}\" ");
        assert_eq!(blocks[0].end, text.len());

        let text = "{% set x = \"%}\" %}";
        let blocks = spans(text);
        assert_eq!(blocks.len(), 1);
        assert_eq!(
            &text[blocks[0].content_start..blocks[0].content_end],
            " set x = \"%}\" "
        );
        assert_eq!(blocks[0].end, text.len());

        let text = "{{ '}}' }}";
        let blocks = spans(text);
        assert_eq!(blocks.len(), 1);
        assert_eq!(
            &text[blocks[0].content_start..blocks[0].content_end],
            " '}}' "
        );
    }

    #[test]
    fn raw_blocks_do_not_expose_jinja_inside() {
        let text = "{% raw %}{{ x }}{% endraw %}";
        let blocks = spans(text);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].kind, SpanKind::Statement);
        assert_eq!(blocks[1].kind, SpanKind::Statement);
        assert!(analyze(text).refs.is_empty());

        let text = "{%- raw -%}{{ x }}{%- endraw -%}";
        let blocks = spans(text);
        assert_eq!(blocks.len(), 2);
        assert!(analyze(text).refs.is_empty());
    }

    #[test]
    fn references_skip_filters_attributes_and_strings() {
        let info = analyze("{{ foo.bar | default('x') }}");
        let names: Vec<_> = info.refs.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["foo"]);
    }

    #[test]
    fn for_loop_defines_the_item() {
        let info = analyze("{% for item in items if item.enabled %}");
        let refs: Vec<_> = info.refs.iter().map(|r| r.name.as_str()).collect();
        let defs: Vec<_> = info.defs.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(defs, vec!["item"]);
        assert_eq!(refs, vec!["items", "item"]);
    }

    #[test]
    fn set_defines_the_left_hand_side() {
        let info = analyze("{% set answer = value * 2 %}");
        assert_eq!(
            info.defs
                .iter()
                .map(|d| d.name.as_str())
                .collect::<Vec<_>>(),
            vec!["answer"]
        );
        assert_eq!(
            info.refs
                .iter()
                .map(|d| d.name.as_str())
                .collect::<Vec<_>>(),
            vec!["value"]
        );
    }

    #[test]
    fn unterminated_block_stops_at_the_line_end() {
        let spans = spans("a {{ b\nc");
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].end, 6);
    }

    #[test]
    fn outside_excludes_blocks() {
        let text = "one {{ x }} two";
        let ranges = outside(text, &spans(text));
        assert_eq!(ranges, vec![(0, 3), (12, 15)]);
    }

    #[test]
    fn numeric_literals_and_multi_target_assignments() {
        let info = analyze("{{ 0xff }} {{ 1_000 }} {{ 1e5 }}");
        assert!(info.refs.is_empty());
        let info = analyze("{% set a, b = 1, 2 %}");
        assert_eq!(
            info.defs.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            vec!["a", "b"]
        );
        let info = analyze("{% with a=1, b=2 %}");
        assert_eq!(
            info.defs.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            vec!["a", "b"]
        );
    }

    #[test]
    fn escaped_non_ascii_strings_do_not_panic() {
        let text = "{{ \"\\é\" }}";
        let tokens = block_tokens(text, spans(text)[0]);
        assert!(
            tokens
                .iter()
                .all(|token| text.is_char_boundary(token.start) && text.is_char_boundary(token.end))
        );
        let bare = "\"\\é\"";
        let tokens = expression_tokens(bare, 0, bare.len());
        assert!(!tokens.is_empty());
    }

    #[test]
    fn non_ascii_operators_produce_char_boundary_tokens() {
        let text = "{{ value ≤ 'x' }}";
        let tokens = block_tokens(text, spans(text)[0]);
        assert!(
            tokens
                .iter()
                .all(|token| text.is_char_boundary(token.start) && text.is_char_boundary(token.end))
        );
        let le = tokens
            .iter()
            .find(|token| &text[token.start..token.end] == "≤")
            .unwrap();
        assert_eq!(le.class, TokenClass::Operator);

        let bare = "value ≤ 'x'";
        let tokens = expression_tokens(bare, 0, bare.len());
        assert!(
            tokens
                .iter()
                .all(|token| bare.is_char_boundary(token.start) && bare.is_char_boundary(token.end))
        );
    }

    #[test]
    fn tests_keyword_arguments_and_definitions_are_not_references() {
        let info = analyze("{{ result is succeeded }}");
        assert_eq!(
            info.refs.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            vec!["result"]
        );
        let info = analyze("{{ users | map(attribute='name') | list }}");
        assert_eq!(
            info.refs.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            vec!["users"]
        );
        let info = analyze("{% macro button(label) %}{% endmacro %}{% block content %}{% endblock %}");
        let defs: Vec<_> = info.defs.iter().map(|r| r.name.as_str()).collect();
        assert!(defs.contains(&"button"));
        assert!(defs.contains(&"label"));
        assert!(defs.contains(&"content"));
        assert!(info.refs.is_empty());
        let info = analyze("{% import 'macros.j2' as m %}");
        assert_eq!(
            info.defs.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            vec!["m"]
        );
    }

    #[test]
    fn unclosed_quotes_and_raw_fragments_do_not_poison_later_blocks() {
        let text = "{{ 'oops\n{{ value }}";
        let blocks = spans(text);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[1].end, text.len());
        assert_eq!(
            analyze(text).refs.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            vec!["value"]
        );
        let text = "{% raw %} {% {% endraw %} {{ x }}";
        let blocks = spans(text);
        assert_eq!(blocks.len(), 3);
        assert_eq!(
            analyze(text).refs.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            vec!["x"]
        );
    }
}

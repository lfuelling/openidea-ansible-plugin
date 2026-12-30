//! A small, error-tolerant YAML/INI scanner.
//!
//! Ansible files are frequently mid-edit and full of Jinja, which is not YAML.
//! We therefore do not parse YAML strictly: we only need mapping keys with
//! their offsets, indentation and values, plus Ansible's variable-defining
//! constructs.

use crate::jinja;
use crate::util::strip_comment;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyLine {
    pub key: String,
    pub key_start: usize,
    pub key_end: usize,
    pub indent: usize,
    /// Trimmed value text (without a trailing comment).
    pub value: String,
    pub value_start: usize,
    pub line: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    /// group_vars, host_vars, role defaults/vars, vars files: top-level keys are variables.
    Vars,
    /// Playbooks and task files: `vars:`, `set_fact:`, `register:` define variables.
    Playbook,
    /// INI/JSON inventories.
    Inventory,
    Other,
}

pub fn file_kind(path: &str) -> FileKind {
    let p = path.replace('\\', "/");
    let name = p.rsplit('/').next().unwrap_or(&p);
    if p.contains("/group_vars/")
        || p.contains("/host_vars/")
        || p.contains("/defaults/")
        || p.contains("/vars/")
        || name == "vars.yml"
        || name == "vars.yaml"
        || name.starts_with("vars.")
    {
        FileKind::Vars
    } else if p.contains("/inventory/")
        || name == "hosts"
        || name == "inventory"
        || name.starts_with("inventory.")
        || name.ends_with(".ini")
    {
        FileKind::Inventory
    } else if name.ends_with(".yml") || name.ends_with(".yaml") || name.ends_with(".json") {
        FileKind::Playbook
    } else {
        FileKind::Other
    }
}

/// Mapping keys of a YAML-like document.
pub fn scan_keys(text: &str) -> Vec<KeyLine> {
    let mut out = Vec::new();
    let mut offset = 0;
    let mut block_indent: Option<usize> = None;
    for (line_no, raw) in text.split('\n').enumerate() {
        let line_offset = offset;
        offset += raw.len() + 1;
        let code = strip_comment(raw);
        if code.trim().is_empty() {
            continue;
        }
        let indent = code.len() - code.trim_start().len();
        if let Some(block) = block_indent {
            if indent > block {
                continue;
            }
            block_indent = None;
        }
        let bytes = code.as_bytes();
        let mut i = indent;
        // List markers (`- `, `- - `).
        loop {
            if i + 1 < bytes.len()
                && bytes[i] == b'-'
                && (bytes[i + 1] == b' ' || bytes[i + 1] == b'\t')
            {
                i += 1;
                while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                    i += 1;
                }
            } else {
                break;
            }
        }
        let key_start = i;
        if i >= bytes.len() {
            continue;
        }
        let quoted = bytes[i] == b'\'' || bytes[i] == b'"';
        let quote = if quoted { Some(bytes[i]) } else { None };
        if quoted {
            i += 1;
        }
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = quote {
                if q == b'"' && b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if q == b'\'' && b == b'\'' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                if b == q {
                    i += 1;
                    break;
                }
            } else if b == b':'
                && (i + 1 == bytes.len()
                    || bytes[i + 1] == b' '
                    || bytes[i + 1] == b'\t'
                    || bytes[i + 1] == b'\r')
            {
                break;
            }
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            continue;
        }
        let key_end = i;
        let raw_key = code[key_start..key_end].trim();
        let (key, inner_start, inner_end) = if quoted && raw_key.len() >= 2 {
            let inner = &raw_key[1..raw_key.len() - 1];
            let lead = inner.len() - inner.trim_start().len();
            let trimmed = inner.trim();
            let key = unquote_yaml(trimmed, quote.unwrap_or(b'"'));
            (
                key,
                key_start + 1 + lead,
                key_start + 1 + lead + trimmed.len(),
            )
        } else {
            (
                raw_key.to_string(),
                key_start,
                key_start + raw_key.len(),
            )
        };
        if key.is_empty() {
            continue;
        }
        let mut value_start = key_end + 1;
        while value_start < code.len()
            && (code.as_bytes()[value_start] == b' ' || code.as_bytes()[value_start] == b'\t')
        {
            value_start += 1;
        }
        let value = code[value_start..].trim_end().to_string();
        out.push(KeyLine {
            key,
            key_start: line_offset + inner_start,
            key_end: line_offset + inner_end,
            indent,
            value: value.clone(),
            value_start: line_offset + value_start,
            line: line_no,
        });
        if value.starts_with('|') || value.starts_with('>') {
            block_indent = Some(indent);
        }
        // Inline flow mappings: `vars: {a: 1, b: 2}`.
        if value.starts_with('{') {
            inline_keys(code, line_offset, value_start, indent, line_no, &mut out);
        }
    }
    out
}

fn unquote_yaml(value: &str, quote: u8) -> String {
    if quote == b'\'' {
        return value.replace("''", "'");
    }
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn find_unquoted_colon(value: &str) -> Option<usize> {
    let bytes = value.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if q == b'\'' && b == b'\'' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'\'' || b == b'"' {
            quote = Some(b);
        } else if b == b':' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn inline_keys(
    code: &str,
    line_offset: usize,
    value_start: usize,
    indent: usize,
    line_no: usize,
    out: &mut Vec<KeyLine>,
) {
    let raw = &code[value_start..];
    let open = raw.find('{').map(|i| i + 1).unwrap_or(0);
    let close = raw.rfind('}').unwrap_or(raw.len()).max(open);
    let segment = &raw[open..close];
    let base = line_offset + value_start + open;
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut entry_start = 0usize;
    let bytes = segment.as_bytes();
    let mut entries: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' {
                if escaped {
                    escaped = false;
                    i += 1;
                    continue;
                }
                if b == b'\\' {
                    escaped = true;
                    i += 1;
                    continue;
                }
                if b == b'"' {
                    quote = None;
                }
                i += 1;
                continue;
            }
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' => {
                quote = Some(b);
                escaped = false;
                i += 1;
            }
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                i += 1;
            }
            b',' if depth == 0 => {
                entries.push((entry_start, i));
                entry_start = i + 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    if entry_start < segment.len() {
        entries.push((entry_start, segment.len()));
    }
    for (start, end) in entries {
        let entry = &segment[start..end];
        let trimmed = entry.trim_start_matches(|c: char| c == '{' || c.is_whitespace());
        let lead = entry.len() - trimmed.len();
        if let Some(colon) = find_unquoted_colon(trimmed) {
            let key_raw = trimmed[..colon].trim();
            if key_raw.is_empty() {
                continue;
            }
            let key_offset = base + start + lead;
            let (key, key_start, key_end) = if key_raw.len() >= 2
                && (key_raw.starts_with('"') || key_raw.starts_with('\''))
                && key_raw.ends_with(key_raw.as_bytes()[0] as char)
            {
                let quote = key_raw.as_bytes()[0];
                let inner = &key_raw[1..key_raw.len() - 1];
                let inner_lead = inner.len() - inner.trim_start().len();
                let inner_trimmed = inner.trim();
                (
                    unquote_yaml(inner_trimmed, quote),
                    key_offset + 1 + inner_lead,
                    key_offset + 1 + inner_lead + inner_trimmed.len(),
                )
            } else {
                (
                    key_raw.to_string(),
                    key_offset,
                    key_offset + key_raw.len(),
                )
            };
            let value_part = &trimmed[colon + 1..];
            let value_trimmed = value_part.trim();
            let value_lead = value_part.len() - value_part.trim_start().len();
            out.push(KeyLine {
                key,
                key_start,
                key_end,
                indent: indent + 2,
                value: value_trimmed.to_string(),
                value_start: key_offset + colon + 1 + value_lead,
                line: line_no,
            });
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VarDef {
    pub name: String,
    pub start: usize,
    pub end: usize,
    pub line: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VarRef {
    pub name: String,
    pub start: usize,
    pub end: usize,
    pub line: usize,
}

fn push_def(out: &mut Vec<VarDef>, starts: &[usize], name: &str, start: usize, end: usize) {
    if name.is_empty() || name.starts_with('!') {
        return;
    }
    out.push(VarDef {
        name: name.to_string(),
        start,
        end,
        line: crate::util::line_of(starts, start),
    });
}

/// Variables defined by a YAML document.
pub fn definitions(text: &str, path: &str) -> Vec<VarDef> {
    let mut out = Vec::new();
    let starts = crate::util::line_starts(text);
    let kind = file_kind(path);
    let keys = scan_keys(text);
    match kind {
        FileKind::Vars => {
            let min = keys.iter().map(|k| k.indent).min().unwrap_or(0);
            for k in &keys {
                if k.indent == min {
                    push_def(&mut out, &starts, &k.key, k.key_start, k.key_end);
                }
            }
        }
        FileKind::Inventory => {
            out.extend(inventory_definitions(text));
        }
        FileKind::Playbook | FileKind::Other => {
            let column = |k: &KeyLine| {
                let line_start = starts.get(k.line).copied().unwrap_or(0);
                let prefix = &text[line_start..k.key_start.min(text.len())];
                if prefix
                    .bytes()
                    .all(|b| b.is_ascii_whitespace() || b == b'-')
                {
                    k.key_start.saturating_sub(line_start)
                } else {
                    k.indent
                }
            };
            let mut regions: Vec<(usize, Option<usize>)> = Vec::new();
            let mut prompts: Vec<usize> = Vec::new();
            for k in &keys {
                let col = column(k);
                while prompts.last().is_some_and(|indent| col <= *indent) {
                    prompts.pop();
                }
                if !prompts.is_empty() && k.key == "name" && !k.value.is_empty() {
                    push_def(
                        &mut out,
                        &starts,
                        &k.value,
                        k.value_start,
                        k.value_start + k.value.len(),
                    );
                }
                while regions.last().is_some_and(|(indent, _)| col <= *indent) {
                    regions.pop();
                }
                let in_vars = if let Some((_, child_indent)) = regions.last_mut() {
                    match child_indent {
                        None => {
                            *child_indent = Some(col);
                            true
                        }
                        Some(indent) => col == *indent,
                    }
                } else {
                    false
                };
                if in_vars {
                    push_def(&mut out, &starts, &k.key, k.key_start, k.key_end);
                }
                match k.key.as_str() {
                    "vars" | "defaults" => regions.push((col, None)),
                    "vars_prompt" => prompts.push(col),
                    "register" => {
                        let name = k.value.split_whitespace().next().unwrap_or("");
                        if !name.is_empty()
                            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        {
                            push_def(
                                &mut out,
                                &starts,
                                name,
                                k.value_start,
                                k.value_start + name.len(),
                            );
                        }
                    }
                    "set_fact" => {
                        regions.push((col, None));
                        let mut search = 0;
                        for part in k.value.split_whitespace() {
                            let Some(offset) = k.value[search..].find(part) else {
                                continue;
                            };
                            let part_start = k.value_start + search + offset;
                            search += offset + part.len();
                            if let Some((name, _)) = part.split_once('=') {
                                push_def(
                                    &mut out,
                                    &starts,
                                    name,
                                    part_start,
                                    part_start + name.len(),
                                );
                            }
                        }
                    }
                    _ => {}
                }
                if k.key == "loop_var"
                    && k.value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    push_def(
                        &mut out,
                        &starts,
                        &k.value,
                        k.value_start,
                        k.value_start + k.value.len(),
                    );
                }
            }
        }
    }
    out
}

fn scalar_inner(text: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut s = start.min(bytes.len());
    let mut e = end.min(bytes.len());
    while s < e && bytes[s].is_ascii_whitespace() {
        s += 1;
    }
    while e > s && bytes[e - 1].is_ascii_whitespace() {
        e -= 1;
    }
    if e - s >= 2 && (bytes[s] == b'"' || bytes[s] == b'\'') && bytes[e - 1] == bytes[s] {
        s += 1;
        e -= 1;
    }
    (s < e).then_some((s, e))
}

fn value_ranges(
    text: &str,
    key: &KeyLine,
    starts: &[usize],
    lines: &[&str],
) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    if !key.value.is_empty() {
        if key.value.starts_with('[') || key.value.starts_with('{') {
            return out;
        }
        let end = key.value_start + key.value.len();
        if let Some(range) = scalar_inner(text, key.value_start, end) {
            out.push(range);
        }
        return out;
    }
    let mut line_no = key.line + 1;
    while line_no < lines.len() {
        let raw = lines[line_no];
        let code = strip_comment(raw);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            line_no += 1;
            continue;
        }
        let leading = code.trim_start();
        let indent = code.len() - leading.len();
        if indent < key.indent || (indent == key.indent && !leading.starts_with("- ")) {
            break;
        }
        let Some(rest) = leading.strip_prefix("- ") else {
            break;
        };
        let rest_trim = rest.trim();
        if !rest_trim.is_empty() {
            let col = code.find(rest_trim).unwrap_or(0);
            let start = starts[line_no] + col;
            if let Some(range) = scalar_inner(text, start, start + rest_trim.len()) {
                out.push(range);
            }
        }
        line_no += 1;
    }
    out
}

/// Values that Ansible evaluates as Jinja expressions without `{{ ... }}`.
pub fn jinja_expression_ranges(text: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let starts = crate::util::line_starts(text);
    let lines: Vec<&str> = text.split('\n').collect();
    for key in scan_keys(text) {
        let bare = matches!(
            key.key.as_str(),
            "when"
                | "changed_when"
                | "failed_when"
                | "until"
                | "that"
                | "loop"
                | "with_items"
                | "with_list"
                | "with_dict"
                | "with_together"
                | "with_nested"
                | "with_fileglob"
                | "with_subelements"
                | "with_sequence"
                | "with_first_found"
                | "with_file"
                | "with_lines"
                | "with_indexed_items"
        );
        if !bare {
            continue;
        }
        for (start, end) in value_ranges(text, &key, &starts, &lines) {
            let value = &text[start..end];
            if value.contains("{{") || value.contains("{%") || value.contains("{#") {
                continue;
            }
            out.push((start, end));
        }
    }
    out
}

/// Variables referenced by a YAML document (Jinja references and bare loop/when values).
pub fn references(text: &str) -> Vec<VarRef> {
    let mut out = Vec::new();
    let starts = crate::util::line_starts(text);
    let info = jinja::analyze(text);
    for r in info.refs {
        out.push(VarRef {
            name: r.name,
            start: r.start,
            end: r.end,
            line: crate::util::line_of(&starts, r.start),
        });
    }
    for k in scan_keys(text) {
        let bare = matches!(
            k.key.as_str(),
            "loop" | "with_items" | "with_list" | "when" | "until" | "changed_when" | "failed_when"
        );
        if !bare || k.value.is_empty() || k.value.starts_with('{') || k.value.starts_with('[') {
            continue;
        }
        if jinja::in_block(text, k.value_start) {
            continue;
        }
        let value = k.value.trim();
        if !value.contains('.')
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && !value.chars().next().unwrap_or('0').is_ascii_digit()
        {
            let start = k.value_start + (k.value.len() - k.value.trim_start().len());
            out.push(VarRef {
                name: value.to_string(),
                start,
                end: start + value.len(),
                line: k.line,
            });
        }
    }
    for (start, end) in jinja_expression_ranges(text) {
        let info = jinja::analyze_range(text, start, end, jinja::SpanKind::Expression);
        for r in info.refs {
            if !out
                .iter()
                .any(|o| o.start == r.start && o.end == r.end && o.name == r.name)
            {
                out.push(VarRef {
                    name: r.name,
                    start: r.start,
                    end: r.end,
                    line: crate::util::line_of(&starts, r.start),
                });
            }
        }
    }
    out
}

/// `key=value` definitions in an INI inventory (`[group:vars]`, host lines).
pub fn inventory_definitions(text: &str) -> Vec<VarDef> {
    let mut out = Vec::new();
    let starts = crate::util::line_starts(text);
    let mut offset = 0;
    let mut vars_section = false;
    for raw in text.split('\n') {
        let line_offset = offset;
        offset += raw.len() + 1;
        let line = crate::util::strip_ini_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = &line[1..line.len() - 1];
            vars_section = name.ends_with(":vars");
            continue;
        }
        let base = line_offset + (raw.len() - raw.trim_start().len());
        if vars_section {
            if let Some((key, value)) = line.split_once('=') {
                let key = key.trim();
                let key_start = base + raw[base - line_offset..].find(key).unwrap_or(0);
                push_def(&mut out, &starts, key, key_start, key_start + key.len());
                let _ = value;
            }
        } else {
            // host ansible_host=... key=value pairs
            for (i, part) in line.split_whitespace().enumerate() {
                if i == 0 {
                    continue;
                }
                if let Some((key, _)) = part.split_once('=') {
                    let key_start = base + raw[base - line_offset..].find(part).unwrap_or(0);
                    push_def(&mut out, &starts, key, key_start, key_start + key.len());
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_keys_with_offsets_and_indents() {
        let text = "name: demo\nvars:\n  a: 1\n  b: 'x: y'\ntasks:\n  - name: t\n    debug:\n      msg: hi\n";
        let keys = scan_keys(text);
        let names: Vec<_> = keys.iter().map(|k| (k.key.as_str(), k.indent)).collect();
        assert_eq!(
            names,
            vec![
                ("name", 0),
                ("vars", 0),
                ("a", 2),
                ("b", 2),
                ("tasks", 0),
                ("name", 2),
                ("debug", 4),
                ("msg", 6)
            ]
        );
        let a = &keys[2];
        assert_eq!(&text[a.key_start..a.key_end], "a");
    }

    #[test]
    fn quoted_key_block_scalars_are_not_scanned_as_keys() {
        let text = "\"script\": |\n  x: y\nnext: 1\n";
        let keys = scan_keys(text);
        assert_eq!(
            keys.iter().map(|k| k.key.as_str()).collect::<Vec<_>>(),
            vec!["script", "next"]
        );
    }

    #[test]
    fn crlf_empty_value_keys_are_scanned() {
        let keys = scan_keys("vars:\r\n  a: 1\r\n");
        assert_eq!(
            keys.iter().map(|k| k.key.as_str()).collect::<Vec<_>>(),
            vec!["vars", "a"]
        );
        let defs = definitions("vars:\r\n  a: 1\r\n", "/p/site.yml");
        assert_eq!(
            defs.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            vec!["a"]
        );
    }

    #[test]
    fn block_scalars_are_not_scanned_as_keys() {
        let text = "script: |\n  echo 'a: b'\n  x: y\nnext: 1\n";
        let keys = scan_keys(text);
        assert_eq!(
            keys.iter().map(|k| k.key.as_str()).collect::<Vec<_>>(),
            vec!["script", "next"]
        );
    }

    #[test]
    fn root_role_vars_and_defaults_directories_are_variable_files() {
        assert_eq!(file_kind("/p/vars/main.yml"), FileKind::Vars);
        assert_eq!(file_kind("/p/vars/other.yml"), FileKind::Vars);
        assert_eq!(file_kind("/p/defaults/other.yml"), FileKind::Vars);
        let defs = definitions("a: 1\n", "/p/vars/other.yml");
        assert_eq!(defs.len(), 1);
        assert_eq!(defs[0].name, "a");
    }

    #[test]
    fn vars_files_define_top_level_keys() {
        let defs = definitions("foo: 1\nbar:\n  nested: 2\n", "/p/group_vars/all.yml");
        assert_eq!(
            defs.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            vec!["foo", "bar"]
        );
    }

    #[test]
    fn playbooks_define_vars_and_set_fact_and_register() {
        let text = "vars:\n  a: 1\n  b: 2\ntasks:\n  - name: x\n    command: echo\n    register: out\n  - set_fact:\n      c: 3\n";
        let defs = definitions(text, "/p/site.yml");
        let names: Vec<_> = defs.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, vec!["a", "b", "out", "c"]);
    }

    #[test]
    fn definitions_ignore_nested_data_and_preserve_set_fact_offsets() {
        let text = "vars:\n  foo:\n    bar: 1\n  baz: 2\n";
        let defs = definitions(text, "/p/site.yml");
        let names: Vec<_> = defs.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, vec!["foo", "baz"]);

        let text = "set_fact: a=1 b=2\n";
        let defs = definitions(text, "/p/site.yml");
        assert_eq!(
            defs.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            vec!["a", "b"]
        );
        for def in &defs {
            assert_eq!(&text[def.start..def.end], def.name);
        }

        let text = "- set_fact:\n    a: 1\n  register: out\n";
        let defs = definitions(text, "/p/site.yml");
        assert_eq!(
            defs.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            vec!["a", "out"]
        );

        let text = "vars_prompt:\n  - name: username\n    prompt: Name\n";
        let defs = definitions(text, "/p/site.yml");
        assert_eq!(
            defs.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            vec!["username"]
        );
    }

    #[test]
    fn same_indent_block_sequences_produce_expression_ranges() {
        let text = "when:\n- foo\n- bar > 1\n";
        let ranges = jinja_expression_ranges(text);
        assert_eq!(ranges.len(), 2);
        assert_eq!(&text[ranges[0].0..ranges[0].1], "foo");
        assert_eq!(&text[ranges[1].0..ranges[1].1], "bar > 1");
        let refs = references(text);
        let names: Vec<_> = refs.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["foo", "bar"]);
    }

    #[test]
    fn references_parse_bare_when_expressions() {
        let refs = references("when: foo is defined and bar > 1\n");
        let names: Vec<_> = refs.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["foo", "bar"]);
    }

    #[test]
    fn bare_dotted_references_are_not_duplicated() {
        let refs = references("when: foo.bar\n");
        let names: Vec<_> = refs.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["foo"]);
    }

    #[test]
    fn references_include_jinja_and_bare_loop() {
        let text = "msg: \"{{ a }}\"\nloop: items\n";
        let refs = references(text);
        let names: Vec<_> = refs.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["a", "items"]);
    }

    #[test]
    fn inventory_vars_sections_define_keys() {
        let text = "[web]\nh1 ansible_host=1.2.3.4\n[web:vars]\nhttp_port=80\n";
        let defs = inventory_definitions(text);
        let names: Vec<_> = defs.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, vec!["ansible_host", "http_port"]);
    }

    #[test]
    fn quoted_keys_are_unquoted_with_inner_offsets() {
        let text = "\"quoted key\": 1\n'other': 2\n";
        let keys = scan_keys(text);
        assert_eq!(keys[0].key, "quoted key");
        assert_eq!(&text[keys[0].key_start..keys[0].key_end], "quoted key");
        assert_eq!(keys[1].key, "other");
        assert_eq!(&text[keys[1].key_start..keys[1].key_end], "other");
    }

    #[test]
    fn quoted_keys_with_escaped_quotes_are_scanned() {
        let text = "\"a\\\"b\": 1\n'it''s': 2\n";
        let keys = scan_keys(text);
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].key, "a\"b");
        assert_eq!(keys[1].key, "it's");
    }

    #[test]
    fn inline_vars_mappings_define_keys() {
        let text = "vars: {a: 1, b: 2}\n";
        let defs = definitions(text, "/p/site.yml");
        let names: Vec<_> = defs.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, vec!["a", "b"]);
        let keys = scan_keys("vars: {when: foo} # }\n");
        assert_eq!(keys[1].key, "when");
        assert_eq!(keys[1].value, "foo");
        let text = "vars: {\"a:b\": 1, 'c': 2}\n";
        let keys = scan_keys(text);
        assert_eq!(keys[1].key, "a:b");
        assert_eq!(&text[keys[1].key_start..keys[1].key_end], "a:b");
        assert_eq!(keys[2].key, "c");
        assert_eq!(&text[keys[2].key_start..keys[2].key_end], "c");

        let keys = scan_keys(r#"vars: {a: "x\\", b: 2}"#);
        assert_eq!(
            keys.iter().map(|k| k.key.as_str()).collect::<Vec<_>>(),
            vec!["vars", "a", "b"]
        );
        let keys = scan_keys("vars: {a: 'it''s', b: 2}\n");
        assert_eq!(
            keys.iter().map(|k| k.key.as_str()).collect::<Vec<_>>(),
            vec!["vars", "a", "b"]
        );
    }
}

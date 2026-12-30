//! Navigation helpers: local files, handlers, module calls and path ranking.

use openidea_plugin::host::Project;

use crate::modules::ModuleRegistry;
use crate::structure::Structure;
use crate::util;
use crate::yaml_scan;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandlerDef {
    pub name: String,
    pub topic: Option<String>,
    pub path: String,
    pub line: usize,
    pub start: usize,
    pub end: usize,
    pub column: u32,
    pub end_column: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandlerRef {
    pub name: String,
    pub start: usize,
    pub end: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileRefKind {
    Template,
    Copy,
    Tasks,
    Vars,
    Playbook,
    Script,
    File,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileRef {
    pub value: String,
    pub start: usize,
    pub end: usize,
    pub kind: FileRefKind,
}

fn scalar_inner(text: &str, start: usize, end: usize) -> Option<(String, usize, usize)> {
    let bytes = text.as_bytes();
    let mut s = start.min(bytes.len());
    let mut e = end.min(bytes.len());
    while s < e && bytes[s].is_ascii_whitespace() {
        s += 1;
    }
    while e > s && bytes[e - 1].is_ascii_whitespace() {
        e -= 1;
    }
    let mut single_quoted = false;
    let mut double_quoted = false;
    if e - s >= 2 && (bytes[s] == b'"' || bytes[s] == b'\'') && bytes[e - 1] == bytes[s] {
        single_quoted = bytes[s] == b'\'';
        double_quoted = bytes[s] == b'"';
        s += 1;
        e -= 1;
    }
    if s >= e {
        return None;
    }
    let value = if single_quoted {
        text[s..e].replace("''", "'")
    } else if double_quoted {
        yaml_scan::unescape_double_quoted(&text[s..e])
    } else {
        text[s..e].to_string()
    };
    Some((value, s, e))
}

pub fn scalar_value(text: &str, key: &yaml_scan::KeyLine) -> Option<(String, usize, usize)> {
    scalar_inner(text, key.value_start, key.value_start + key.value.len())
}

fn flow_list_values(text: &str, start: usize, end: usize) -> Vec<(String, usize, usize)> {
    let mut out = Vec::new();
    let segment = &text[start..end];
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut entry_start = 0usize;
    let bytes = segment.as_bytes();
    let push = |a: usize, b: usize, out: &mut Vec<(String, usize, usize)>| {
        if let Some(v) = scalar_inner(text, start + a, start + b) {
            out.push(v);
        }
    };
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
                i += 1;
            }
            b',' => {
                push(entry_start, i, &mut out);
                entry_start = i + 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    if entry_start < bytes.len() {
        push(entry_start, bytes.len(), &mut out);
    }
    out
}

/// Scalar value or list items belonging to a YAML key.
fn key_values(text: &str, key: &yaml_scan::KeyLine) -> Vec<(String, usize, usize)> {
    if !key.value.is_empty() {
        let start = key.value_start;
        let end = key.value_start + key.value.len();
        if key.value.starts_with('[') && key.value.ends_with(']') {
            if end <= start + 2 {
                return Vec::new();
            }
            return flow_list_values(text, start + 1, end - 1);
        }
        return scalar_value(text, key).into_iter().collect();
    }
    let starts = util::line_starts(text);
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out = Vec::new();
    let mut line_no = key.line + 1;
    while line_no < lines.len() {
        let line = util::strip_comment(lines[line_no]);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            line_no += 1;
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent < key.indent
            || (indent == key.indent && !line.trim_start().starts_with("- "))
        {
            break;
        }
        let Some(rest) = line.trim_start().strip_prefix("- ") else {
            break;
        };
        let rest_trim = rest.trim();
        if !rest_trim.is_empty() {
            let col = line.find(rest_trim).unwrap_or(0);
            let start = starts[line_no] + col;
            if let Some(v) = scalar_inner(text, start, start + rest_trim.len()) {
                out.push(v);
            }
        }
        line_no += 1;
    }
    out
}

pub fn handler_refs(text: &str) -> Vec<HandlerRef> {
    let mut out = Vec::new();
    for key in yaml_scan::scan_keys(text) {
        if key.key != "notify" {
            continue;
        }
        for (name, start, end) in key_values(text, &key) {
            if name.contains("{{") || name.contains("{%") {
                continue;
            }
            out.push(HandlerRef { name, start, end });
        }
    }
    out
}

pub fn handler_ref_at(text: &str, offset: usize) -> Option<HandlerRef> {
    handler_refs(text)
        .into_iter()
        .find(|r| r.start <= offset && offset <= r.end)
}

pub fn parse_handlers(text: &str, path: &str, handlers_file: bool) -> Vec<HandlerDef> {
    let starts = util::line_starts(text);
    let lines: Vec<&str> = text.split('\n').collect();
    let keys = yaml_scan::scan_keys(text);
    let mut ranges = Vec::new();
    if handlers_file {
        ranges.push((0, lines.len()));
    } else {
        let mut stack: Vec<(usize, &str)> = Vec::new();
        for key in &keys {
            let key_col = key.column;
            while stack
                .last()
                .is_some_and(|(parent_indent, _)| key_col <= *parent_indent)
            {
                stack.pop();
            }
            let in_data_mapping = stack
                .iter()
                .any(|(_, name)| is_data_mapping_key(name));
            if key.key == "handlers" && !in_data_mapping {
                let end = keys
                    .iter()
                    .find(|k| k.line > key.line && k.column <= key_col)
                    .map(|k| k.line)
                    .unwrap_or(lines.len());
                ranges.push((key.line + 1, end));
            }
            stack.push((key_col, key.key.as_str()));
        }
    }
    let mut out = Vec::new();
    for (range_start, range_end) in ranges {
        let mut i = range_start;
        while i < range_end && i < lines.len() {
            let line = lines[i];
            let trimmed = line.trim_start();
            let lead = line.len() - trimmed.len();
            if !trimmed.starts_with("- ") || trimmed.starts_with('#') {
                i += 1;
                continue;
            }
            let mut end = i + 1;
            while end < range_end && end < lines.len() {
                let l = lines[end];
                let t = l.trim();
                if t.is_empty() || t.starts_with('#') {
                    end += 1;
                    continue;
                }
                let ind = l.len() - l.trim_start().len();
                if ind <= lead {
                    break;
                }
                end += 1;
            }
            let task_col = keys
                .iter()
                .find(|k| k.line == i)
                .map(|k| k.column)
                .unwrap_or(lead + 2);
            let mut name: Option<(String, usize, usize, usize)> = None;
            let mut topics: Vec<String> = Vec::new();
            for key in &keys {
                if key.line < i || key.line >= end {
                    continue;
                }
                let col = key.column;
                if col != task_col {
                    continue;
                }
                if key.key == "name" {
                    if let Some((v, s, e)) = scalar_value(text, key) {
                        name = Some((v, s, e, key.line));
                    }
                } else if key.key == "listen" {
                    for (v, _, _) in key_values(text, key) {
                        if !v.contains("{{") && !v.contains("{%") {
                            topics.push(v);
                        }
                    }
                }
            }
            if let Some((v, s, e, line_no)) = name {
                let pos = util::position(text, &starts, s);
                let end_pos = util::position(text, &starts, e);
                if topics.is_empty() {
                    out.push(HandlerDef {
                        name: v,
                        topic: None,
                        path: path.to_string(),
                        line: line_no,
                        start: s,
                        end: e,
                        column: pos.character,
                        end_column: end_pos.character,
                    });
                } else {
                    for topic in topics {
                        out.push(HandlerDef {
                            name: v.clone(),
                            topic: Some(topic),
                            path: path.to_string(),
                            line: line_no,
                            start: s,
                            end: e,
                            column: pos.character,
                            end_column: end_pos.character,
                        });
                    }
                }
            }
            i = end;
        }
    }
    out
}

pub fn common_dir_depth(a: &str, b: &str) -> usize {
    fn parent(p: &str) -> &str {
        p.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("")
    }
    let pa: Vec<&str> = parent(a).split('/').filter(|p| !p.is_empty()).collect();
    let pb: Vec<&str> = parent(b).split('/').filter(|p| !p.is_empty()).collect();
    pa.iter().zip(pb.iter()).take_while(|(x, y)| x == y).count()
}

pub fn find_handler<'a>(
    handlers: &'a [HandlerDef],
    doc_path: &str,
    name: &str,
) -> Option<&'a HandlerDef> {
    let mut best: Option<(&'a HandlerDef, usize)> = None;
    for handler in handlers {
        if handler.name != name && handler.topic.as_deref() != Some(name) {
            continue;
        }
        let score = if handler.path == doc_path {
            usize::MAX
        } else {
            common_dir_depth(doc_path, &handler.path)
        };
        if best.is_none_or(|(_, best_score)| score > best_score) {
            best = Some((handler, score));
        }
    }
    best.map(|(handler, _)| handler)
}

pub(crate) fn normalize_path(path: &str) -> String {
    let path = path.replace('\\', "/");
    let (drive, body) = if path.len() >= 3
        && path.as_bytes()[0].is_ascii_alphabetic()
        && path.as_bytes()[1] == b':'
        && path.as_bytes()[2] == b'/'
    {
        (Some(&path[..2]), &path[2..])
    } else {
        (None, path.as_str())
    };
    let absolute = body.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in body.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if let Some(last) = parts.last()
                    && *last != ".."
                {
                    parts.pop();
                } else if !absolute {
                    parts.push("..");
                }
            }
            _ => parts.push(part),
        }
    }
    let joined = parts.join("/");
    if let Some(drive) = drive {
        format!("{drive}/{joined}")
    } else if absolute {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".into()
    } else {
        joined
    }
}

pub(crate) fn is_absolute_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.starts_with('/')
        || path.starts_with('\\')
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'/' || bytes[2] == b'\\'))
}

fn parent_dir(path: &str) -> &str {
    path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("")
}

pub(crate) fn within_project_root(root: &str, candidate: &str) -> bool {
    let mut root = normalize_path(root);
    let mut candidate = normalize_path(candidate);
    if root.as_bytes().get(1) == Some(&b':') && root.as_bytes().get(2) == Some(&b'/') {
        root.make_ascii_lowercase();
        candidate.make_ascii_lowercase();
    }
    if root == "/" {
        return true;
    }
    let prefix = if root.ends_with('/') {
        root.clone()
    } else {
        format!("{root}/")
    };
    candidate == root.trim_end_matches('/') || candidate.starts_with(&prefix)
}

pub fn resolve_file_ref(
    project: &Project,
    structure: &Structure,
    doc_path: &str,
    file_ref: &FileRef,
) -> Option<String> {
    let value = file_ref.value.trim();
    if value.is_empty()
        || value.contains("{{")
        || value.contains("{%")
        || value.starts_with('~')
        || value.starts_with('[')
    {
        return None;
    }
    let absolute_value = value.starts_with('/')
        || value.starts_with('\\')
        || (value.len() >= 3
            && value.as_bytes()[0].is_ascii_alphabetic()
            && value.as_bytes()[1] == b':'
            && (value.as_bytes()[2] == b'/' || value.as_bytes()[2] == b'\\'));
    if absolute_value {
        let candidate = normalize_path(value);
        return (within_project_root(&structure.root, &candidate)
            && project.exists(&candidate).unwrap_or(false))
        .then_some(candidate);
    }
    let current = parent_dir(doc_path).to_string();
    let root = structure.root.trim_end_matches('/').to_string();
    let role_root = structure
        .roles
        .iter()
        .find(|role| {
            let prefix = format!("{}/", role.path.trim_end_matches('/'));
            doc_path.starts_with(&prefix)
        })
        .map(|role| role.path.trim_end_matches('/').to_string());
    let mut dirs: Vec<String> = Vec::new();
    let mut push = |dir: String| {
        if !dir.is_empty() && !dirs.contains(&dir) {
            dirs.push(dir);
        }
    };
    let role_sub = |sub: &str, push: &mut dyn FnMut(String)| {
        if let Some(role) = &role_root {
            push(format!("{role}/{sub}"));
        }
    };
    match file_ref.kind {
        FileRefKind::Template => {
            role_sub("templates", &mut push);
            push(format!("{current}/templates"));
            push(current.clone());
            role_sub("files", &mut push);
            push(format!("{root}/templates"));
            push(root.clone());
        }
        FileRefKind::Copy => {
            role_sub("files", &mut push);
            push(format!("{current}/files"));
            push(current.clone());
            if let Some(role) = &role_root {
                push(role.clone());
            }
            push(format!("{root}/files"));
            push(root.clone());
        }
        FileRefKind::Tasks => {
            push(current.clone());
            role_sub("tasks", &mut push);
            push(root.clone());
        }
        FileRefKind::Vars => {
            push(current.clone());
            push(format!("{current}/../vars"));
            role_sub("vars", &mut push);
            role_sub("defaults", &mut push);
            push(root.clone());
        }
        FileRefKind::Playbook => {
            push(current.clone());
            push(root.clone());
        }
        FileRefKind::Script => {
            role_sub("files", &mut push);
            push(current.clone());
            push(format!("{current}/files"));
            push(format!("{root}/files"));
            push(root.clone());
        }
        FileRefKind::File => {
            push(current.clone());
            role_sub("files", &mut push);
            role_sub("templates", &mut push);
            push(root.clone());
        }
    }
    for dir in dirs {
        let candidate = normalize_path(&format!("{}/{}", dir.trim_end_matches('/'), value));
        if within_project_root(&structure.root, &candidate)
            && project.exists(&candidate).unwrap_or(false)
        {
            return Some(candidate);
        }
    }
    let candidate = normalize_path(&format!("{}/{}", root, value));
    (within_project_root(&structure.root, &candidate)
        && project.exists(&candidate).unwrap_or(false))
    .then_some(candidate)
}

fn is_data_mapping_key(name: &str) -> bool {
    matches!(
        name,
        "vars"
            | "vars_files"
            | "vars_prompt"
            | "environment"
            | "args"
            | "loop_control"
            | "module_defaults"
            | "defaults"
            | "set_fact"
    )
}

pub fn file_refs(text: &str, registry: &ModuleRegistry) -> Vec<FileRef> {
    let keys = yaml_scan::scan_keys(text);
    let mut stack: Vec<(usize, Option<String>, String)> = Vec::new();
    let mut out = Vec::new();
    for key in &keys {
        let indent = key.column;
        while stack
            .last()
            .is_some_and(|(parent_indent, _, _)| indent <= *parent_indent)
        {
            stack.pop();
        }
        let in_data_mapping = stack
            .iter()
            .any(|(_, module, name)| module.is_none() && is_data_mapping_key(name));
        let inside_module = stack.iter().any(|(_, module, _)| module.is_some());
        let enclosing = stack.last().and_then(|(_, module, _)| module.as_deref());
        let file_argument = key.key == "file" && enclosing.is_some();
        let module_name = if in_data_mapping || is_data_mapping_key(&key.key) {
            None
        } else {
            registry
                .find(&key.key)
                .map(|module| module.name.as_str())
                .or_else(|| (key.key == "script").then_some("script"))
        };
        if !file_argument
            && let Some(short) = module_name
        {
            if matches!(
                short,
                "include_tasks" | "import_tasks" | "include_vars" | "import_playbook" | "script"
            ) && !key.value.starts_with('{')
                && !key.value.starts_with('[')
                && let Some((value, start, end)) = scalar_value(text, key)
            {
                let kind = match short {
                    "include_vars" => FileRefKind::Vars,
                    "import_playbook" => FileRefKind::Playbook,
                    "script" => FileRefKind::Script,
                    _ => FileRefKind::Tasks,
                };
                out.push(FileRef {
                    value,
                    start,
                    end,
                    kind,
                });
            }
            stack.push((indent, Some(short.to_string()), key.key.clone()));
        } else {
            if key.key == "vars_files" && !in_data_mapping && !inside_module {
                for (value, start, end) in key_values(text, key) {
                    if !value.contains("{{") && !value.contains("{%") {
                        out.push(FileRef {
                            value,
                            start,
                            end,
                            kind: FileRefKind::Vars,
                        });
                    }
                }
            } else if key.key == "import_playbook"
                && !in_data_mapping
                && !inside_module
                && let Some((value, start, end)) = scalar_value(text, key)
            {
                out.push(FileRef {
                    value,
                    start,
                    end,
                    kind: FileRefKind::Playbook,
                });
            } else if key.key == "src"
                && let Some(module) = enclosing
                && let Some((value, start, end)) = scalar_value(text, key)
            {
                let kind = match module {
                    "template" => FileRefKind::Template,
                    "copy" => FileRefKind::Copy,
                    "script" => FileRefKind::Script,
                    _ => FileRefKind::File,
                };
                out.push(FileRef {
                    value,
                    start,
                    end,
                    kind,
                });
            } else if key.key == "file"
                && let Some(module) = enclosing
                && let Some((value, start, end)) = scalar_value(text, key)
            {
                let kind = match module {
                    "include_tasks" | "import_tasks" => FileRefKind::Tasks,
                    "include_vars" => FileRefKind::Vars,
                    _ => FileRefKind::File,
                };
                out.push(FileRef {
                    value,
                    start,
                    end,
                    kind,
                });
            }
            stack.push((indent, None, key.key.clone()));
        }
    }
    out
}

pub fn file_ref_at(text: &str, offset: usize, registry: &ModuleRegistry) -> Option<FileRef> {
    file_refs(text, registry)
        .into_iter()
        .find(|r| r.start <= offset && offset <= r.end)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InventoryKind {
    Group,
    Host,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InventorySymbol {
    pub kind: InventoryKind,
    pub name: String,
    pub path: String,
    pub line: usize,
    pub column: u32,
    pub end_column: u32,
}

fn parse_ini_inventory(text: &str, path: &str) -> Vec<InventorySymbol> {
    let starts = util::line_starts(text);
    let mut out = Vec::new();
    let mut section = String::new();
    for (line_no, raw) in text.split('\n').enumerate() {
        let code = util::strip_ini_comment(raw);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        let line_offset = starts.get(line_no).copied().unwrap_or(0);
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let inner = &trimmed[1..trimmed.len() - 1];
            let (group, suffix) = match inner.split_once(':') {
                Some((group, suffix)) => (group.trim(), suffix.trim().to_ascii_lowercase()),
                None => (inner.trim(), String::new()),
            };
            if !group.is_empty() {
                let start = line_offset + raw.find(group).unwrap_or(0);
                let pos = util::position(text, &starts, start);
                let end_pos = util::position(text, &starts, start + group.len());
                out.push(InventorySymbol {
                    kind: InventoryKind::Group,
                    name: group.to_string(),
                    path: path.to_string(),
                    line: line_no,
                    column: pos.character,
                    end_column: end_pos.character,
                });
            }
            section = suffix;
            continue;
        }
        if section == "vars" {
            continue;
        }
        let Some(token) = trimmed.split_whitespace().next() else {
            continue;
        };
        if token.contains('=') {
            continue;
        }
        let start = line_offset + raw.find(token).unwrap_or(0);
        let pos = util::position(text, &starts, start);
        let end_pos = util::position(text, &starts, start + token.len());
        out.push(InventorySymbol {
            kind: if section == "children" {
                InventoryKind::Group
            } else {
                InventoryKind::Host
            },
            name: token.to_string(),
            path: path.to_string(),
            line: line_no,
            column: pos.character,
            end_column: end_pos.character,
        });
    }
    out
}

struct JsonPositionScanner<'a> {
    text: &'a str,
    bytes: &'a [u8],
    i: usize,
    positions: std::collections::HashMap<Vec<String>, (usize, usize)>,
}

impl<'a> JsonPositionScanner<'a> {
    fn skip_ws(&mut self) {
        while self.i < self.bytes.len() && self.bytes[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn scan_string(&mut self) -> Option<(String, usize, usize)> {
        if self.bytes.get(self.i) != Some(&b'"') {
            return None;
        }
        let start = self.i;
        self.i += 1;
        let inner_start = self.i;
        let mut escaped = false;
        while self.i < self.bytes.len() {
            let b = self.bytes[self.i];
            if escaped {
                escaped = false;
                self.i += 1;
                continue;
            }
            if b == b'\\' {
                escaped = true;
                self.i += 1;
                continue;
            }
            if b == b'"' {
                let inner_end = self.i;
                self.i += 1;
                let raw = &self.text[start..self.i];
                let value = serde_json::from_str::<String>(raw).unwrap_or_default();
                return Some((value, inner_start, inner_end));
            }
            self.i += 1;
        }
        None
    }

    fn scan_value(&mut self, path: &mut Vec<String>) {
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.i) else {
            return;
        };
        match b {
            b'{' => {
                self.i += 1;
                self.skip_ws();
                if self.bytes.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return;
                }
                loop {
                    self.skip_ws();
                    let Some((key, start, end)) = self.scan_string() else {
                        return;
                    };
                    self.skip_ws();
                    if self.bytes.get(self.i) == Some(&b':') {
                        self.i += 1;
                    } else {
                        return;
                    }
                    path.push(key);
                    self.positions.insert(path.clone(), (start, end));
                    self.scan_value(path);
                    path.pop();
                    self.skip_ws();
                    match self.bytes.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return;
                        }
                        _ => return,
                    }
                }
            }
            b'[' => {
                self.i += 1;
                self.skip_ws();
                if self.bytes.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return;
                }
                let mut index = 0usize;
                loop {
                    path.push(format!("#{index}"));
                    self.skip_ws();
                    if self.bytes.get(self.i) == Some(&b'"') {
                        if let Some((_, start, end)) = self.scan_string() {
                            self.positions.insert(path.clone(), (start, end));
                        }
                    } else {
                        self.scan_value(path);
                    }
                    path.pop();
                    index += 1;
                    self.skip_ws();
                    match self.bytes.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return;
                        }
                        _ => return,
                    }
                }
            }
            b'"' => {
                self.scan_string();
            }
            _ => {
                while self.i < self.bytes.len()
                    && !matches!(self.bytes[self.i], b',' | b'}' | b']')
                    && !self.bytes[self.i].is_ascii_whitespace()
                {
                    self.i += 1;
                }
            }
        }
    }
}

struct JsonInventoryContext<'a> {
    positions: &'a std::collections::HashMap<Vec<String>, (usize, usize)>,
    text: &'a str,
    starts: &'a [usize],
    path: &'a str,
}

fn push_json_inventory_symbol(
    out: &mut Vec<InventorySymbol>,
    ctx: &JsonInventoryContext<'_>,
    kind: InventoryKind,
    name: &str,
    position_path: &[String],
) {
    let (start, end) = ctx.positions.get(position_path).copied().unwrap_or((0, 0));
    let pos = util::position(ctx.text, ctx.starts, start);
    let end_pos = util::position(ctx.text, ctx.starts, end);
    out.push(InventorySymbol {
        kind,
        name: name.to_string(),
        path: ctx.path.to_string(),
        line: pos.line as usize,
        column: pos.character,
        end_column: end_pos.character,
    });
}

fn collect_json_inventory_group(
    name: &str,
    value: &serde_json::Value,
    out: &mut Vec<InventorySymbol>,
    ctx: &JsonInventoryContext<'_>,
    position_path: &mut Vec<String>,
) {
    push_json_inventory_symbol(
        out,
        ctx,
        InventoryKind::Group,
        name,
        position_path,
    );
    let Some(group) = value.as_object() else {
        return;
    };
    if let Some(hosts) = group.get("hosts") {
        position_path.push("hosts".to_string());
        match hosts {
            serde_json::Value::Object(hosts) => {
                for host in hosts.keys() {
                    position_path.push(host.clone());
                    push_json_inventory_symbol(
                        out,
                        ctx,
                        InventoryKind::Host,
                        host,
                        position_path,
                    );
                    position_path.pop();
                }
            }
            serde_json::Value::Array(hosts) => {
                for (index, host) in hosts.iter().enumerate() {
                    if let Some(host) = host.as_str() {
                        position_path.push(format!("#{index}"));
                        push_json_inventory_symbol(
                            out,
                            ctx,
                            InventoryKind::Host,
                            host,
                            position_path,
                        );
                        position_path.pop();
                    }
                }
            }
            _ => {}
        }
        position_path.pop();
    }
    if let Some(children) = group.get("children") {
        position_path.push("children".to_string());
        match children {
            serde_json::Value::Object(children) => {
                for (child, value) in children {
                    position_path.push(child.clone());
                    collect_json_inventory_group(child, value, out, ctx, position_path);
                    position_path.pop();
                }
            }
            serde_json::Value::Array(children) => {
                for (index, child) in children.iter().enumerate() {
                    if let Some(child) = child.as_str() {
                        position_path.push(format!("#{index}"));
                        let empty = serde_json::Value::Null;
                        collect_json_inventory_group(child, &empty, out, ctx, position_path);
                        position_path.pop();
                    }
                }
            }
            _ => {}
        }
        position_path.pop();
    }
}

fn parse_json_inventory(text: &str, path: &str) -> Vec<InventorySymbol> {
    let Ok(serde_json::Value::Object(root)) = serde_json::from_str(text) else {
        return Vec::new();
    };
    let starts = util::line_starts(text);
    let mut scanner = JsonPositionScanner {
        text,
        bytes: text.as_bytes(),
        i: 0,
        positions: std::collections::HashMap::new(),
    };
    let mut scan_path = Vec::new();
    scanner.scan_value(&mut scan_path);
    let positions = scanner.positions;
    let ctx = JsonInventoryContext {
        positions: &positions,
        text,
        starts: &starts,
        path,
    };
    let mut out = Vec::new();
    let mut position_path = Vec::new();
    for (name, value) in &root {
        if name == "_meta" {
            continue;
        }
        position_path.push(name.clone());
        collect_json_inventory_group(name, value, &mut out, &ctx, &mut position_path);
        position_path.pop();
    }
    out
}

fn parse_yaml_inventory(text: &str, path: &str) -> Vec<InventorySymbol> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Role {
        Group,
        Vars,
        Hosts,
        Children,
        Host,
        Other,
    }
    let starts = util::line_starts(text);
    let keys = yaml_scan::scan_keys(text);
    let top_indent = keys.iter().map(|key| key.column).min().unwrap_or(0);
    let mut stack: Vec<(usize, Role)> = Vec::new();
    let mut out = Vec::new();
    for key in &keys {
        let indent = key.column;
        while stack
            .last()
            .is_some_and(|(parent_indent, _)| indent <= *parent_indent)
        {
            stack.pop();
        }
        let parent = stack.last().map(|(_, role)| *role);
        let in_vars = stack.iter().any(|(_, role)| *role == Role::Vars);
        let role = if in_vars {
            Role::Other
        } else if indent == top_indent || parent == Some(Role::Children) {
            Role::Group
        } else if parent == Some(Role::Hosts) {
            Role::Host
        } else if parent == Some(Role::Group) {
            match key.key.as_str() {
                "vars" => Role::Vars,
                "hosts" => Role::Hosts,
                "children" => Role::Children,
                _ => Role::Other,
            }
        } else {
            Role::Other
        };
        let kind = match role {
            Role::Group => Some(InventoryKind::Group),
            Role::Host => Some(InventoryKind::Host),
            _ => None,
        };
        if let Some(kind) = kind {
            let pos = util::position(text, &starts, key.key_start);
            let end_pos = util::position(text, &starts, key.key_end);
            out.push(InventorySymbol {
                kind,
                name: key.key.clone(),
                path: path.to_string(),
                line: key.line,
                column: pos.character,
                end_column: end_pos.character,
            });
        }
        stack.push((indent, role));
    }
    out
}

pub fn parse_inventory(text: &str, path: &str) -> Vec<InventorySymbol> {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".json") {
        parse_json_inventory(text, path)
    } else if lower.ends_with(".yml") || lower.ends_with(".yaml") {
        parse_yaml_inventory(text, path)
    } else {
        parse_ini_inventory(text, path)
    }
}

pub fn find_inventory_symbol<'a>(
    symbols: &'a [InventorySymbol],
    doc_path: &str,
    name: &str,
) -> Option<&'a InventorySymbol> {
    let mut best: Option<(&InventorySymbol, usize)> = None;
    for symbol in symbols {
        if symbol.name != name {
            continue;
        }
        let score = if symbol.path == doc_path {
            usize::MAX
        } else {
            common_dir_depth(doc_path, &symbol.path)
        };
        if best.is_none_or(|(_, best_score)| score > best_score) {
            best = Some((symbol, score));
        }
    }
    best.map(|(symbol, _)| symbol)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRef {
    pub name: String,
    pub start: usize,
    pub end: usize,
}

pub fn host_refs(text: &str) -> Vec<HostRef> {
    let mut out = Vec::new();
    for key in yaml_scan::scan_keys(text) {
        if key.key != "hosts" && key.key != "delegate_to" {
            continue;
        }
        for (value, start, end) in key_values(text, &key) {
            if value.contains("{{") || value.contains("{%") {
                continue;
            }
            let bytes = text.as_bytes();
            let mut i = start;
            while i < end {
                let allowed =
                    |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.';
                if allowed(bytes[i]) {
                    let token_start = i;
                    while i < end && allowed(bytes[i]) {
                        i += 1;
                    }
                    out.push(HostRef {
                        name: text[token_start..i].to_string(),
                        start: token_start,
                        end: i,
                    });
                } else {
                    i += 1;
                }
            }
        }
    }
    out
}

pub fn host_ref_at(text: &str, offset: usize) -> Option<HostRef> {
    host_refs(text)
        .into_iter()
        .find(|r| r.start <= offset && offset <= r.end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_list_handlers_are_not_duplicated() {
        let refs = handler_refs("- copy:\n    src: x\n  notify: [Restart web, Reload service]\n");
        let names: Vec<_> = refs.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["Restart web", "Reload service"]);
    }

    #[test]
    fn include_module_file_arguments_are_resolved() {
        let registry = ModuleRegistry::new();
        let refs = file_refs(
            "include_tasks:\n  file: tasks.yml\ninclude_vars:\n  file: vars.yml\n",
            &registry,
        );
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0].value, "tasks.yml");
        assert_eq!(refs[0].kind, FileRefKind::Tasks);
        assert_eq!(refs[1].value, "vars.yml");
        assert_eq!(refs[1].kind, FileRefKind::Vars);
        let refs = file_refs("script: deploy.sh\n", &registry);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].value, "deploy.sh");
        assert_eq!(refs[0].kind, FileRefKind::Script);
        let refs = file_refs("vars:\n  copy:\n    src: something\n", &registry);
        assert!(refs.is_empty());
        let calls = module_call_keys_with("vars:\n  config:\n    copy: {}\n", |name| {
            registry.find(name).is_some()
        });
        assert!(calls.is_empty());
        let refs = file_refs(
            "template:\n  extra:\n    src: nested.j2\n  src: real.j2\n",
            &registry,
        );
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].value, "real.j2");
    }

    #[test]
    fn handlers_inside_variable_data_are_not_parsed() {
        let text = "- hosts: all\n  vars:\n    handlers:\n      - name: fake\n";
        assert!(parse_handlers(text, "/p/site.yml", false).is_empty());
    }

    #[test]
    fn role_refs_skip_nested_lists_and_keep_value_offsets() {
        let text = "roles:\n  - role: web\n    vars:\n      packages:\n        - nginx\n  - name: r\n";
        let refs = role_refs(text);
        assert_eq!(
            refs.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            vec!["web", "r"]
        );
        assert_eq!(&text[refs[0].start..refs[0].end], "web");
        assert_eq!(&text[refs[1].start..refs[1].end], "r");
    }

    #[test]
    fn file_references_cannot_escape_project_root() {
        let mock = openidea_plugin::mock::MockHost::install();
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        mock.add_file("/etc/passwd", "root");
        mock.add_file("/p/ok.yml", "x: 1\n");
        let project = openidea_plugin::host::project_of("/p/site.yml").unwrap();
        let structure = Structure {
            root: "/p".into(),
            ..Structure::default()
        };
        let absolute = FileRef {
            value: "/etc/passwd".into(),
            start: 0,
            end: 0,
            kind: FileRefKind::File,
        };
        assert!(resolve_file_ref(&project, &structure, "/p/site.yml", &absolute).is_none());
        let relative = FileRef {
            value: "../etc/passwd".into(),
            start: 0,
            end: 0,
            kind: FileRefKind::File,
        };
        assert!(resolve_file_ref(&project, &structure, "/p/site.yml", &relative).is_none());
        let windows_relative = FileRef {
            value: r"..\..\etc\passwd".into(),
            start: 0,
            end: 0,
            kind: FileRefKind::File,
        };
        assert!(
            resolve_file_ref(&project, &structure, "/p/site.yml", &windows_relative).is_none()
        );
        assert_eq!(normalize_path(r"C:\p\..\secret"), "C:/secret");
        assert_eq!(normalize_path(r"..\..\secret"), "../../secret");
        assert!(within_project_root(
            r"C:\Project",
            r"c:\project\roles\web\tasks\main.yml"
        ));
        let inside = FileRef {
            value: "ok.yml".into(),
            start: 0,
            end: 0,
            kind: FileRefKind::File,
        };
        assert_eq!(
            resolve_file_ref(&project, &structure, "/p/site.yml", &inside).as_deref(),
            Some("/p/ok.yml")
        );
    }

    #[test]
    fn yaml_inventory_ignores_hosts_and_children_inside_vars() {
        let text = "all:\n  vars:\n    hosts:\n      web1: 1\n    children:\n      nested: {}\n";
        let symbols = parse_inventory(text, "/p/inventory.yml");
        assert_eq!(
            symbols.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec!["all"]
        );
    }

    #[test]
    fn yaml_inventory_distinguishes_groups_from_vars_mappings() {
        let text = "all:\n  children:\n    vars:\n      hosts:\n        web1:\n    hosts:\n      hosts:\n        web2:\n  vars:\n    hosts:\n      fake:\n";
        let symbols = parse_inventory(text, "/p/inventory.yml");
        let pairs: Vec<_> = symbols
            .iter()
            .map(|s| (s.kind, s.name.as_str()))
            .collect();
        assert!(pairs.contains(&(InventoryKind::Group, "all")));
        assert!(pairs.contains(&(InventoryKind::Group, "vars")));
        assert!(pairs.contains(&(InventoryKind::Group, "hosts")));
        assert!(pairs.contains(&(InventoryKind::Host, "web1")));
        assert!(pairs.contains(&(InventoryKind::Host, "web2")));
        assert!(!pairs.iter().any(|(_, name)| *name == "fake"));
        let top_level = parse_inventory("vars:\n  hosts:\n    web3:\n", "/p/inventory.yml");
        assert!(
            top_level
                .iter()
                .any(|s| s.kind == InventoryKind::Group && s.name == "vars")
        );
        assert!(
            top_level
                .iter()
                .any(|s| s.kind == InventoryKind::Host && s.name == "web3")
        );
    }

    #[test]
    fn json_inventory_is_parsed_structurally() {
        let text = r#"{
  "all": {
    "hosts": {"web1": null},
    "children": {"web": {"hosts": {"web2": null}}}
  }
}"#;
        let symbols = parse_inventory(text, "/p/inventory.json");
        let names: Vec<_> = symbols
            .iter()
            .map(|symbol| (symbol.kind, symbol.name.as_str()))
            .collect();
        assert!(names.contains(&(InventoryKind::Group, "all")));
        assert!(names.contains(&(InventoryKind::Group, "web")));
        assert!(names.contains(&(InventoryKind::Host, "web1")));
        assert!(names.contains(&(InventoryKind::Host, "web2")));
        assert!(!names.iter().any(|(_, name)| name.contains("{\"all")));
    }

    #[test]
    fn json_inventory_positions_follow_paths_not_key_names() {
        let text = "{\n  \"all\": {\n    \"hosts\": {\n      \"hosts\": null\n    }\n  }\n}\n";
        let symbols = parse_inventory(text, "/p/inventory.json");
        let host = symbols
            .iter()
            .find(|s| s.kind == InventoryKind::Host && s.name == "hosts")
            .unwrap();
        assert_eq!(host.line, 3);

        let text = "{\n  \"all\": {\n    \"children\": {\n      \"z\": {\"hosts\": {\"web1\": null}},\n      \"a\": {\"hosts\": {\"web1\": null}}\n    }\n  }\n}\n";
        let symbols = parse_inventory(text, "/p/inventory.json");
        let group_a = symbols
            .iter()
            .find(|s| s.kind == InventoryKind::Group && s.name == "a")
            .unwrap();
        let hosts: Vec<_> = symbols
            .iter()
            .filter(|s| s.kind == InventoryKind::Host && s.name == "web1")
            .collect();
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].line, group_a.line);
        assert_ne!(hosts[0].line, hosts[1].line);
    }

    #[test]
    fn ini_inventory_ignores_semicolon_comments() {
        let symbols = parse_inventory("[web]\n; disabled host\nweb1\n", "/p/inventory.ini");
        assert_eq!(
            symbols
                .iter()
                .filter(|symbol| symbol.kind == InventoryKind::Host)
                .map(|symbol| symbol.name.as_str())
                .collect::<Vec<_>>(),
            vec!["web1"]
        );
    }

    #[test]
    fn flow_lists_handle_empty_and_yaml_quotes() {
        let refs = handler_refs("notify: []\n");
        assert!(refs.is_empty());
        let refs = handler_refs("notify: ['restart ''web''', 'reload, now']\n");
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0].name, "restart 'web'");
        assert_eq!(refs[1].name, "reload, now");
        let registry = ModuleRegistry::new();
        let file_refs = file_refs("include_vars: {file: vars.yml}\n", &registry);
        assert_eq!(file_refs.len(), 1);
        assert_eq!(file_refs[0].value, "vars.yml");
        assert_eq!(file_refs[0].kind, FileRefKind::Vars);
    }

    #[test]
    fn block_list_values_strip_trailing_comments() {
        let refs = handler_refs("notify:\n  - Restart web # comment\n");
        assert_eq!(refs[0].name, "Restart web");
        let hosts = host_refs("hosts:\n  - web # comment\n");
        assert_eq!(
            hosts.iter().map(|h| h.name.as_str()).collect::<Vec<_>>(),
            vec!["web"]
        );
    }

    #[test]
    fn same_indent_block_sequences_are_parsed() {
        let refs = handler_refs("notify:\n- Restart web\n");
        assert_eq!(refs[0].name, "Restart web");
        let handlers = parse_handlers(
            "handlers:\n- name: Restart web\n  debug:\n    msg: hi\n",
            "/p/site.yml",
            false,
        );
        assert_eq!(handlers.len(), 1);
        assert_eq!(handlers[0].name, "Restart web");
        let roles = role_refs("roles:\n- web\n");
        assert_eq!(roles[0].name, "web");
    }

    #[test]
    fn scalar_unescaping_flow_mappings_and_data_mappings() {
        let refs = handler_refs("notify: \"Restart \\\"web\\\"\"\n");
        assert_eq!(refs[0].name, "Restart \"web\"");
        let registry = ModuleRegistry::new();
        let refs = file_refs("include_vars: {name: foo, file: vars.yml}\n", &registry);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].value, "vars.yml");
        let refs = file_refs("copy: {dest: x, src: y}\n", &registry);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].value, "y");
        let handlers = parse_handlers(
            "- set_fact:\n    handlers:\n      - name: fake\n",
            "/p/site.yml",
            false,
        );
        assert!(handlers.is_empty());
        let refs = file_refs("- set_fact:\n    include_vars: config\n", &registry);
        assert!(refs.is_empty());
        let refs = file_refs("vars:\n  vars_files:\n    - secret.yml\n", &registry);
        assert!(refs.is_empty());
    }

    #[test]
    fn role_refs_handle_continuation_lines_and_flow_lists() {
        let refs = role_refs("roles:\n  - tags: x\n    role: web\n");
        assert_eq!(
            refs.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            vec!["web"]
        );
        let refs = role_refs("roles: [web, \"db\"]\n");
        assert_eq!(
            refs.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            vec!["web", "db"]
        );
    }

    #[test]
    fn json_inventory_handles_meta_and_array_hosts() {
        let text = r#"{"_meta":{"hostvars":{"h1":{}}},"web":{"hosts":["h1"]}}"#;
        let symbols = parse_inventory(text, "/p/inventory.json");
        assert!(
            symbols
                .iter()
                .any(|s| s.kind == InventoryKind::Host && s.name == "h1")
        );
        assert!(!symbols.iter().any(|s| s.name == "_meta"));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PluginValueKind {
    Become,
    Connection,
    Strategy,
    Shell,
}

impl PluginValueKind {
    pub fn docs_suffix(self) -> &'static str {
        match self {
            Self::Become => "become",
            Self::Connection => "connection",
            Self::Strategy => "strategy",
            Self::Shell => "shell",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginValueRef {
    pub name: String,
    pub start: usize,
    pub end: usize,
    pub kind: PluginValueKind,
}

pub fn plugin_value_refs(text: &str) -> Vec<PluginValueRef> {
    let mut out = Vec::new();
    for key in yaml_scan::scan_keys(text) {
        let kind = match key.key.as_str() {
            "become_method" | "ansible_become_method" => PluginValueKind::Become,
            "connection" | "ansible_connection" => PluginValueKind::Connection,
            "strategy" => PluginValueKind::Strategy,
            "ansible_shell_type" => PluginValueKind::Shell,
            _ => continue,
        };
        if let Some((value, start, end)) = scalar_value(text, &key) {
            if value.contains("{{") || value.contains("{%") {
                continue;
            }
            out.push(PluginValueRef {
                name: value,
                start,
                end,
                kind,
            });
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectionRef {
    pub name: String,
    pub start: usize,
    pub end: usize,
}

pub fn collection_refs(text: &str) -> Vec<CollectionRef> {
    let mut out = Vec::new();
    for key in yaml_scan::scan_keys(text) {
        if key.key != "collections" {
            continue;
        }
        for (value, start, end) in key_values(text, &key) {
            if value.contains("{{") || value.contains("{%") {
                continue;
            }
            out.push(CollectionRef {
                name: value,
                start,
                end,
            });
        }
    }
    out
}

pub fn module_default_keys(text: &str) -> Vec<yaml_scan::KeyLine> {
    let keys = yaml_scan::scan_keys(text);
    let mut stack: Vec<(usize, &str)> = Vec::new();
    let mut out = Vec::new();
    for key in &keys {
        let indent = key.column;
        while stack
            .last()
            .is_some_and(|(parent_indent, _)| indent <= *parent_indent)
        {
            stack.pop();
        }
        if stack
            .last()
            .is_some_and(|(_, name)| *name == "module_defaults")
        {
            out.push(key.clone());
        }
        stack.push((indent, key.key.as_str()));
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleNameRef {
    pub name: String,
    pub start: usize,
    pub end: usize,
}

pub fn action_module_refs(text: &str) -> Vec<ModuleNameRef> {
    let mut out = Vec::new();
    for key in yaml_scan::scan_keys(text) {
        if key.key != "action" && key.key != "local_action" {
            continue;
        }
        let Some((value, start, end)) = scalar_value(text, &key) else {
            continue;
        };
        if value.contains("{{") || value.contains("{%") {
            continue;
        }
        let raw = &text[start..end];
        let Some(token) = raw.split_whitespace().next() else {
            continue;
        };
        let col = raw.find(token).unwrap_or(0);
        out.push(ModuleNameRef {
            name: token.to_string(),
            start: start + col,
            end: start + col + token.len(),
        });
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleRef {
    pub name: String,
    pub start: usize,
    pub end: usize,
}

pub fn role_refs(text: &str) -> Vec<RoleRef> {
    let starts = util::line_starts(text);
    let lines: Vec<&str> = text.split('\n').collect();
    let keys = yaml_scan::scan_keys(text);
    let mut out = Vec::new();
    let push_scalar = |out: &mut Vec<RoleRef>, line_no: usize, value: &str, offset: usize| {
        let line_start = starts.get(line_no).copied().unwrap_or(0);
        let start = line_start + offset;
        if let Some((value, start, end)) =
            yaml_scan::scalar_value_at(text, start, start + value.len())
            && !value.is_empty()
            && !value.contains("{{")
        {
            out.push(RoleRef {
                name: value,
                start,
                end,
            });
        }
    };
    for key in &keys {
        if key.key != "roles" {
            continue;
        }
        if !key.value.is_empty() {
            for (value, start, end) in key_values(text, key) {
                if !value.is_empty() && !value.contains("{{") && !value.contains(':') {
                    out.push(RoleRef {
                        name: value,
                        start,
                        end,
                    });
                }
            }
            continue;
        }
        let mut line_no = key.line + 1;
        let mut item_indent: Option<usize> = None;
        while line_no < lines.len() {
            let raw = lines[line_no];
            let code = util::strip_comment(raw);
            let trimmed = code.trim();
            if trimmed.is_empty() {
                line_no += 1;
                continue;
            }
            let leading = code.trim_start();
            let indent = code.len() - leading.len();
            let is_item = leading.starts_with("- ");
            match item_indent {
                None => {
                    if indent < key.indent
                        || (indent == key.indent && !is_item)
                        || !is_item
                    {
                        break;
                    }
                    item_indent = Some(indent);
                }
                Some(item_indent) => {
                    if indent < item_indent
                        || (indent == item_indent && !is_item)
                    {
                        break;
                    }
                    if indent != item_indent {
                        if indent == item_indent + 2 {
                            let mapping = leading.trim_end();
                            for prefix in ["role:", "name:"] {
                                if let Some(value) = mapping.strip_prefix(prefix) {
                                    let lead = value.len() - value.trim_start().len();
                                    let value = value.trim();
                                    if !value.is_empty() {
                                        push_scalar(
                                            &mut out,
                                            line_no,
                                            value,
                                            indent + prefix.len() + lead,
                                        );
                                    }
                                    break;
                                }
                            }
                        }
                        line_no += 1;
                        continue;
                    }
                }
            }
            let rest = leading.strip_prefix("- ").unwrap_or("");
            let rest_trim = rest.trim();
            let rest_lead = rest.len() - rest.trim_start().len();
            let rest_offset = indent + 2 + rest_lead;
            let (value_raw, value_offset) = if let Some(value) = rest_trim.strip_prefix("role:") {
                let lead = value.len() - value.trim_start().len();
                (value.trim(), rest_offset + "role:".len() + lead)
            } else if let Some(value) = rest_trim.strip_prefix("name:") {
                let lead = value.len() - value.trim_start().len();
                (value.trim(), rest_offset + "name:".len() + lead)
            } else if !rest_trim.contains(':') {
                (rest_trim, rest_offset)
            } else {
                ("", 0)
            };
            if !value_raw.is_empty() {
                push_scalar(&mut out, line_no, value_raw, value_offset);
            }
            line_no += 1;
        }
    }
    out
}

pub fn role_ref_at(text: &str, offset: usize) -> Option<RoleRef> {
    role_refs(text)
        .into_iter()
        .find(|r| r.start <= offset && offset <= r.end)
}

pub fn find_role<'a>(structure: &'a Structure, name: &str) -> Option<&'a crate::structure::Role> {
    structure.roles.iter().find(|role| role.name == name)
}

/// Keys that look like module invocations in task position.
pub fn module_call_keys(text: &str, registry: &ModuleRegistry) -> Vec<yaml_scan::KeyLine> {
    module_call_keys_with(text, |key| {
        registry.find(key).is_some() || crate::is_module_fqcn(key)
    })
}

/// Keys that look like module invocations in task position, using `is_module_name`
/// to decide whether a key names a module.
pub fn module_call_keys_with(
    text: &str,
    is_module_name: impl Fn(&str) -> bool,
) -> Vec<yaml_scan::KeyLine> {
    let keys = yaml_scan::scan_keys(text);
    let mut stack: Vec<(usize, bool, &str)> = Vec::new();
    let mut out = Vec::new();
    for key in &keys {
        let indent = key.column;
        while stack
            .last()
            .is_some_and(|(parent_indent, _, _)| indent <= *parent_indent)
        {
            stack.pop();
        }
        let inside_module = stack.iter().rev().any(|(_, is_module, _)| *is_module);
        let in_data_mapping = stack
            .iter()
            .any(|(_, is_module, name)| !*is_module && is_data_mapping_key(name));
        let is_module = !inside_module && !in_data_mapping && is_module_name(&key.key);
        if is_module {
            out.push(key.clone());
        }
        stack.push((indent, is_module, key.key.as_str()));
    }
    out
}

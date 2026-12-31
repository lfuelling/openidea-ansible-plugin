//! Ansible support for OpenIDEA.
//!
//! Features:
//! * cross-file variable indexing (group_vars, host_vars, roles, playbooks, inventories)
//! * go-to-definition, completion, document links, hover and diagnostics for variables
//! * Jinja2 injections into YAML/INI/JSON and underlying-language injections into Jinja
//! * Ansible Vault encrypt/decrypt/edit/view commands
//! * ansible-lint diagnostics
//! * project-structure detection
//! * module/parameter documentation for collections, modules and FQDNs
//! * Search Everywhere categories and Run Anything integration

#[cfg(test)]
mod fuzz_tests;
mod jinja;
mod jinja_docs;
mod keywords;
mod lint;
mod modules;
mod nav;
mod structure;
mod util;
mod vars;
mod vault;
mod yaml_scan;

use std::collections::{HashMap, HashSet};

use openidea_plugin::diagnostics::DiagnosticsProvider;
use openidea_plugin::host::{self, Command as HostCommand, Project};
use openidea_plugin::hover::{Hover, HoverProvider};
use openidea_plugin::indexing::{Anchor, Document as IndexDocument, DocumentIndexer, Edges};
use openidea_plugin::language_features::{
    DocumentLink, DocumentSymbol, FoldRange, Highlight as FeatureHighlight, Injection, Injections,
    LanguageFeatures,
};
use openidea_plugin::providers::{CompletionItem, CompletionKind, Document, Providers};
use openidea_plugin::search::{SearchItem, SearchPage, SearchProvider, SearchTarget};
use openidea_plugin::semantic_tokens::{SemanticToken, SemanticTokens, TokenKind, TokenModifier};
use openidea_plugin::syntax::{
    Fold, FoldKind, Highlight, Symbol, SymbolKind, SyntaxProvider, Token,
};
use openidea_plugin::syntax_decorations::{SyntaxDecorationRequest, SyntaxDecorations, SyntaxMark};
use openidea_plugin::views::{View, ViewEvent, Viewport, Views};
use openidea_plugin::{
    ContentAction, ContentTab, ContentTabAction, ContentTabReply, Context, Diagnostic, Error,
    Event, HttpRequest, Invocation, Location, Plugin, Position, Range, Severity, register_plugin,
};

use crate::structure::Structure;
use crate::vars::{VarDef, VarIndex};

const COMMANDS: &[(&str, &str)] = &[
    ("ansible.lint", "Run ansible-lint"),
    ("ansible.structure", "Show Ansible project structure"),
    ("ansible.vault.encrypt", "Encrypt file with Ansible Vault"),
    ("ansible.vault.decrypt", "Decrypt Ansible Vault file"),
    ("ansible.vault.edit", "Edit Ansible Vault file"),
    ("ansible.vault.view", "View decrypted Ansible Vault file"),
    ("ansible.module-doc", "Show Ansible module documentation"),
    ("ansible.refresh-index", "Rebuild Ansible variable index"),
    ("ansible.run-playbook", "Run ansible-playbook"),
    ("ansible.inventory", "Show Ansible inventory graph"),
    ("ansible.open-path", "Open a file"),
];

const MODULE_YELLOW_DARK: &str = "#e8c25b";
const MODULE_YELLOW_LIGHT: &str = "#9e880d";
const MODULE_MISSING_DARK: &str = "#f57e84";
const MODULE_MISSING_LIGHT: &str = "#c62828";

const BECOME_METHODS: &[&str] = &[
    "sudo",
    "su",
    "runas",
    "doas",
    "pbrun",
    "pfexec",
    "dzdo",
    "ksu",
    "machinectl",
    "sesu",
    "enable",
];
const CONNECTIONS: &[&str] = &[
    "local",
    "ssh",
    "psrp",
    "winrm",
    "paramiko_ssh",
    "docker",
    "podman",
    "network_cli",
    "netconf",
    "httpapi",
    "grpc",
    "aws_ssm",
    "chroot",
    "lxc",
    "lxd",
    "libvirt_qemu",
    "libvirt_lxc",
];
const STRATEGIES: &[&str] = &[
    "linear",
    "free",
    "host_pinned",
    "debug",
    "mitogen_linear",
    "mitogen_free",
    "mitogen_host_pinned",
];
const SHELLS: &[&str] = &["sh", "csh", "fish", "powershell", "cmd", "pwsh"];
const JINJA_KEYWORD: (&str, &str) = ("#cf8e6d", "#0033b3");
const JINJA_STRING: (&str, &str) = ("#6aab73", "#067d17");
const JINJA_NUMBER: (&str, &str) = ("#2aacb8", "#1750eb");
const JINJA_OPERATOR: (&str, &str) = ("#bcbec4", "#080808");
const JINJA_VARIABLE: (&str, &str) = ("#bcbec4", "#080808");
const JINJA_FILTER: (&str, &str) = ("#56a8f5", "#00627a");
const JINJA_COMMENT: (&str, &str) = ("#7a7e85", "#8c8c8c");

const BOOLEAN_KEYWORDS: &[&str] = &[
    "become",
    "run_once",
    "ignore_errors",
    "ignore_unreachable",
    "check_mode",
    "diff",
    "no_log",
    "force_handlers",
    "any_errors_fatal",
    "gather_facts",
];

const LANGS: &[&str] = &[
    "yaml",
    "yml",
    "jinja",
    "jinja2",
    "j2",
    "ini",
    "json",
    "ansible-inventory",
    "ansible-vault",
    "ansible",
];

fn relevant_language(language: &str) -> bool {
    LANGS.iter().any(|l| l.eq_ignore_ascii_case(language))
}

fn is_vault_language(language: &str) -> bool {
    language.eq_ignore_ascii_case("ansible-vault")
}

fn line_starts(text: &str) -> Vec<usize> {
    util::line_starts(text)
}

fn range_at_with(doc: &Document, starts: &[usize], start: usize, end: usize) -> Range {
    util::range(&doc.text, starts, start, end)
}

fn default_range() -> Range {
    Range::new(Position::new(0, 0), Position::new(0, 0))
}

fn lint_diagnostic_range(text: Option<&str>, line: u32, column: u32) -> Range {
    let Some(text) = text else {
        let start = Position::new(line.saturating_sub(1), column.saturating_sub(1));
        return Range::new(start, Position::new(start.line, start.character + 1));
    };
    let starts = line_starts(text);
    let last_line = starts.len().saturating_sub(1) as u32;
    let line_index = line.saturating_sub(1).min(last_line);
    let line_start = starts.get(line_index as usize).copied().unwrap_or(0);
    let line_end = starts
        .get(line_index as usize + 1)
        .map(|next| next.saturating_sub(1).max(line_start))
        .unwrap_or(text.len());
    let content = text[line_start..line_end].trim_end_matches('\r');
    let utf16_len = content.encode_utf16().count() as u32;
    let start_char = column.saturating_sub(1).min(utf16_len);
    let end_char = (start_char + 1).min(utf16_len);
    Range::new(
        Position::new(line_index, start_char),
        Position::new(line_index, end_char),
    )
}

fn lint_diagnostic_path(root: &str, file: &str) -> Option<String> {
    let candidate = if nav::is_absolute_path(file) {
        nav::normalize_path(file)
    } else {
        nav::normalize_path(&util::join(root, file))
    };
    nav::within_project_root(root, &candidate).then_some(candidate)
}

fn local_def(
    name: &str,
    path: &str,
    text: &str,
    starts: &[usize],
    start: usize,
    end: usize,
    source: &str,
) -> VarDef {
    let pos = util::position(text, starts, start);
    let end_pos = util::position(text, starts, end);
    VarDef {
        name: name.to_string(),
        path: path.to_string(),
        line: pos.line as usize,
        start,
        end,
        column: pos.character,
        end_column: end_pos.character,
        source: source.to_string(),
    }
}

/// Definitions visible inside one document.
fn document_defs(doc: &Document) -> Vec<VarDef> {
    let starts = line_starts(&doc.text);
    let mut defs: Vec<VarDef> = yaml_scan::definitions(&doc.text, &doc.path)
        .into_iter()
        .map(|d| {
            local_def(
                &d.name,
                &doc.path,
                &doc.text,
                &starts,
                d.start,
                d.end,
                "document",
            )
        })
        .collect();
    for d in jinja::analyze(&doc.text).defs {
        defs.push(local_def(
            &d.name,
            &doc.path,
            &doc.text,
            &starts,
            d.start,
            d.end,
            "template",
        ));
    }
    defs.dedup_by(|a, b| a.name == b.name && a.line == b.line);
    defs
}

fn document_refs(doc: &Document) -> Vec<yaml_scan::VarRef> {
    yaml_scan::references(&doc.text)
}

fn lookup_all(index: Option<&VarIndex>, doc_defs: &[VarDef], name: &str) -> Vec<VarDef> {
    let mut out: Vec<VarDef> = doc_defs
        .iter()
        .filter(|d| d.name == name)
        .cloned()
        .collect();
    if let Some(index) = index {
        for def in index.lookup(name) {
            if !out.iter().any(|d| d.path == def.path && d.line == def.line) {
                out.push(def.clone());
            }
        }
    }
    out
}

fn nearest_var_def<'a>(doc_path: &str, line: usize, defs: &'a [VarDef]) -> Option<&'a VarDef> {
    let source_rank = |source: &str| match source {
        "role vars" | "document" | "template" => 0,
        "role defaults" => 1,
        "playbook" => 2,
        "host_vars" => 3,
        "group_vars" => 4,
        "inventory" => 5,
        _ => 6,
    };
    defs.iter().min_by_key(|def| {
        let same_file = if def.path == doc_path { 0 } else { 1 };
        let depth_rank = usize::MAX - nav::common_dir_depth(doc_path, &def.path);
        let line_distance = if def.path == doc_path {
            def.line.abs_diff(line)
        } else {
            0
        };
        (
            same_file,
            depth_rank,
            source_rank(&def.source),
            line_distance,
            def.line,
        )
    })
}

fn plugin_docs_url(name: &str, suffix: &str, registry: &modules::ModuleRegistry) -> Option<String> {
    let fqcn = if suffix == "module" {
        if let Some(module) = registry.find(name) {
            module.fqcn.clone()
        } else if is_module_fqcn(name) {
            name.to_string()
        } else {
            return None;
        }
    } else if is_module_fqcn(name) {
        name.to_string()
    } else if !name.is_empty() && name.bytes().all(util::is_ident) {
        format!("ansible.builtin.{name}")
    } else {
        return None;
    };
    let mut parts = fqcn.split('.');
    let namespace = parts.next()?;
    let collection = parts.next()?;
    let module = parts.next()?;
    if parts.next().is_some()
        || namespace.is_empty()
        || collection.is_empty()
        || module.is_empty()
        || !namespace.bytes().all(util::is_ident)
        || !collection.bytes().all(util::is_ident)
        || !module.bytes().all(util::is_ident)
    {
        return None;
    }
    Some(format!(
        "https://docs.ansible.com/ansible/latest/collections/{namespace}/{collection}/{module}_{suffix}.html"
    ))
}

fn module_docs_url(name: &str, registry: &modules::ModuleRegistry) -> Option<String> {
    plugin_docs_url(name, "module", registry)
}

fn collection_docs_url(name: &str) -> Option<String> {
    let mut parts = name.split('.');
    let namespace = parts.next()?;
    let collection = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !namespace.bytes().all(util::is_ident)
        || !collection.bytes().all(util::is_ident)
        || namespace.is_empty()
        || collection.is_empty()
    {
        return None;
    }
    Some(format!(
        "https://docs.ansible.com/ansible/latest/collections/{namespace}/{collection}/index.html"
    ))
}

fn special_value_diagnostics(doc: &Document) -> Vec<Diagnostic> {
    let starts = line_starts(&doc.text);
    let mut out = Vec::new();
    let mut push = |start: usize, end: usize, message: String, code: &str| {
        out.push(
            Diagnostic::new(
                util::range(&doc.text, &starts, start, end),
                Severity::Warning,
                message,
            )
            .code(code),
        );
    };
    for key in yaml_scan::scan_keys(&doc.text) {
        let plugin_list = match key.key.as_str() {
            "become_method" | "ansible_become_method" => Some(("become method", BECOME_METHODS)),
            "connection" | "ansible_connection" => Some(("connection plugin", CONNECTIONS)),
            "strategy" => Some(("strategy plugin", STRATEGIES)),
            "ansible_shell_type" => Some(("shell plugin", SHELLS)),
            _ => None,
        };
        if let Some((label, allowed)) = plugin_list
            && let Some((value, start, end)) = nav::scalar_value(&doc.text, &key)
            && !value.contains("{{")
            && !value.contains("{%")
            && !is_module_fqcn(&value)
            && !allowed.contains(&value.as_str())
        {
            push(
                start,
                end,
                format!("Unknown {label} `{value}` (expected a built-in name or FQCN)"),
                "unknown-ansible-plugin",
            );
        }
        if key.key == "collections" {
            for collection in nav::collection_refs(&doc.text) {
                if collection_docs_url(&collection.name).is_none() {
                    push(
                        collection.start,
                        collection.end,
                        format!(
                            "Invalid collection name `{}` (expected namespace.collection)",
                            collection.name
                        ),
                        "invalid-collection-name",
                    );
                }
            }
        }
        if BOOLEAN_KEYWORDS.contains(&key.key.as_str())
            && let Some((value, start, end)) = nav::scalar_value(&doc.text, &key)
            && !value.contains("{{")
            && !value.contains("{%")
            && !matches!(
                value.to_ascii_lowercase().as_str(),
                "true" | "false" | "yes" | "no" | "on" | "off" | "1" | "0"
            )
        {
            push(
                start,
                end,
                format!("Expected a boolean value for `{}`", key.key),
                "invalid-boolean",
            );
        }
    }
    out
}

fn index_names(index: Option<&VarIndex>, doc_defs: &[VarDef]) -> Vec<String> {
    let mut names: Vec<String> = doc_defs.iter().map(|d| d.name.clone()).collect();
    if let Some(index) = index {
        for defs in index.defs.values() {
            if let Some(def) = defs.first() {
                names.push(def.name.clone());
            }
        }
    }
    for magic in [
        "item",
        "loop",
        "hostvars",
        "groups",
        "group_names",
        "inventory_hostname",
        "omit",
        "vars",
        "playbook_dir",
        "role_path",
    ] {
        names.push(magic.to_string());
    }
    names.sort();
    names.dedup();
    names
}

fn current_word(text: &str, offset: usize) -> (usize, usize) {
    let bytes = text.as_bytes();
    let mut start = offset.min(bytes.len());
    let mut end = start;
    let word = |b: u8| util::is_ident(b) || b == b'.' || b == b'-';
    while start > 0 && word(bytes[start - 1]) {
        start -= 1;
    }
    while end < bytes.len() && word(bytes[end]) {
        end += 1;
    }
    (start, end)
}

/// Column of a scanned key. Unlike `KeyLine::indent`, this includes the `- `
/// list marker so sibling keys of a list item share one indentation level.
fn key_column(_starts: &[usize], key: &yaml_scan::KeyLine) -> usize {
    key.column
}

/// The module whose parameters surround `offset`, if any.
///
/// Returns the module, the column of its key and the line of its key.
/// Keys on the current line are excluded so editing a module key itself does
/// not look like parameter completion inside that module.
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

fn current_line_column(text: &str, starts: &[usize], line: usize) -> usize {
    let start = starts.get(line).copied().unwrap_or(text.len()).min(text.len());
    let end = starts
        .get(line + 1)
        .map(|&next| next.saturating_sub(1).max(start))
        .unwrap_or(text.len())
        .min(text.len());
    let bytes = &text.as_bytes()[start..end];
    let mut i = 0;
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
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
    i
}

/// The direct enclosing module for `offset`, whether the offset is inside
/// any module scope (including nested module parameters), and whether it is
/// inside a data mapping such as `vars:`.
fn module_scope_at(
    text: &str,
    offset: usize,
    is_module_name: impl Fn(&str) -> bool,
) -> (Option<(String, usize, usize)>, bool, bool) {
    let starts = line_starts(text);
    let line = util::line_of(&starts, offset);
    let keys = yaml_scan::scan_keys(text);
    let mut stack: Vec<(&yaml_scan::KeyLine, usize, Option<&str>)> = Vec::new();
    for key in &keys {
        if key.line >= line || key.key_start >= offset {
            break;
        }
        let indent = key_column(&starts, key);
        while stack
            .last()
            .is_some_and(|(_, parent_indent, _)| indent <= *parent_indent)
        {
            stack.pop();
        }
        let in_data_mapping = stack.iter().any(|(key, _, module)| {
            module.is_none() && is_data_mapping_key(&key.key)
        });
        let inside_module = stack.iter().any(|(_, _, module)| module.is_some());
        let module = if in_data_mapping || inside_module || !is_module_name(&key.key) {
            None
        } else {
            Some(key.key.as_str())
        };
        stack.push((key, indent, module));
    }
    let current_indent = current_line_column(text, &starts, line);
    while stack
        .last()
        .is_some_and(|(_, parent_indent, _)| current_indent <= *parent_indent)
    {
        stack.pop();
    }
    let inside_module = stack.iter().any(|(_, _, module)| module.is_some());
    let in_data_mapping = stack
        .iter()
        .any(|(key, _, module)| module.is_none() && is_data_mapping_key(&key.key));
    let enclosing = stack
        .last()
        .and_then(|(key, indent, module)| module.map(|name| (name.to_string(), *indent, key.line)));
    (enclosing, inside_module, in_data_mapping)
}

#[cfg(test)]
fn enclosing_module_key(
    text: &str,
    offset: usize,
    is_module_name: impl Fn(&str) -> bool,
) -> Option<(String, usize, usize)> {
    module_scope_at(text, offset, is_module_name).0
}

fn valid_module_name(name: &str) -> bool {
    let name = name.trim();
    if name.is_empty() {
        return false;
    }
    if name.contains('.') {
        is_module_fqcn(name)
    } else {
        name.bytes().all(util::is_ident)
    }
}

fn safe_path_arg(path: String) -> String {
    if path.starts_with('-') {
        format!("./{path}")
    } else {
        path
    }
}

fn project_relative_target(root: &str, path: &str) -> Result<String, Error> {
    let root = nav::normalize_path(root);
    let candidate = if nav::is_absolute_path(path) {
        nav::normalize_path(path)
    } else {
        nav::normalize_path(&format!("{}/{}", root.trim_end_matches('/'), path))
    };
    if !nav::within_project_root(&root, &candidate) {
        return Err(Error::Invalid("path outside the project".into()));
    }
    Ok(util::display_path(&root, &candidate))
}

/// Whether a key looks like an Ansible module FQCN (`namespace.collection.module`),
/// even when its collection is not present in the open project.
fn is_module_fqcn(name: &str) -> bool {
    let mut parts = name.split('.');
    let Some(namespace) = parts.next() else {
        return false;
    };
    let Some(collection) = parts.next() else {
        return false;
    };
    let Some(module) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    [namespace, collection, module]
        .iter()
        .all(|part| !part.is_empty() && part.bytes().all(util::is_ident))
}

/// Byte offset of the `:` that terminates a scanned mapping key.
fn key_colon_offset(text: &str, key: &yaml_scan::KeyLine) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut i = key.key_end.min(bytes.len());
    while i < bytes.len() && bytes[i] != b':' && bytes[i] != b'\n' {
        i += 1;
    }
    (i < bytes.len() && bytes[i] == b':').then_some(i)
}

/// The YAML key on the current line that ends before `offset`, if any.
fn current_line_key(text: &str, offset: usize) -> Option<yaml_scan::KeyLine> {
    let starts = line_starts(text);
    let line = util::line_of(&starts, offset);
    yaml_scan::scan_keys(text)
        .into_iter()
        .filter(|k| k.line == line && k.key_end <= offset)
        .next_back()
}

/// Whether `start..end` covers a mapping key rather than a value.
fn is_key_range(text: &str, start: usize, end: usize) -> bool {
    yaml_scan::scan_keys(text)
        .iter()
        .any(|k| k.key_start <= start && k.key_end >= end)
}

fn yaml_folds(text: &str) -> Vec<FoldRange> {
    let keys = yaml_scan::scan_keys(text);
    let mut stack: Vec<(usize, usize)> = Vec::new();
    let mut folds: Vec<(usize, FoldRange)> = Vec::new();
    let mut previous_line = 0usize;
    for (index, key) in keys.iter().enumerate() {
        while stack
            .last()
            .is_some_and(|(indent, _)| *indent >= key.indent)
        {
            let (_, start_index) = stack.pop().unwrap();
            let start = keys[start_index].line;
            if previous_line > start {
                folds.push((
                    start_index,
                    FoldRange {
                        start_line: start as u32,
                        end_line: previous_line as u32,
                        kind: "region".into(),
                    },
                ));
            }
        }
        stack.push((key.indent, index));
        previous_line = key.line;
    }
    while let Some((_, start_index)) = stack.pop() {
        let start = keys[start_index].line;
        if previous_line > start {
            folds.push((
                start_index,
                FoldRange {
                    start_line: start as u32,
                    end_line: previous_line as u32,
                    kind: "region".into(),
                },
            ));
        }
    }
    folds.sort_by_key(|(index, _)| *index);
    folds.into_iter().map(|(_, fold)| fold).collect()
}

fn is_task_context(path: &str) -> bool {
    matches!(
        yaml_scan::file_kind(path),
        yaml_scan::FileKind::Playbook | yaml_scan::FileKind::Other
    )
}

fn yaml_symbols(doc: &Document, registry: &modules::ModuleRegistry) -> Vec<DocumentSymbol> {
    let starts = line_starts(&doc.text);
    let task_context = is_task_context(&doc.path);
    let mut out = Vec::new();
    for key in yaml_scan::scan_keys(&doc.text) {
        if key.column > 6 || out.len() >= 500 {
            continue;
        }
        let line_start = starts.get(key.line).copied().unwrap_or(0);
        let line_end = starts.get(key.line + 1).copied().unwrap_or(doc.text.len());
        let module = task_context && registry.find(&key.key).is_some();
        out.push(DocumentSymbol {
            name: key.key.clone(),
            detail: if module {
                "module".into()
            } else {
                String::new()
            },
            kind: if module {
                "function".into()
            } else {
                "variable".into()
            },
            range: util::range(&doc.text, &starts, line_start, line_end),
            selection_range: util::range(&doc.text, &starts, key.key_start, key.key_end),
            parent: None,
        });
    }
    out
}

/// Whether `doc` is a virtual document the host created for an injected
/// language. The host asks providers for both the injected document and the
/// outer editor document, so answering on the virtual one duplicates results.
fn is_injected_path_language(path: &str, language: &str) -> bool {
    let path = path.replace('\\', "/").to_ascii_lowercase();
    let name = path.rsplit('/').next().unwrap_or(&path);
    let template = name.ends_with(".j2")
        || name.ends_with(".jinja")
        || name.ends_with(".jinja2");
    let jinja = language.eq_ignore_ascii_case("jinja")
        || language.eq_ignore_ascii_case("jinja2")
        || language.eq_ignore_ascii_case("j2");
    if jinja {
        if template {
            return false;
        }
        return name.ends_with(".yml")
            || name.ends_with(".yaml")
            || name.ends_with(".json")
            || name.ends_with(".ini")
            || name == "hosts"
            || name == "inventory"
            || name.starts_with("inventory.");
    }
    if template {
        return true;
    }
    language.eq_ignore_ascii_case("yaml")
        && path.contains("/templates/")
        && !name.ends_with(".yml")
        && !name.ends_with(".yaml")
        && !name.ends_with(".json")
        && !name.ends_with(".ini")
}

fn is_injected_document(doc: &Document) -> bool {
    is_injected_path_language(&doc.path, &doc.language)
}

fn clear_missing_module_decorations(path: &str) {
    let _ = host::set_styled_decorations(path, "ansible-missing-modules", &[]);
}

fn underlying_language(path: &str, text: &str) -> Option<String> {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    let base = name
        .strip_suffix(".jinja2")
        .or_else(|| name.strip_suffix(".jinja"))
        .or_else(|| name.strip_suffix(".j2"))
        .unwrap_or(&name);
    let extension = base.rsplit_once('.').map(|(_, ext)| ext).unwrap_or("");
    let known = match extension {
        "yml" | "yaml" => Some("yaml"),
        "json" => Some("json"),
        "ini" | "cfg" | "conf" | "cnf" | "inf" | "reg" | "url" | "desktop" => Some("ini"),
        // systemd unit, drop-in and networkd files are INI-like too.
        "service" | "socket" | "timer" | "mount" | "automount" | "swap" | "path"
        | "slice" | "target" | "device" | "scope" | "network" | "link" | "netdev" => Some("ini"),
        // deb822 (.sources) and Java-style property files use key: value / key=value.
        "sources" | "properties" | "prefs" => Some("properties"),
        "toml" => Some("toml"),
        "env" => Some("dotenv"),
        "sh" | "bash" | "zsh" | "ksh" | "ash" | "dash" | "bats" | "command" => {
            Some("shellscript")
        }
        "ps1" | "psm1" | "psd1" | "pssc" | "psrc" => Some("powershell"),
        "sql" | "ddl" | "dml" | "psql" | "pgsql" | "mysql" => Some("sql"),
        "xml" => Some("xml"),
        "html" | "htm" => Some("html"),
        "md" | "markdown" => Some("markdown"),
        "py" | "pyi" | "pyw" => Some("python"),
        _ => None,
    };
    if let Some(language) = known {
        return Some(language.to_string());
    }
    // Templates without a telling suffix: guess YAML only when a static line
    // actually looks like a YAML mapping (`key: value`), not like `key=value`
    // or a URL (`https://…`).
    let outside = jinja::outside(text, &jinja::spans(text));
    let looks_yaml = outside.iter().any(|(start, end)| {
        text[*start..*end].lines().any(|line| {
            let trimmed = line.trim_start();
            if trimmed.is_empty()
                || trimmed.starts_with('#')
                || trimmed.starts_with('[')
                || trimmed.starts_with("{{")
                || trimmed.starts_with("{%")
                || trimmed.starts_with("{#")
            {
                return false;
            }
            let Some((key, rest)) = trimmed.split_once(':') else {
                return false;
            };
            let key = key.trim();
            !key.is_empty()
                && !key.contains('=')
                && !key.contains('"')
                && !key.contains('\'')
                && (rest.is_empty()
                    || rest.starts_with(' ')
                    || rest.starts_with('\t')
                    || rest.starts_with('#'))
        })
    });
    if looks_yaml {
        Some("yaml".into())
    } else {
        None
    }
}

fn vault_highlights(text: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let mut offset = 0;
    for (i, line) in text.split('\n').enumerate() {
        let start = offset;
        let end = offset + line.len();
        if i == 0 && line.starts_with("$ANSIBLE_VAULT") {
            out.push(Token {
                range: start..end,
                kind: Highlight::Keyword,
            });
        } else if !line.trim().is_empty() {
            let lead = line.len() - line.trim_start().len();
            out.push(Token {
                range: start + lead..end,
                kind: Highlight::Number,
            });
        }
        offset = end + 1;
    }
    out
}

fn inventory_highlights(text: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let mut offset = 0;
    for line in text.split('\n') {
        let start = offset;
        let end = offset + line.len();
        offset = end + 1;
        let code = util::strip_ini_comment(line);
        let trimmed = code.trim();
        let lead = code.len() - code.trim_start().len();
        if trimmed.is_empty() {
            let comment = line.trim_start();
            if !comment.is_empty() {
                let comment_lead = line.len() - comment.len();
                out.push(Token {
                    range: start + comment_lead..end,
                    kind: Highlight::Comment,
                });
            }
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            out.push(Token {
                range: start + lead..start + lead + trimmed.len(),
                kind: Highlight::Keyword,
            });
        } else if let Some(eq) = code.find('=') {
            let key_start = start + lead;
            let key_end = start + eq;
            out.push(Token {
                range: key_start..key_end,
                kind: Highlight::Property,
            });
            let value_start = start + eq + 1;
            let value_end = start + code.trim_end().len();
            if value_start < value_end {
                out.push(Token {
                    range: value_start..value_end,
                    kind: Highlight::String,
                });
            }
        }
        for span in jinja::spans(line) {
            if span.start >= code.len() {
                continue;
            }
            let span_end = span.end.min(code.len());
            out.push(Token {
                range: start + span.start..start + span_end,
                kind: Highlight::Variable,
            });
        }
        let rest = line[code.len()..].trim();
        if !rest.is_empty() && rest.starts_with('#') {
            out.push(Token {
                range: start + code.len()..end,
                kind: Highlight::Comment,
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Plugin state and cache
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Cache {
    root: String,
    generation: u64,
    index: VarIndex,
    structure: Structure,
    modules: modules::ModuleRegistry,
    handlers: Vec<nav::HandlerDef>,
    inventory: Vec<nav::InventorySymbol>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VaultAction {
    Encrypt,
    Decrypt,
    Edit,
    View,
}

#[derive(Clone, Debug)]
struct PendingVault {
    action: VaultAction,
    path: String,
}

#[derive(Default)]
pub struct AnsiblePlugin {
    cache: Option<Cache>,
    /// Module FQCNs reported by `ansible-doc --list --json`, including installed
    /// collections outside the open project.
    installed_modules: Option<HashSet<String>>,
    /// Project root the installed module list belongs to.
    installed_modules_root: Option<String>,
    /// Whether installed-module discovery has been attempted at all.
    installed_modules_attempted: bool,
    pending_vault: Option<PendingVault>,
    vault_passwords: HashMap<String, Vec<u8>>,
    doc_cache: HashMap<String, modules::ModuleDoc>,
    lint_paths: HashSet<String>,
}

impl AnsiblePlugin {
    fn clear_vault_passwords(&mut self) {
        for (_, mut password) in self.vault_passwords.drain() {
            password.fill(0);
        }
    }

    fn clear_installed_modules(&mut self) {
        self.installed_modules = None;
        self.installed_modules_root = None;
    }

    fn remove_vault_password(&mut self, path: &str) {
        if let Some(mut password) = self.vault_passwords.remove(path) {
            password.fill(0);
        }
    }

    fn cache_vault_password(&mut self, path: &str, password: &str) {
        self.remove_vault_password(path);
        self.vault_passwords
            .insert(path.to_string(), password.as_bytes().to_vec());
    }

    fn load_installed_modules(&mut self, project: &Project) {
        let Ok(root) = project.root() else {
            return;
        };
        self.installed_modules_attempted = true;
        if self.installed_modules.is_some()
            && self.installed_modules_root.as_deref() == Some(root.as_str())
        {
            return;
        }
        self.clear_installed_modules();
        let Ok(output) = project.run_process(
            "ansible-doc",
            &["--list".to_string(), "--json".to_string()],
            None,
        ) else {
            return;
        };
        if output.status != Some(0) {
            return;
        }
        let Ok(serde_json::Value::Object(modules)) =
            serde_json::from_str::<serde_json::Value>(&output.stdout)
        else {
            return;
        };
        let modules: HashSet<String> = modules
            .keys()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        if !modules.is_empty() {
            self.installed_modules = Some(modules);
            self.installed_modules_root = Some(root);
        }
    }

    fn module_known(&self, name: &str, registry: &modules::ModuleRegistry) -> bool {
        registry.find(name).is_some()
            || self
                .installed_modules
                .as_ref()
                .is_some_and(|installed| installed.contains(&name.to_ascii_lowercase()))
    }

    /// Preloads documentation for modules used in open projects during
    /// activation or explicit refreshes, outside the editor-provider budget.
    fn preload_module_docs(&mut self, projects: &[Project]) {
        let Some(installed) = self.installed_modules.clone() else {
            return;
        };
        let registry = modules::ModuleRegistry::new();
        let mut names: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut total_files = 0usize;
        'projects: for project in projects.iter().take(8) {
            let mut files = Vec::new();
            for pattern in ["**/*.yml", "**/*.yaml"] {
                if let Ok(found) = project.find_files(pattern, 300) {
                    files.extend(found);
                }
            }
            files.sort();
            files.dedup();
            for path in files {
                if total_files >= 400 {
                    break 'projects;
                }
                total_files += 1;
                if !is_task_context(&path) {
                    continue;
                }
                let Ok(text) = project.read_file(&path) else {
                    continue;
                };
                if vault::is_vault(&text) {
                    continue;
                }
                let calls = nav::module_call_keys_with(&text, |name| {
                    registry.find(name).is_some()
                        || is_module_fqcn(name)
                        || installed.contains(&name.to_ascii_lowercase())
                });
                for key in calls {
                    let resolved = if let Some(module) = registry.find(&key.key) {
                        module.fqcn.clone()
                    } else if installed.contains(&key.key.to_ascii_lowercase()) {
                        key.key.clone()
                    } else {
                        continue;
                    };
                    let lower = resolved.to_ascii_lowercase();
                    if seen.insert(lower.clone()) && !self.doc_cache.contains_key(&lower) {
                        names.push(resolved);
                        if names.len() >= 30 {
                            break 'projects;
                        }
                    }
                }
            }
        }
        if names.is_empty() {
            return;
        }
        let Some(project) = projects.first() else {
            return;
        };
        let mut args = vec!["-j".to_string()];
        args.extend(names);
        let Ok(output) = project.run_process("ansible-doc", &args, None) else {
            return;
        };
        if output.status != Some(0) {
            return;
        }
        let Ok(serde_json::Value::Object(entries)) =
            serde_json::from_str::<serde_json::Value>(&output.stdout)
        else {
            return;
        };
        for (name, _) in entries {
            if let Some(doc) = modules::ModuleDoc::from_ansible_doc_json(&name, &output.stdout) {
                self.cache_module_doc(&name, doc);
            }
        }
    }

    fn module_doc_for_key(
        &mut self,
        key: &str,
        project: Option<&Project>,
        allow_slow: bool,
    ) -> Option<modules::ModuleDoc> {
        let lower = key.to_ascii_lowercase();
        if let Some(doc) = self.doc_cache.get(&lower) {
            return Some(doc.clone());
        }
        let builtins;
        let registry = match self.cache.as_ref() {
            Some(cache) => &cache.modules,
            None => {
                builtins = modules::ModuleRegistry::new();
                &builtins
            }
        };
        if let Some(doc) = registry.find(key).cloned() {
            return Some(doc);
        }
        if self
            .installed_modules
            .as_ref()
            .is_some_and(|installed| installed.contains(&lower))
        {
            return self.resolve_module_doc(key, project, allow_slow);
        }
        None
    }

    fn module_doc_url_for(&self, name: &str) -> Option<String> {
        let builtins;
        let registry = match self.cache.as_ref() {
            Some(cache) => &cache.modules,
            None => {
                builtins = modules::ModuleRegistry::new();
                &builtins
            }
        };
        module_docs_url(name, registry)
    }

    fn cache_module_doc(&mut self, key: &str, doc: modules::ModuleDoc) -> modules::ModuleDoc {
        self.doc_cache.insert(key.to_ascii_lowercase(), doc.clone());
        self.doc_cache
            .insert(doc.fqcn.to_ascii_lowercase(), doc.clone());
        if doc.fqcn.to_ascii_lowercase().starts_with("ansible.builtin.") {
            self.doc_cache
                .insert(doc.name.to_ascii_lowercase(), doc.clone());
        }
        doc
    }

    fn resolve_module_doc(
        &mut self,
        name: &str,
        project: Option<&Project>,
        allow_slow: bool,
    ) -> Option<modules::ModuleDoc> {
        let name = name.trim();
        if !valid_module_name(name) {
            return None;
        }
        let key = name.to_ascii_lowercase();
        if let Some(doc) = self.doc_cache.get(&key) {
            return Some(doc.clone());
        }
        if allow_slow {
            let mut installed_doc = None;
            if let Some(project) = project {
                if let Ok(output) =
                    project.run_process("ansible-doc", &["-j".to_string(), name.to_string()], None)
                    && output.status == Some(0)
                    && let Some(doc) =
                        modules::ModuleDoc::from_ansible_doc_json(name, &output.stdout)
                {
                    installed_doc = Some(doc);
                }
            } else if let Ok(projects) = host::projects()
                && let Some(project) = projects.first()
                && let Ok(output) =
                    project.run_process("ansible-doc", &["-j".to_string(), name.to_string()], None)
                && output.status == Some(0)
                && let Some(doc) = modules::ModuleDoc::from_ansible_doc_json(name, &output.stdout)
            {
                installed_doc = Some(doc);
            }
            if let Some(doc) = installed_doc {
                return Some(self.cache_module_doc(&key, doc));
            }
            if let Some(url) = self.module_doc_url_for(name) {
                let mut request = HttpRequest::get(&url);
                request.timeout_ms = Some(8000);
                if let Ok(response) = host::fetch(&request)
                    && response.status == 200
                    && let Some(doc) = modules::ModuleDoc::from_online_html(name, &response.text())
                {
                    return Some(self.cache_module_doc(&key, doc));
                }
            }
        }
        let builtins;
        let registry = match self.cache.as_ref() {
            Some(cache) => &cache.modules,
            None => {
                builtins = modules::ModuleRegistry::new();
                &builtins
            }
        };
        registry.find(name).cloned()
    }

    fn ensure_cache(&mut self, project: &Project, refresh: bool) -> Result<(), Error> {
        self.ensure_cache_inner(project, refresh, true)
    }

    /// Providers run under a tight host budget, so they never start the slow
    /// installed-module discovery process themselves.
    fn ensure_cache_for_provider(
        &mut self,
        project: &Project,
        refresh: bool,
    ) -> Result<(), Error> {
        self.ensure_cache_inner(project, refresh, false)
    }

    fn ensure_cache_inner(
        &mut self,
        project: &Project,
        refresh: bool,
        load_installed: bool,
    ) -> Result<(), Error> {
        let root = project.root()?;
        let generation = project.generation().unwrap_or(0);
        let root_changed = self.cache.as_ref().is_some_and(|c| c.root != root);
        let installed_root_changed = load_installed
            && self
                .installed_modules_root
                .as_deref()
                .is_some_and(|installed_root| installed_root != root);
        if root_changed {
            self.cache = None;
            self.doc_cache.clear();
            if load_installed {
                self.clear_installed_modules();
            }
        } else if installed_root_changed {
            self.clear_installed_modules();
            self.doc_cache.clear();
        }
        if !refresh
            && self
                .cache
                .as_ref()
                .is_some_and(|c| c.root == root && c.generation == generation)
        {
            return Ok(());
        }
        self.cache = None;
        let structure = Structure::detect(project)?;
        let max = host::setting_number("ansible.index.maxFiles")
            .unwrap_or(2000.0)
            .max(10.0) as usize;
        let index = VarIndex::build(project, &structure, max)?;
        let mut modules = modules::ModuleRegistry::new();
        for (path, base) in structure.module_sources.iter().take(1000) {
            if let Ok(text) = project.read_file(path) {
                modules.add_python_module(path, &text, base.as_deref());
            }
        }
        let mut handlers = Vec::new();
        for role in &structure.roles {
            for path in &role.handlers {
                if let Ok(text) = project.read_file(path) {
                    handlers.extend(nav::parse_handlers(&text, path, true));
                }
            }
        }
        for path in structure.playbooks.iter().take(1000) {
            if let Ok(text) = project.read_file(path) {
                handlers.extend(nav::parse_handlers(&text, path, false));
            }
        }
        let mut inventory_files = structure.inventories.clone();
        for path in &structure.yaml_files {
            if yaml_scan::file_kind(path) == yaml_scan::FileKind::Inventory
                && !inventory_files.contains(path)
            {
                inventory_files.push(path.clone());
            }
        }
        let mut inventory = Vec::new();
        for path in inventory_files {
            if let Ok(text) = project.read_file(&path) {
                inventory.extend(nav::parse_inventory(&text, &path));
            }
        }
        self.cache = Some(Cache {
            root,
            generation,
            index,
            structure,
            modules,
            handlers,
            inventory,
        });
        if load_installed {
            self.load_installed_modules(project);
        }
        Ok(())
    }

    fn index_for_path(&mut self, path: &str) -> Option<&VarIndex> {
        let project = host::project_of(path)?;
        if self.ensure_cache_for_provider(&project, false).is_err() {
            return None;
        }
        self.cache.as_ref().map(|c| &c.index)
    }

    fn variable_completions(&mut self, doc: &Document, prefix: &str) -> Vec<CompletionItem> {
        let doc_defs = document_defs(doc);
        let index = self.index_for_path(&doc.path);
        let names = index_names(index, &doc_defs);
        let mut out = Vec::new();
        for name in names {
            if !prefix.is_empty()
                && !name
                    .to_ascii_lowercase()
                    .starts_with(&prefix.to_ascii_lowercase())
            {
                continue;
            }
            let detail = lookup_all(index, &doc_defs, &name)
                .first()
                .map(|d| format!("{} ({})", d.source, d.path))
                .unwrap_or_else(|| "built-in".into());
            let mut item = CompletionItem::new(&name, CompletionKind::Variable);
            item.detail = Some(detail);
            item.sort_text = Some(format!("0{name}"));
            out.push(item);
            if out.len() >= 300 {
                break;
            }
        }
        out
    }

    fn module_completions(
        &self,
        prefix: &str,
        registry: &modules::ModuleRegistry,
    ) -> Vec<CompletionItem> {
        let mut out = Vec::new();
        for module in registry.all() {
            let label = if module.fqcn.starts_with("ansible.builtin.") || module.fqcn == module.name
            {
                module.name.as_str()
            } else {
                module.fqcn.as_str()
            };
            if !prefix.is_empty()
                && !label
                    .to_ascii_lowercase()
                    .starts_with(&prefix.to_ascii_lowercase())
                && !module
                    .fqcn
                    .to_ascii_lowercase()
                    .starts_with(&prefix.to_ascii_lowercase())
            {
                continue;
            }
            let mut item = CompletionItem::new(label, CompletionKind::Module);
            if let Some(doc) = self
                .doc_cache
                .get(&module.fqcn.to_ascii_lowercase())
                .or_else(|| self.doc_cache.get(&module.name.to_ascii_lowercase()))
            {
                item.detail = Some(doc.summary.clone());
                item.documentation = Some(doc.render());
            } else {
                item.detail = Some(module.summary.clone());
                item.documentation = Some(module.render());
            }
            out.push(item);
            if out.len() >= 300 {
                break;
            }
        }
        out
    }

    fn keyword_completions(
        &self,
        prefix: &str,
        registry: &modules::ModuleRegistry,
    ) -> Vec<CompletionItem> {
        let mut out = Vec::new();
        for keyword in keywords::KEYWORDS {
            if registry.find(keyword.name).is_some() {
                continue;
            }
            if !prefix.is_empty()
                && !keyword
                    .name
                    .to_ascii_lowercase()
                    .starts_with(&prefix.to_ascii_lowercase())
            {
                continue;
            }
            let mut item = CompletionItem::new(keyword.name, CompletionKind::Keyword);
            item.detail = Some(keyword.summary.to_string());
            item.documentation = Some(keyword.render());
            item.sort_text = Some(format!("1{}", keyword.name));
            out.push(item);
        }
        out
    }

    fn parameter_completions(
        &self,
        doc: &Document,
        module: &modules::ModuleDoc,
        module_indent: usize,
        module_line: usize,
        offset: usize,
        prefix: &str,
    ) -> Vec<CompletionItem> {
        let starts = line_starts(&doc.text);
        let line = util::line_of(&starts, offset);
        let keys = yaml_scan::scan_keys(&doc.text);
        let mut existing: HashSet<String> = HashSet::new();
        for key in &keys {
            if key.line <= module_line {
                continue;
            }
            if key_column(&starts, key) <= module_indent {
                break;
            }
            if key.line < line {
                existing.insert(key.key.clone());
            }
        }
        let cached = self
            .doc_cache
            .get(&module.fqcn.to_ascii_lowercase())
            .or_else(|| self.doc_cache.get(&module.name.to_ascii_lowercase()));
        let module = cached.unwrap_or(module);
        let mut out = Vec::new();
        for param in &module.params {
            if existing.contains(&param.name) {
                continue;
            }
            if !prefix.is_empty()
                && !param
                    .name
                    .to_ascii_lowercase()
                    .starts_with(&prefix.to_ascii_lowercase())
            {
                continue;
            }
            let mut item = CompletionItem::new(param.name.as_str(), CompletionKind::Property);
            let mut detail = if param.required {
                "required".to_string()
            } else {
                "optional".to_string()
            };
            if !param.ty.is_empty() {
                detail.push_str(&format!(", {}", param.ty));
            }
            item.detail = Some(detail);
            item.documentation = module
                .render_param(&param.name)
                .or_else(|| Some(param.description.clone()));
            item.insert_text = format!("{}: ", param.name);
            item.sort_text = Some(format!(
                "{}{}",
                if param.required { 0 } else { 1 },
                param.name
            ));
            out.push(item);
        }
        out
    }

    fn parameter_choice_completions(
        &self,
        module: &modules::ModuleDoc,
        param_name: &str,
        prefix: &str,
    ) -> Vec<CompletionItem> {
        let Some(param) = module.param(param_name) else {
            return Vec::new();
        };
        let documentation = module.render_param(&param.name);
        param
            .choices
            .iter()
            .filter(|choice| {
                prefix.is_empty()
                    || choice
                        .to_ascii_lowercase()
                        .starts_with(&prefix.to_ascii_lowercase())
            })
            .map(|choice| {
                let mut item = CompletionItem::new(choice, CompletionKind::EnumMember);
                item.detail = Some(format!("{} choice", param.name));
                item.documentation = documentation.clone();
                item
            })
            .collect()
    }

    fn lint_project(&mut self, project: &Project, target: Option<String>) -> Result<String, Error> {
        let root = project.root()?;
        let executable = host::setting_string("ansible.lint.executable")
            .unwrap_or_else(|| "ansible-lint".to_string());
        let mut args = vec!["-f".to_string(), "json".to_string()];
        if let Some(target) = &target {
            let target = project_relative_target(&root, target)?;
            if !target.is_empty() {
                args.push(safe_path_arg(target));
            }
        }
        let output = project.run_process(&executable, &args, None)?;
        let issues = match lint::parse_json(&output.stdout) {
            Some(issues) => issues,
            None if output.status == Some(0) => lint::parse(&output.stdout),
            None => {
                let detail = if output.stderr.trim().is_empty() {
                    format!("ansible-lint failed (status {:?})", output.status)
                } else {
                    output.stderr.trim().to_string()
                };
                return Err(Error::Failed(detail));
            }
        };
        let mut grouped: HashMap<String, Vec<Diagnostic>> = HashMap::new();
        let mut file_cache: HashMap<String, Option<String>> = HashMap::new();
        for issue in &issues {
            let Some(file) = &issue.file else { continue };
            let Some(path) = lint_diagnostic_path(&root, file) else {
                continue;
            };
            let text = file_cache
                .entry(path.clone())
                .or_insert_with(|| project.read_file(&path).ok())
                .as_deref();
            let range = lint_diagnostic_range(text, issue.line, issue.column);
            let mut diagnostic = Diagnostic::new(range, issue.severity, issue.message.clone())
                .code(issue.rule.clone());
            diagnostic.source = Some("ansible-lint".into());
            grouped.entry(path).or_default().push(diagnostic);
        }
        let current_paths: HashSet<String> = grouped.keys().cloned().collect();
        for path in self.lint_paths.difference(&current_paths) {
            let _ = host::publish_diagnostics(path, &[]);
        }
        for (path, diagnostics) in &grouped {
            let _ = host::publish_diagnostics(path, diagnostics);
        }
        self.lint_paths = current_paths;
        let mut report = String::new();
        if issues.is_empty() {
            report.push_str("ansible-lint: no issues found.\n");
            if output.status != Some(0) && !output.stderr.trim().is_empty() {
                report.push_str(&output.stderr);
            }
        } else {
            report.push_str(&format!("ansible-lint: {} issue(s)\n\n", issues.len()));
            for issue in &issues {
                report.push_str(&format!(
                    "{}:{}:{}: {} {}\n",
                    issue.file.as_deref().unwrap_or("<unknown>"),
                    issue.line,
                    issue.column,
                    issue.rule,
                    issue.message
                ));
            }
        }
        let _ = host::output_clear("Ansible Lint");
        let _ = host::output_append("Ansible Lint", &report);
        let _ = host::output_reveal("Ansible Lint");
        Ok(if issues.is_empty() {
            "ansible-lint found no issues".into()
        } else {
            format!("ansible-lint found {} issue(s)", issues.len())
        })
    }

    fn inventory_graph(project: &Project) -> Result<String, Error> {
        let output =
            project.run_process("ansible-inventory", &["--graph".to_string()], None)?;
        if output.status != Some(0) {
            let detail = if output.stderr.trim().is_empty() {
                format!("ansible-inventory failed (status {:?})", output.status)
            } else {
                output.stderr.trim().to_string()
            };
            return Err(Error::Failed(detail));
        }
        Ok(output.stdout)
    }

    fn module_doc_text(&mut self, name: &str, project: Option<&Project>) -> Result<String, Error> {
        self.resolve_module_doc(name, project, true)
            .map(|doc| doc.render())
            .ok_or_else(|| {
                Error::NotFound(format!(
                    "module documentation for `{name}` (try ansible-doc)"
                ))
            })
    }

    fn module_parameter_diagnostics(
        &mut self,
        doc: &Document,
        project: Option<&Project>,
    ) -> Vec<Diagnostic> {
        if !is_task_context(&doc.path) {
            return Vec::new();
        }
        let keys = yaml_scan::scan_keys(&doc.text);
        let module_calls = {
            let builtins;
            let registry = match self.cache.as_ref() {
                Some(cache) => &cache.modules,
                None => {
                    builtins = modules::ModuleRegistry::new();
                    &builtins
                }
            };
            let installed = self.installed_modules.as_ref();
            nav::module_call_keys_with(&doc.text, |name| {
                registry.find(name).is_some()
                    || installed
                        .is_some_and(|installed| installed.contains(&name.to_ascii_lowercase()))
            })
        };
        let starts = line_starts(&doc.text);
        let mut out = Vec::new();
        for module_key in module_calls {
            if out.len() >= 100 {
                break;
            }
            let Some(module) = self.module_doc_for_key(&module_key.key, project, false) else {
                continue;
            };
            if module.params.is_empty() || module.name.eq_ignore_ascii_case("set_fact") {
                continue;
            }
            let Some(index) = keys
                .iter()
                .position(|key| key.line == module_key.line && key.key_start == module_key.key_start)
            else {
                continue;
            };
            let module_col = module_key.column;
            let mut child_indent: Option<usize> = None;
            for key in &keys[index + 1..] {
                if key.line > module_key.line && key.column <= module_col {
                    break;
                }
                if key.line == module_key.line && key.key_start <= module_key.key_end {
                    continue;
                }
                if key.column <= module_col {
                    continue;
                }
                let indent = match child_indent {
                    Some(indent) => indent,
                    None => {
                        child_indent = Some(key.column);
                        key.column
                    }
                };
                if key.column != indent || module.param(&key.key).is_some() {
                    continue;
                }
                let range = range_at_with(doc, &starts, key.key_start, key.key_end);
                if let Some(param) = module.param_alias(&key.key) {
                    out.push(
                        Diagnostic::new(
                            range,
                            Severity::Warning,
                            format!(
                                "Parameter `{}` is an alias of `{}`; use `{}` instead",
                                key.key, param.name, param.name
                            ),
                        )
                        .code("module-parameter-alias"),
                    );
                } else {
                    let suggestion = nearest_parameter(&module, &key.key)
                        .map(|name| format!(" Did you mean `{name}`?"))
                        .unwrap_or_default();
                    out.push(
                        Diagnostic::new(
                            range,
                            Severity::Error,
                            format!(
                                "Unknown parameter `{}` for module `{}`.{}",
                                key.key, module.fqcn, suggestion
                            ),
                        )
                        .code("unknown-module-parameter"),
                    );
                }
            }
        }
        out
    }
}

fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.to_ascii_lowercase().chars().collect();
    let b: Vec<char> = b.to_ascii_lowercase().chars().collect();
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    let mut current = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        current[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            current[j + 1] = (previous[j + 1] + 1)
                .min(current[j] + 1)
                .min(previous[j] + cost);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[b.len()]
}

fn nearest_parameter(module: &modules::ModuleDoc, name: &str) -> Option<String> {
    module
        .params
        .iter()
        .map(|param| (edit_distance(&param.name, name), param.name.as_str()))
        .filter(|(distance, _)| *distance <= 3)
        .min_by_key(|(distance, _)| *distance)
        .map(|(_, name)| name.to_string())
}

// ---------------------------------------------------------------------------------------------
// Plugin lifecycle and commands
// ---------------------------------------------------------------------------------------------

impl Plugin for AnsiblePlugin {
    fn activate(&mut self, _ctx: &Context) -> Result<(), Error> {
        if let Ok(projects) = host::projects()
            && let Some(project) = projects.first()
        {
            self.load_installed_modules(project);
            self.preload_module_docs(&projects);
        } else {
            self.installed_modules_attempted = true;
        }
        Ok(())
    }

    fn deactivate(&mut self) {
        self.clear_vault_passwords();
        self.pending_vault = None;
        self.cache = None;
        self.clear_installed_modules();
        self.installed_modules_attempted = false;
        self.doc_cache.clear();
        self.lint_paths.clear();
    }

    fn run_command(
        &mut self,
        id: &str,
        ctx: &Invocation,
        arg: Option<&str>,
    ) -> Result<Option<String>, Error> {
        match id {
            "ansible.lint" => {
                let project = ctx
                    .project()
                    .or_else(host::invoking_project)
                    .ok_or_else(|| Error::Invalid("not inside a project".into()))?;
                let target = ctx
                    .selected_paths()
                    .first()
                    .cloned()
                    .or_else(|| ctx.editor().map(|e| e.path()));
                self.lint_project(&project, target).map(Some)
            }
            "ansible.structure" => {
                let project = ctx
                    .project()
                    .or_else(host::invoking_project)
                    .ok_or_else(|| Error::Invalid("not inside a project".into()))?;
                self.ensure_cache(&project, true)?;
                let tree = self
                    .cache
                    .as_ref()
                    .map(|c| c.structure.tree())
                    .unwrap_or_default();
                let _ = host::output_clear("Ansible Structure");
                let _ = host::output_append("Ansible Structure", &tree);
                let _ = host::output_reveal("Ansible Structure");
                Ok(Some(format!(
                    "detected {} playbook/template file(s), {} role(s)",
                    self.cache
                        .as_ref()
                        .map(|c| c.structure.playbooks.len())
                        .unwrap_or(0),
                    self.cache
                        .as_ref()
                        .map(|c| c.structure.roles.len())
                        .unwrap_or(0)
                )))
            }
            "ansible.refresh-index" => {
                let project = ctx
                    .project()
                    .or_else(host::invoking_project)
                    .ok_or_else(|| Error::Invalid("not inside a project".into()))?;
                self.clear_installed_modules();
                self.doc_cache.clear();
                self.load_installed_modules(&project);
                self.ensure_cache(&project, true)?;
                self.preload_module_docs(std::slice::from_ref(&project));
                let (files, defs) = self
                    .cache
                    .as_ref()
                    .map(|c| {
                        (
                            c.index.files,
                            c.index.defs.values().map(|v| v.len()).sum::<usize>(),
                        )
                    })
                    .unwrap_or((0, 0));
                Ok(Some(format!(
                    "indexed {files} file(s), {defs} variable definition(s)"
                )))
            }
            "ansible.vault.encrypt" => self.vault_command(ctx, VaultAction::Encrypt),
            "ansible.vault.decrypt" => self.vault_command(ctx, VaultAction::Decrypt),
            "ansible.vault.edit" => self.vault_command(ctx, VaultAction::Edit),
            "ansible.vault.view" => self.vault_command(ctx, VaultAction::View),
            "ansible.module-doc" => {
                let name = match arg {
                    Some(arg) if !arg.trim().is_empty() => arg.trim().to_string(),
                    _ => host::input("Ansible module (name or FQDN)", None)?.unwrap_or_default(),
                };
                if name.is_empty() {
                    return Err(Error::Cancelled);
                }
                let project = ctx.project().or_else(host::invoking_project);
                if let Some(project) = &project {
                    let _ = self.ensure_cache(project, false);
                }
                let text = self.module_doc_text(&name, project.as_ref())?;
                let _ = host::output_clear("Ansible Modules");
                let _ = host::output_append("Ansible Modules", &text);
                let _ = host::output_reveal("Ansible Modules");
                Ok(Some(format!("documentation for {name}")))
            }
            "ansible.run-playbook" => {
                let project = ctx
                    .project()
                    .or_else(host::invoking_project)
                    .ok_or_else(|| Error::Invalid("not inside a project".into()))?;
                let path = ctx
                    .selected_paths()
                    .first()
                    .cloned()
                    .or_else(|| ctx.editor().map(|e| e.path()))
                    .ok_or_else(|| Error::Invalid("select a playbook first".into()))?;
                let root = project.root()?;
                let rel = project_relative_target(&root, &path)?;
                if rel.is_empty() {
                    return Err(Error::Invalid("select a playbook file first".into()));
                }
                let rel = safe_path_arg(rel);
                let command = HostCommand::new("ansible-playbook").arg(&rel);
                host::open_terminal_session_in(
                    "ansible-playbook",
                    "ansible-playbook",
                    &command,
                    "",
                )?;
                Ok(Some("started ansible-playbook".into()))
            }
            "ansible.inventory" => {
                let project = ctx
                    .project()
                    .or_else(host::invoking_project)
                    .ok_or_else(|| Error::Invalid("not inside a project".into()))?;
                let graph = Self::inventory_graph(&project)?;
                let _ = host::output_clear("Ansible Inventory");
                let _ = host::output_append("Ansible Inventory", &graph);
                let _ = host::output_reveal("Ansible Inventory");
                Ok(Some(
                    "inventory graph written to the Ansible Inventory panel".into(),
                ))
            }
            "ansible.open-path" => {
                let path = arg.ok_or_else(|| Error::Invalid("missing path".into()))?;
                let project = ctx
                    .project()
                    .or_else(host::invoking_project)
                    .or_else(|| host::project_of(path))
                    .ok_or_else(|| Error::Invalid("not inside a project".into()))?;
                let root = project.root()?;
                let candidate = if nav::is_absolute_path(path) {
                    nav::normalize_path(path)
                } else {
                    nav::normalize_path(&format!("{}/{}", root.trim_end_matches('/'), path))
                };
                if !nav::within_project_root(&root, &candidate) {
                    return Err(Error::Invalid("path outside the project".into()));
                }
                host::open_location(&candidate, 0, 0)?;
                Ok(Some(candidate))
            }
            _ => Err(Error::NotFound(id.to_string())),
        }
    }

    fn handle_events(&mut self, events: &[Event], ctx: &Invocation) {
        for event in events {
            if let Event::ProjectClosed(root) = event {
                let normalized = nav::normalize_path(root);
                let matches_root = |path: &str| nav::within_project_root(&normalized, path);
                let cache_matches = self
                    .cache
                    .as_ref()
                    .is_some_and(|cache| nav::normalize_path(&cache.root) == normalized);
                let installed_matches = self
                    .installed_modules_root
                    .as_deref()
                    .is_some_and(|installed| nav::normalize_path(installed) == normalized);
                let vault_paths: Vec<String> = self
                    .vault_passwords
                    .keys()
                    .filter(|path| matches_root(path))
                    .cloned()
                    .collect();
                for path in vault_paths {
                    self.remove_vault_password(&path);
                }
                if self
                    .pending_vault
                    .as_ref()
                    .is_some_and(|pending| matches_root(&pending.path))
                {
                    self.pending_vault = None;
                }
                let lint_under: Vec<String> = self
                    .lint_paths
                    .iter()
                    .filter(|path| matches_root(path))
                    .cloned()
                    .collect();
                for path in lint_under {
                    let _ = host::publish_diagnostics(&path, &[]);
                    self.lint_paths.remove(&path);
                }
                if cache_matches {
                    self.cache = None;
                    self.doc_cache.clear();
                    self.clear_installed_modules();
                } else if installed_matches {
                    self.clear_installed_modules();
                    self.doc_cache.clear();
                }
                if cache_matches || installed_matches {
                    let _ = host::output_clear("Ansible Vault");
                }
                continue;
            }
            if let Event::Other { kind, data } = event
                && kind == "content-tab-action"
                && let Ok(action) = serde_json::from_str::<ContentTabAction>(data)
            {
                let _ = self.handle_vault_action_event(action, ctx);
            }
        }
    }
}

impl Views for AnsiblePlugin {
    fn render(
        &mut self,
        view: &str,
        _viewport: Option<Viewport>,
        _ctx: &Invocation,
    ) -> Result<View, Error> {
        if view == "vault-password" {
            Ok(View::message(""))
        } else {
            Err(Error::NotFound(view.to_string()))
        }
    }

    fn handle(&mut self, view: &str, event: ViewEvent, _ctx: &Invocation) -> Result<(), Error> {
        if view != "vault-password" {
            return Err(Error::NotFound(view.to_string()));
        }
        match event {
            ViewEvent::Message(message) => {
                let Ok(value) = serde_json::from_str::<serde_json::Value>(&message) else {
                    return Ok(());
                };
                let Some(password) = value
                    .get("password")
                    .and_then(|value| value.as_str())
                    .filter(|password| !password.is_empty())
                else {
                    return Ok(());
                };
                let Some(pending) = self.pending_vault.take() else {
                    return Ok(());
                };
                if let Err(error) =
                    self.perform_vault_action(&pending.path, pending.action, password)
                {
                    let _ = host::notify(
                        openidea_plugin::NotificationLevel::Error,
                        "Ansible Vault",
                        &error.to_string(),
                    );
                }
                Ok(())
            }
            ViewEvent::Other { kind, .. } if kind == "closed" => {
                self.pending_vault = None;
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

impl AnsiblePlugin {
    fn vault_command(
        &mut self,
        ctx: &Invocation,
        action: VaultAction,
    ) -> Result<Option<String>, Error> {
        let editor_path = ctx.editor().map(|e| e.path());
        let path = ctx
            .selected_paths()
            .first()
            .cloned()
            .or(editor_path)
            .ok_or_else(|| Error::Invalid("open or select a vault file first".into()))?;
        let _project = ctx
            .project()
            .or_else(|| host::project_of(&path))
            .ok_or_else(|| Error::Invalid("not inside a project".into()))?;
        self.pending_vault = Some(PendingVault { action, path });
        host::reveal_view("vault-password")?;
        Ok(None)
    }

    fn perform_vault_action(
        &mut self,
        path: &str,
        action: VaultAction,
        password: &str,
    ) -> Result<(), Error> {
        let project =
            host::project_of(path).ok_or_else(|| Error::Invalid("not inside a project".into()))?;
        let text = project.read_file(path)?;
        match action {
            VaultAction::Encrypt => {
                if vault::is_vault(&text) {
                    let _ = host::notify(
                        openidea_plugin::NotificationLevel::Info,
                        "Ansible Vault",
                        "The file is already encrypted.",
                    );
                    return Ok(());
                }
                let encrypted = vault::encrypt(&text, password).map_err(Error::Failed)?;
                project.write_file(path, &encrypted)?;
                self.remove_vault_password(path);
                let body = format!(
                    "Encrypted {}",
                    util::display_path(&project.root().unwrap_or_default(), path)
                );
                let _ = host::notify(
                    openidea_plugin::NotificationLevel::Info,
                    "Ansible Vault",
                    &body,
                );
            }
            VaultAction::Decrypt | VaultAction::View | VaultAction::Edit => {
                if !vault::is_vault(&text) {
                    return Err(Error::Invalid(
                        "the file is not an Ansible Vault file".into(),
                    ));
                }
                let plain = vault::decrypt(&text, password).map_err(Error::Failed)?;
                match action {
                    VaultAction::View => {
                        let _ = host::output_clear("Ansible Vault");
                        let _ = host::output_append("Ansible Vault", &plain);
                        let _ = host::output_reveal("Ansible Vault");
                    }
                    VaultAction::Edit => {
                        let file_name = path.rsplit('/').next().unwrap_or(path).to_string();
                        let lower = path.to_ascii_lowercase();
                        let language = if lower.ends_with(".yml") || lower.ends_with(".yaml") {
                            Some("yaml".to_string())
                        } else if lower.ends_with(".json") {
                            Some("json".to_string())
                        } else if lower.ends_with(".ini") {
                            Some("ini".to_string())
                        } else {
                            Some("text".to_string())
                        };
                        host::open_content_tab(&ContentTab {
                            key: format!("ansible-vault-edit:{path}"),
                            title: format!("{file_name} (decrypted)"),
                            file_name: Some(file_name),
                            language,
                            content: plain,
                            read_only: false,
                            actions: vec![ContentAction {
                                id: "save".into(),
                                label: "Save encrypted".into(),
                                icon: None,
                                primary: true,
                                save: true,
                            }],
                        })?;
                        self.cache_vault_password(path, password);
                    }
                    VaultAction::Decrypt => {
                        if !host::confirm(
                            "Decrypt Ansible Vault",
                            "The file will be stored as plain text. Continue?",
                        )? {
                            return Err(Error::Cancelled);
                        }
                        project.write_file(path, &plain)?;
                        self.remove_vault_password(path);
                    }
                    VaultAction::Encrypt => unreachable!(),
                }
            }
        }
        Ok(())
    }

    fn handle_vault_action_event(
        &mut self,
        action: ContentTabAction,
        _ctx: &Invocation,
    ) -> Result<(), Error> {
        let Some(path) = action.key.strip_prefix("ansible-vault-edit:") else {
            return Ok(());
        };
        if action.action != "save" {
            return Ok(());
        }
        let Some(mut password) = self.vault_passwords.get(path).cloned() else {
            let _ = host::reply_content_tab(
                &action.request_id,
                &ContentTabReply {
                    error: Some("Vault password session expired; reopen the file.".into()),
                    ..Default::default()
                },
            );
            return Ok(());
        };
        let Some(project) = host::project_of(path) else {
            password.fill(0);
            let _ = host::reply_content_tab(
                &action.request_id,
                &ContentTabReply {
                    error: Some("not inside a project".into()),
                    ..Default::default()
                },
            );
            return Ok(());
        };
        let text = match project.read_file(path) {
            Ok(text) => text,
            Err(error) => {
                password.fill(0);
                let _ = host::reply_content_tab(
                    &action.request_id,
                    &ContentTabReply {
                        error: Some(error.to_string()),
                        ..Default::default()
                    },
                );
                return Ok(());
            }
        };
        let id = vault::vault_id(&text);
        let result = match std::str::from_utf8(&password) {
            Ok(password_str) => vault::encrypt_with_id(&action.content, password_str, id.as_deref())
                .map_err(Error::Failed)
                .and_then(|encrypted| project.write_file(path, &encrypted)),
            Err(_) => Err(Error::Failed("vault password is not UTF-8".into())),
        };
        password.fill(0);
        match result {
            Ok(()) => {
                self.remove_vault_password(path);
                let _ = host::reply_content_tab(
                    &action.request_id,
                    &ContentTabReply {
                        saved: Some(true),
                        status: Some("Encrypted and saved".into()),
                        ..Default::default()
                    },
                );
            }
            Err(error) => {
                let _ = host::reply_content_tab(
                    &action.request_id,
                    &ContentTabReply {
                        error: Some(error.to_string()),
                        ..Default::default()
                    },
                );
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Providers
// ---------------------------------------------------------------------------------------------

impl Providers for AnsiblePlugin {
    fn completion(
        &mut self,
        doc: &Document,
        at: Position,
        _trigger: Option<&str>,
    ) -> Vec<CompletionItem> {
        if is_vault_language(&doc.language)
            || vault::is_vault(&doc.text)
            || is_injected_document(doc)
        {
            return Vec::new();
        }
        let starts = line_starts(&doc.text);
        let offset = util::offset(&doc.text, &starts, at);
        let line = util::line_of(&starts, offset);
        let line_start = starts[line];
        let before = &doc.text[line_start..offset];
        let (word_start, word_end) = current_word(&doc.text, offset);
        let prefix = &doc.text[word_start..word_end.min(offset)];
        // Make the module registry available before borrowing it below.
        let _ = self.index_for_path(&doc.path);
        let jinja = jinja::in_block(&doc.text, offset);
        let task_context = is_task_context(&doc.path);
        let dash = before.trim_start().starts_with("- ") && !before.contains(':');
        let colonish = before.trim().ends_with(':') || before.contains(':');
        let after_colon = before.contains(':');
        let current_key = current_line_key(&doc.text, offset);
        // Decide the branch while the registry borrow is alive, then act on owned data so the
        // mutable variable-completion path is not blocked by the borrow.
        enum Choice {
            Variable,
            Parameter(modules::ModuleDoc, usize, usize),
            Choices(modules::ModuleDoc, String),
            Module,
        }
        let (module_key, inside_module, in_data_mapping) = if jinja || !task_context {
            (None, false, false)
        } else {
            let builtins;
            let registry = match self.cache.as_ref() {
                Some(cache) => &cache.modules,
                None => {
                    builtins = modules::ModuleRegistry::new();
                    &builtins
                }
            };
            let installed = self.installed_modules.as_ref();
            module_scope_at(&doc.text, offset, |name| {
                registry.find(name).is_some()
                    || installed
                        .is_some_and(|installed| installed.contains(&name.to_ascii_lowercase()))
            })
        };
        let project = host::project_of(&doc.path);
        let module_doc = module_key.as_ref().and_then(|(key, _, _)| {
            self.module_doc_for_key(key, project.as_ref(), false)
        });
        let choice = if jinja || !task_context {
            Choice::Variable
        } else if let Some((_, module_indent, module_line)) = module_key {
            if let Some(module) = module_doc {
                if after_colon {
                    if let Some(key) = &current_key
                        && module
                            .param(&key.key)
                            .is_some_and(|p| !p.choices.is_empty())
                    {
                        Choice::Choices(module, key.key.clone())
                    } else {
                        Choice::Variable
                    }
                } else {
                    Choice::Parameter(module, module_indent, module_line)
                }
            } else if dash || !colonish {
                Choice::Module
            } else {
                Choice::Variable
            }
        } else if inside_module || in_data_mapping {
            Choice::Variable
        } else if dash || !colonish {
            Choice::Module
        } else {
            Choice::Variable
        };
        let items = match choice {
            Choice::Variable => self.variable_completions(doc, prefix),
            Choice::Parameter(module, module_indent, module_line) => {
                self.parameter_completions(doc, &module, module_indent, module_line, offset, prefix)
            }
            Choice::Choices(module, param) => {
                self.parameter_choice_completions(&module, &param, prefix)
            }
            Choice::Module => {
                let builtins;
                let registry = match self.cache.as_ref() {
                    Some(cache) => &cache.modules,
                    None => {
                        builtins = modules::ModuleRegistry::new();
                        &builtins
                    }
                };
                let mut items = self.module_completions(prefix, registry);
                items.extend(self.keyword_completions(prefix, registry));
                items.truncate(300);
                items
            }
        };
        let replace = if word_end > word_start {
            Some(range_at_with(doc, &starts, word_start, word_end))
        } else {
            None
        };
        let items = items
            .into_iter()
            .map(|mut item| {
                if item.replace.is_none() {
                    item.replace = replace;
                }
                item
            })
            .collect();
        items
    }

    fn definition(&mut self, doc: &Document, at: Position) -> Vec<Location> {
        if is_vault_language(&doc.language)
            || vault::is_vault(&doc.text)
            || is_injected_document(doc)
        {
            return Vec::new();
        }
        let starts = line_starts(&doc.text);
        let offset = util::offset(&doc.text, &starts, at);
        let line = util::line_of(&starts, offset);
        let task_context = is_task_context(&doc.path);
        let project = host::project_of(&doc.path);
        if let Some(project) = &project {
            let _ = self.ensure_cache_for_provider(project, false);
        }
        let cache = self.cache.as_ref();
        let builtins;
        let registry = match cache {
            Some(cache) => &cache.modules,
            None => {
                builtins = modules::ModuleRegistry::new();
                &builtins
            }
        };
        if task_context
            && let Some(href) = nav::host_ref_at(&doc.text, offset)
            && let Some(cache) = cache
            && let Some(symbol) =
                nav::find_inventory_symbol(&cache.inventory, &doc.path, &href.name)
        {
            return vec![Location {
                path: symbol.path.clone(),
                range: Range::new(
                    Position::new(symbol.line as u32, symbol.column),
                    Position::new(symbol.line as u32, symbol.end_column),
                ),
            }];
        }
        if task_context
            && let Some(role_ref) = nav::role_ref_at(&doc.text, offset)
            && let Some(cache) = cache
            && let Some(role) = nav::find_role(&cache.structure, &role_ref.name)
        {
            let target = role
                .tasks
                .first()
                .or(role.defaults.first())
                .or(role.vars.first())
                .cloned()
                .unwrap_or_else(|| format!("{}/tasks/main.yml", role.path.trim_end_matches('/')));
            return vec![Location {
                path: target,
                range: default_range(),
            }];
        }
        if task_context
            && let Some(href) = nav::handler_ref_at(&doc.text, offset)
            && let Some(cache) = cache
            && let Some(handler) = nav::find_handler(&cache.handlers, &doc.path, &href.name)
        {
            return vec![Location {
                path: handler.path.clone(),
                range: Range::new(
                    Position::new(handler.line as u32, handler.column),
                    Position::new(handler.line as u32, handler.end_column),
                ),
            }];
        }
        if task_context
            && let Some(fref) = nav::file_ref_at(&doc.text, offset, registry)
            && let (Some(project), Some(cache)) = (&project, cache)
            && let Some(target) = nav::resolve_file_ref(project, &cache.structure, &doc.path, &fref)
        {
            return vec![Location {
                path: target,
                range: default_range(),
            }];
        }
        let dotted = util::dotted_word_at(&doc.text, at);
        let name = jinja::ref_at(&doc.text, offset)
            .map(|r| r.name)
            .or_else(|| dotted.as_ref().map(|(_, _, w)| w.clone()))
            .or_else(|| util::word_at(&doc.text, at).map(|(_, _, w)| w));
        let Some(name) = name else { return Vec::new() };
        let local_def = jinja::def_at(&doc.text, offset);
        let doc_defs = document_defs(doc);
        let index = cache.map(|cache| &cache.index);
        let mut defs = lookup_all(index, &doc_defs, &name);
        if defs.is_empty()
            && name.contains('.')
            && let Some((start, end, _)) = &dotted
            && yaml_scan::jinja_expression_ranges(&doc.text)
                .iter()
                .any(|(range_start, range_end)| *range_start <= *start && *end <= *range_end)
        {
            let base = name.split('.').next().unwrap_or(&name);
            defs = lookup_all(index, &doc_defs, base);
        }
        if let Some(def) = nearest_var_def(&doc.path, line, &defs) {
            return vec![Location {
                path: def.path.clone(),
                range: Range::new(
                    Position::new(def.line as u32, def.column),
                    Position::new(def.line as u32, def.end_column),
                ),
            }];
        }
        if let Some(def) = local_def {
            return vec![Location {
                path: doc.path.clone(),
                range: range_at_with(doc, &starts, def.start, def.end),
            }];
        }
        Vec::new()
    }
}

impl LanguageFeatures for AnsiblePlugin {
    fn document_links(&mut self, doc: &Document) -> Vec<DocumentLink> {
        if is_vault_language(&doc.language)
            || vault::is_vault(&doc.text)
            || is_injected_document(doc)
        {
            return Vec::new();
        }
        let project = host::project_of(&doc.path);
        if let Some(project) = &project {
            let _ = self.ensure_cache_for_provider(project, false);
        }
        let cache = self.cache.as_ref();
        let builtins;
        let registry = match cache {
            Some(cache) => &cache.modules,
            None => {
                builtins = modules::ModuleRegistry::new();
                &builtins
            }
        };
        let starts = line_starts(&doc.text);
        let task_context = is_task_context(&doc.path);
        let doc_defs = document_defs(doc);
        let index = cache.map(|cache| &cache.index);
        let mut out = Vec::new();
        for reference in document_refs(doc) {
            let defs = lookup_all(index, &doc_defs, &reference.name);
            if let Some(def) = nearest_var_def(&doc.path, reference.line, &defs) {
                out.push(DocumentLink {
                    range: range_at_with(doc, &starts, reference.start, reference.end),
                    target: def.path.clone(),
                });
                if out.len() >= 2000 {
                    break;
                }
            }
        }
        if task_context && let (Some(project), Some(cache)) = (&project, cache) {
            for file_ref in nav::file_refs(&doc.text, registry) {
                if let Some(target) =
                    nav::resolve_file_ref(project, &cache.structure, &doc.path, &file_ref)
                {
                    out.push(DocumentLink {
                        range: range_at_with(doc, &starts, file_ref.start, file_ref.end),
                        target,
                    });
                    if out.len() >= 2000 {
                        break;
                    }
                }
            }
            for handler_ref in nav::handler_refs(&doc.text) {
                if let Some(handler) =
                    nav::find_handler(&cache.handlers, &doc.path, &handler_ref.name)
                {
                    out.push(DocumentLink {
                        range: range_at_with(doc, &starts, handler_ref.start, handler_ref.end),
                        target: handler.path.clone(),
                    });
                    if out.len() >= 2000 {
                        break;
                    }
                }
            }
            for host_ref in nav::host_refs(&doc.text) {
                if let Some(symbol) =
                    nav::find_inventory_symbol(&cache.inventory, &doc.path, &host_ref.name)
                {
                    out.push(DocumentLink {
                        range: range_at_with(doc, &starts, host_ref.start, host_ref.end),
                        target: symbol.path.clone(),
                    });
                    if out.len() >= 2000 {
                        break;
                    }
                }
            }
            for role_ref in nav::role_refs(&doc.text) {
                if let Some(role) = nav::find_role(&cache.structure, &role_ref.name) {
                    let target = role
                        .tasks
                        .first()
                        .or(role.defaults.first())
                        .or(role.vars.first())
                        .cloned()
                        .unwrap_or_else(|| {
                            format!("{}/tasks/main.yml", role.path.trim_end_matches('/'))
                        });
                    out.push(DocumentLink {
                        range: range_at_with(doc, &starts, role_ref.start, role_ref.end),
                        target,
                    });
                    if out.len() >= 2000 {
                        break;
                    }
                }
            }
        }
        if task_context {
            for key in nav::module_call_keys(&doc.text, registry) {
                if let Some(url) = module_docs_url(&key.key, registry) {
                    out.push(DocumentLink {
                        range: range_at_with(doc, &starts, key.key_start, key.key_end),
                        target: url,
                    });
                    if out.len() >= 2000 {
                        break;
                    }
                }
            }
        }
        for value_ref in nav::plugin_value_refs(&doc.text) {
            if let Some(url) =
                plugin_docs_url(&value_ref.name, value_ref.kind.docs_suffix(), registry)
            {
                out.push(DocumentLink {
                    range: range_at_with(doc, &starts, value_ref.start, value_ref.end),
                    target: url,
                });
                if out.len() >= 2000 {
                    break;
                }
            }
        }
        for collection in nav::collection_refs(&doc.text) {
            if let Some(url) = collection_docs_url(&collection.name) {
                out.push(DocumentLink {
                    range: range_at_with(doc, &starts, collection.start, collection.end),
                    target: url,
                });
                if out.len() >= 2000 {
                    break;
                }
            }
        }
        if task_context {
            for key in nav::module_default_keys(&doc.text) {
                if let Some(url) = module_docs_url(&key.key, registry) {
                    out.push(DocumentLink {
                        range: range_at_with(doc, &starts, key.key_start, key.key_end),
                        target: url,
                    });
                    if out.len() >= 2000 {
                        break;
                    }
                }
            }
            for module_ref in nav::action_module_refs(&doc.text) {
                if let Some(url) = module_docs_url(&module_ref.name, registry) {
                    out.push(DocumentLink {
                        range: range_at_with(doc, &starts, module_ref.start, module_ref.end),
                        target: url,
                    });
                    if out.len() >= 2000 {
                        break;
                    }
                }
            }
        }
        out
    }

    fn document_highlights(&mut self, doc: &Document, at: Position) -> Vec<FeatureHighlight> {
        if is_vault_language(&doc.language)
            || vault::is_vault(&doc.text)
            || is_injected_document(doc)
        {
            return Vec::new();
        }
        let starts = line_starts(&doc.text);
        let offset = util::offset(&doc.text, &starts, at);
        let Some(name) = jinja::ref_at(&doc.text, offset)
            .map(|r| r.name)
            .or_else(|| util::word_at(&doc.text, at).map(|(_, _, w)| w))
        else {
            return Vec::new();
        };
        let mut out: Vec<FeatureHighlight> = document_defs(doc)
            .into_iter()
            .filter(|d| d.name == name)
            .map(|d| FeatureHighlight {
                range: range_at_with(doc, &starts, d.start, d.end),
                kind: "write".into(),
            })
            .collect();
        out.extend(
            document_refs(doc)
                .into_iter()
                .filter(|r| r.name == name)
                .map(|r| FeatureHighlight {
                    range: range_at_with(doc, &starts, r.start, r.end),
                    kind: "read".into(),
                }),
        );
        out
    }

    fn folding(&mut self, doc: &Document) -> Vec<FoldRange> {
        if is_vault_language(&doc.language)
            || vault::is_vault(&doc.text)
            || is_injected_document(doc)
        {
            return Vec::new();
        }
        yaml_folds(&doc.text)
    }

    fn document_symbols(&mut self, doc: &Document) -> Vec<DocumentSymbol> {
        if is_vault_language(&doc.language)
            || vault::is_vault(&doc.text)
            || is_injected_document(doc)
        {
            return Vec::new();
        }
        if let Some(project) = host::project_of(&doc.path) {
            let _ = self.ensure_cache_for_provider(&project, false);
        }
        match self.cache.as_ref() {
            Some(cache) => yaml_symbols(doc, &cache.modules),
            None => yaml_symbols(doc, &modules::ModuleRegistry::new()),
        }
    }
}

impl DocumentIndexer for AnsiblePlugin {
    fn index(&mut self, doc: &IndexDocument) -> Edges {
        let mut edges = Edges::default();
        if doc.text.trim_start().starts_with("$ANSIBLE_VAULT") {
            return edges;
        }
        let document = Document {
            path: doc.path.clone(),
            language: "yaml".into(),
            version: 0,
            text: doc.text.clone(),
        };
        for def in document_defs(&document).into_iter().take(4096) {
            edges.definitions.push(Anchor {
                key: format!("ansible:var:{}", def.name),
                range: Range::new(
                    Position::new(def.line as u32, def.column),
                    Position::new(def.line as u32, def.end_column),
                ),
            });
        }
        let starts = line_starts(&doc.text);
        for reference in document_refs(&document).into_iter().take(4096) {
            edges.references.push(Anchor {
                key: format!("ansible:var:{}", reference.name),
                range: util::range(&doc.text, &starts, reference.start, reference.end),
            });
        }
        edges
    }
}

fn yaml_flow_balanced(text: &str) -> bool {
    let mut depth = 0i32;
    let mut block_indent: Option<usize> = None;
    for line in text.split('\n') {
        let code = util::strip_comment(line);
        let trimmed = code.trim();
        let indent = code.len() - code.trim_start().len();
        if let Some(block) = block_indent {
            if trimmed.is_empty() {
                continue;
            }
            if indent > block {
                continue;
            }
            block_indent = None;
        }
        let rest = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        let is_block = rest.starts_with('|')
            || rest.starts_with('>')
            || rest.rsplit_once(':').is_some_and(|(_, value)| {
                let value = value.trim();
                value.starts_with('|') || value.starts_with('>')
            });
        let mut single = false;
        let mut double = false;
        let mut escaped = false;
        let mut prev: Option<char> = None;
        for ch in code.chars() {
            if double {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    double = false;
                }
                prev = Some(ch);
                continue;
            }
            if single {
                if ch == '\'' {
                    single = false;
                }
                prev = Some(ch);
                continue;
            }
            let can_open = prev.is_none_or(|p| !p.is_alphanumeric() && p != '_');
            match ch {
                '"' if can_open => double = true,
                '\'' if can_open => single = true,
                '[' | '{' => depth += 1,
                ']' | '}' => {
                    depth -= 1;
                    if depth < 0 {
                        return false;
                    }
                }
                _ => {}
            }
            prev = Some(ch);
        }
        if is_block {
            block_indent = Some(indent);
        }
    }
    depth == 0
}

/// Ranges of a Jinja template that are safe to parse as standalone YAML:
/// complete lines without Jinja blocks whose flow delimiters are balanced.
/// Jinja blocks inside a flow sequence or mapping otherwise leave fragments
/// like `]` that YAML parsers reject.
fn yaml_key_prefix_end(prefix: &str) -> Option<usize> {
    let keys = yaml_scan::scan_keys(prefix);
    let key = keys.first()?;
    if key.line != 0 {
        return None;
    }
    let colon = prefix[key.key_end..].find(':')? + key.key_end;
    Some(colon + 1)
}

fn yaml_template_ranges(text: &str, spans: &[jinja::Span]) -> Vec<(usize, usize)> {
    let starts = line_starts(text);
    let lines: Vec<&str> = text.split('\n').collect();
    let mut ranges = Vec::new();
    let mut block_start: Option<usize> = None;
    let mut block_end = 0usize;
    let flush = |start: usize, end: usize, ranges: &mut Vec<(usize, usize)>| {
        if end <= start {
            return;
        }
        let block = &text[start..end];
        let mut first_content: Option<(usize, usize)> = None;
        let mut first_root: Option<usize> = None;
        let mut cursor = start;
        for line in block.split('\n') {
            let code = util::strip_comment(line);
            if !code.trim().is_empty() {
                let indent = code.len() - code.trim_start().len();
                if first_content.is_none() {
                    first_content = Some((cursor, indent));
                }
                if indent == 0 {
                    first_root = Some(cursor);
                    break;
                }
            }
            cursor += line.len() + 1;
        }
        let Some((_, indent)) = first_content else {
            return;
        };
        let range_start = if indent == 0 {
            start
        } else {
            let Some(root) = first_root else {
                return;
            };
            root
        };
        let slice = &text[range_start..end];
        if !slice.trim().is_empty() && yaml_flow_balanced(slice) {
            ranges.push((range_start, end));
        }
    };
    for (index, line) in lines.iter().enumerate() {
        let line_start = starts.get(index).copied().unwrap_or(text.len());
        let line_end = line_start + line.len();
        let line_limit = starts
            .get(index + 1)
            .copied()
            .unwrap_or(text.len())
            .max(line_end);
        let first_span = spans
            .iter()
            .filter(|span| span.start < line_limit && span.end > line_start)
            .map(|span| span.start.max(line_start) - line_start)
            .min();
        if let Some(first_span) = first_span {
            if let Some(start) = block_start.take() {
                flush(start, block_end, &mut ranges);
            }
            let prefix = &line[..first_span.min(line.len())];
            if let Some(end) = yaml_key_prefix_end(prefix) {
                let slice = &line[..end];
                if yaml_flow_balanced(slice) {
                    ranges.push((line_start, line_start + end));
                }
            }
        } else {
            if block_start.is_none() {
                block_start = Some(line_start);
            }
            block_end = line_end;
        }
    }
    if let Some(start) = block_start {
        flush(start, block_end, &mut ranges);
    }
    ranges
}

impl Injections for AnsiblePlugin {
    fn injections(&mut self, doc: &Document) -> Vec<Injection> {
        if is_vault_language(&doc.language)
            || vault::is_vault(&doc.text)
            || is_injected_document(doc)
        {
            return Vec::new();
        }
        let starts = line_starts(&doc.text);
        let spans = jinja::spans(&doc.text);
        if doc.language.eq_ignore_ascii_case("jinja")
            || doc.language.eq_ignore_ascii_case("jinja2")
            || doc.language.eq_ignore_ascii_case("j2")
        {
            if spans.is_empty() {
                return Vec::new();
            }
            let Some(language) = underlying_language(&doc.path, &doc.text) else {
                return Vec::new();
            };
            let ranges = if language == "yaml" {
                yaml_template_ranges(&doc.text, &spans)
            } else {
                jinja::outside(&doc.text, &spans)
            };
            return ranges
                .into_iter()
                .map(|(start, end)| Injection {
                    range: range_at_with(doc, &starts, start, end),
                    language: language.clone(),
                })
                .collect();
        }
        if relevant_language(&doc.language) {
            let mut out: Vec<Injection> = spans
                .iter()
                .map(|span| Injection {
                    range: range_at_with(doc, &starts, span.start, span.end),
                    language: "jinja".into(),
                })
                .collect();
            for (start, end) in yaml_scan::jinja_expression_ranges(&doc.text) {
                if spans
                    .iter()
                    .any(|span| start < span.end && end > span.start)
                {
                    continue;
                }
                out.push(Injection {
                    range: range_at_with(doc, &starts, start, end),
                    language: "jinja".into(),
                });
            }
            return out;
        }
        Vec::new()
    }
}

impl DiagnosticsProvider for AnsiblePlugin {
    fn diagnostics(&mut self, doc: &Document) -> Vec<Diagnostic> {
        if is_vault_language(&doc.language) || vault::is_vault(&doc.text) {
            if vault::is_vault(&doc.text)
                && let Some(error) = vault::header_error(&doc.text)
            {
                let code = if error.contains("cipher") {
                    "vault-cipher"
                } else {
                    "vault-header"
                };
                return vec![
                    Diagnostic::new(default_range(), Severity::Error, error).code(code),
                ];
            }
            return Vec::new();
        }
        if !relevant_language(&doc.language) || is_injected_document(doc) {
            return Vec::new();
        }
        let starts = line_starts(&doc.text);
        let doc_defs = document_defs(doc);
        let local: HashSet<String> = doc_defs.iter().map(|d| d.name.clone()).collect();
        let index = self.index_for_path(&doc.path);
        let mut out = Vec::new();
        for reference in document_refs(doc) {
            if local.contains(&reference.name) || vars::is_magic(&reference.name) {
                continue;
            }
            if index.is_some_and(|i| !i.lookup(&reference.name).is_empty()) {
                continue;
            }
            out.push(
                Diagnostic::new(
                    range_at_with(doc, &starts, reference.start, reference.end),
                    Severity::Warning,
                    format!("Undefined variable `{}`", reference.name),
                )
                .code("undefined-variable"),
            );
            if out.len() >= 200 {
                break;
            }
        }
        if out.len() < 200 {
            out.extend(special_value_diagnostics(doc));
            out.truncate(200);
        }
        if out.len() < 200 {
            let project = host::project_of(&doc.path);
            out.extend(self.module_parameter_diagnostics(doc, project.as_ref()));
            out.truncate(200);
        }
        let mut seen: HashSet<(String, usize)> = HashSet::new();
        for def in &doc_defs {
            if def.source == "template" || !seen.insert((def.name.clone(), def.line)) {
                continue;
            }
            if doc_defs
                .iter()
                .filter(|d| {
                    d.source != "template" && d.name == def.name && d.line != def.line
                })
                .count()
                > 0
            {
                out.push(
                    Diagnostic::new(
                        Range::new(
                            Position::new(def.line as u32, def.column),
                            Position::new(def.line as u32, def.end_column),
                        ),
                        Severity::Warning,
                        format!(
                            "Variable `{}` is defined more than once in this file",
                            def.name
                        ),
                    )
                    .code("duplicate-variable"),
                );
            }
        }
        out
    }
}

impl HoverProvider for AnsiblePlugin {
    fn hover(&mut self, doc: &Document, at: Position) -> Option<Hover> {
        if is_vault_language(&doc.language) || vault::is_vault(&doc.text) || is_injected_document(doc)
        {
            return None;
        }
        let starts = line_starts(&doc.text);
        let offset = util::offset(&doc.text, &starts, at);
        let (start, end, word) = util::dotted_word_at(&doc.text, at)?;
        let callable = {
            let mut kind = None;
            for span in jinja::spans(&doc.text) {
                if span.kind != jinja::SpanKind::Comment
                    && span.content_start <= start
                    && end <= span.content_end
                {
                    kind = jinja::callable_kind_in_range(
                        &doc.text,
                        span.content_start,
                        span.content_end,
                        start,
                        end,
                    );
                    if kind.is_some() {
                        break;
                    }
                }
            }
            if kind.is_none() {
                for (range_start, range_end) in yaml_scan::jinja_expression_ranges(&doc.text) {
                    if range_start <= start && end <= range_end {
                        kind = jinja::callable_kind_in_range(
                            &doc.text,
                            range_start,
                            range_end,
                            start,
                            end,
                        );
                        if kind.is_some() {
                            break;
                        }
                    }
                }
            }
            kind
        };
        if let Some(kind) = callable {
            return Some(
                Hover::new(jinja_docs::hover(kind, &word)).range(range_at_with(doc, &starts, start, end)),
            );
        }
        if let Some(reference) = jinja::ref_at(&doc.text, offset) {
            let doc_defs = document_defs(doc);
            let index = self.index_for_path(&doc.path);
            let defs = lookup_all(index, &doc_defs, &reference.name);
            let markdown = if defs.is_empty() {
                format!("**`{}`**\n\n_Undefined variable_", reference.name)
            } else {
                let mut md = format!("**Variable `{}`**\n\n", reference.name);
                for def in defs.iter().take(10) {
                    md.push_str(&format!("- {}:{}\n", def.path, def.line + 1));
                }
                md
            };
            return Some(Hover::new(markdown).range(range_at_with(doc, &starts, reference.start, reference.end)));
        }
        let project = host::project_of(&doc.path);
        if let Some(project) = &project {
            let _ = self.ensure_cache_for_provider(project, false);
        }
        let task_context = is_task_context(&doc.path);
        let (enclosing_key, inside_module, in_data_mapping) = if !task_context {
            (None, false, false)
        } else {
            let builtins;
            let registry = match self.cache.as_ref() {
                Some(cache) => &cache.modules,
                None => {
                    builtins = modules::ModuleRegistry::new();
                    &builtins
                }
            };
            let installed = self.installed_modules.as_ref();
            module_scope_at(&doc.text, offset, |name| {
                registry.find(name).is_some()
                    || installed
                        .is_some_and(|installed| installed.contains(&name.to_ascii_lowercase()))
            })
        };
        let enclosing_doc = enclosing_key
            .as_ref()
            .and_then(|(key, _, _)| self.module_doc_for_key(key, project.as_ref(), true));
        let (module_candidate, param_candidate) = {
            let builtins;
            let registry = match self.cache.as_ref() {
                Some(cache) => &cache.modules,
                None => {
                    builtins = modules::ModuleRegistry::new();
                    &builtins
                }
            };
            let task_module_calls = if matches!(
                yaml_scan::file_kind(&doc.path),
                yaml_scan::FileKind::Playbook
            ) {
                let installed = self.installed_modules.as_ref();
                nav::module_call_keys_with(&doc.text, |name| {
                    registry.find(name).is_some()
                        || is_module_fqcn(name)
                        || installed
                            .is_some_and(|installed| installed.contains(&name.to_ascii_lowercase()))
                })
            } else {
                Vec::new()
            };
            let module_key = task_module_calls.iter().find(|key| {
                key.key.eq_ignore_ascii_case(&word) && key.key_start <= start && end <= key.key_end
            });
            let module_candidate = module_key.and_then(|_| {
                if let Some(module) = registry.find(&word) {
                    Some(module.fqcn.clone())
                } else if self
                    .installed_modules
                    .as_ref()
                    .is_some_and(|installed| installed.contains(&word.to_ascii_lowercase()))
                {
                    Some(word.clone())
                } else {
                    None
                }
            });
            let param_candidate = enclosing_doc.as_ref().and_then(|module| {
                let (_, _, module_line) = enclosing_key.as_ref()?;
                (is_key_range(&doc.text, start, end)
                    && module.param(&word).is_some()
                    && task_module_calls.iter().any(|key| key.line == *module_line))
                .then(|| module.fqcn.clone())
            });
            (module_candidate, param_candidate)
        };
        if let Some(candidate) = module_candidate
            && let Some(module) = self.resolve_module_doc(&candidate, project.as_ref(), true)
        {
            return Some(Hover::new(module.render()).range(range_at_with(doc, &starts, start, end)));
        }
        if let Some(candidate) = param_candidate
            && let Some(module) = self.resolve_module_doc(&candidate, project.as_ref(), true)
            && let Some(markdown) = module.render_param(&word)
        {
            return Some(Hover::new(markdown).range(range_at_with(doc, &starts, start, end)));
        }
        if !inside_module
            && !in_data_mapping
            && is_key_range(&doc.text, start, end)
            && matches!(
                yaml_scan::file_kind(&doc.path),
                yaml_scan::FileKind::Playbook | yaml_scan::FileKind::Other
            )
            && let Some(keyword) = keywords::find(&word)
        {
            return Some(Hover::new(keyword.render()).range(range_at_with(doc, &starts, start, end)));
        }
        let doc_defs = document_defs(doc);
        let index = self.index_for_path(&doc.path);
        let mut name = word.as_str();
        let mut defs = lookup_all(index, &doc_defs, name);
        let mut hover_start = start;
        let mut hover_end = end;
        let in_bare_expression = yaml_scan::jinja_expression_ranges(&doc.text)
            .iter()
            .any(|(range_start, range_end)| *range_start <= start && end <= *range_end);
        if defs.is_empty() && word.contains('.') && in_bare_expression {
            let base = word.split('.').next().unwrap_or(name);
            let base_defs = lookup_all(index, &doc_defs, base);
            if !base_defs.is_empty() {
                let bytes = doc.text.as_bytes();
                while hover_start < hover_end && !util::is_ident_start(bytes[hover_start]) {
                    hover_start += 1;
                }
                hover_end = hover_start;
                while hover_end < end && util::is_ident(bytes[hover_end]) {
                    hover_end += 1;
                }
                name = base;
                defs = base_defs;
            }
        }
        if !defs.is_empty() {
            let mut md = format!("**Variable `{name}`**\n\n");
            for def in defs.iter().take(10) {
                md.push_str(&format!(
                    "- `{}` at {}:{}\n",
                    def.source,
                    def.path,
                    def.line + 1
                ));
            }
            return Some(
                Hover::new(md).range(range_at_with(doc, &starts, hover_start, hover_end)),
            );
        }
        None
    }
}

impl SemanticTokens for AnsiblePlugin {
    fn semantic_tokens(&mut self, doc: &Document) -> Vec<SemanticToken> {
        if is_injected_document(doc) {
            return Vec::new();
        }
        // (start, end, kind, modifiers, priority): higher priority wins on a shared range.
        let starts = line_starts(&doc.text);
        let task_context = is_task_context(&doc.path);
        let mut raw: Vec<(usize, usize, TokenKind, Vec<TokenModifier>, u8)> = Vec::new();
        if is_vault_language(&doc.language) || vault::is_vault(&doc.text) {
            let mut offset = 0;
            for (i, line) in doc.text.split('\n').enumerate() {
                let start = offset;
                let end = offset + line.len();
                offset = end + 1;
                if i == 0 && line.trim_start().starts_with("$ANSIBLE_VAULT") {
                    raw.push((start, end, TokenKind::Keyword, vec![], 3));
                } else if !line.trim().is_empty() {
                    let lead = line.len() - line.trim_start().len();
                    raw.push((start + lead, end, TokenKind::Number, vec![], 1));
                }
            }
        } else {
            // Variables defined and referenced by the document.
            for def in document_defs(doc) {
                raw.push((
                    def.start,
                    def.end,
                    TokenKind::Variable,
                    vec![TokenModifier::Definition],
                    3,
                ));
            }
            for reference in document_refs(doc) {
                raw.push((
                    reference.start,
                    reference.end,
                    TokenKind::Variable,
                    vec![],
                    1,
                ));
            }
            let jinja_kind = |class: jinja::TokenClass| match class {
                jinja::TokenClass::Keyword => TokenKind::Keyword,
                jinja::TokenClass::Operator => TokenKind::Operator,
                jinja::TokenClass::String => TokenKind::String,
                jinja::TokenClass::Number => TokenKind::Number,
                jinja::TokenClass::Comment => TokenKind::Comment,
                jinja::TokenClass::Filter => TokenKind::Function,
            };
            let jinja_modifiers = |class: jinja::TokenClass| {
                if class == jinja::TokenClass::Filter {
                    vec![TokenModifier::Declaration]
                } else {
                    vec![]
                }
            };
            for span in jinja::spans(&doc.text) {
                for token in jinja::block_tokens(&doc.text, span) {
                    raw.push((
                        token.start,
                        token.end,
                        jinja_kind(token.class),
                        jinja_modifiers(token.class),
                        2,
                    ));
                }
            }
            for (start, end) in yaml_scan::jinja_expression_ranges(&doc.text) {
                for token in jinja::expression_tokens(&doc.text, start, end) {
                    raw.push((
                        token.start,
                        token.end,
                        jinja_kind(token.class),
                        jinja_modifiers(token.class),
                        2,
                    ));
                }
            }

            if let Some(project) = host::project_of(&doc.path) {
                let _ = self.ensure_cache_for_provider(&project, false);
            }
            let builtins;
            let registry = match self.cache.as_ref() {
                Some(cache) => &cache.modules,
                None => {
                    builtins = modules::ModuleRegistry::new();
                    &builtins
                }
            };
            // Task/play keywords, module names, their parameters, and keys of
            // variable-defining modules.
            let keys = yaml_scan::scan_keys(&doc.text);
            let mut stack: Vec<(usize, Option<&modules::ModuleDoc>, &str)> = Vec::new();
            for key in keys.iter().take(2000) {
                let indent = key_column(&starts, key);
                while stack
                    .last()
                    .is_some_and(|(parent_indent, _, _)| indent <= *parent_indent)
                {
                    stack.pop();
                }
                let enclosing = stack.last().and_then(|(_, module, _)| *module);
                let inside_module = stack.iter().any(|(_, module, _)| module.is_some());
                let in_data_mapping = stack
                    .iter()
                    .any(|(_, module, name)| module.is_none() && is_data_mapping_key(name));
                let mut module_here = None;
                if task_context {
                    if let Some(module) = enclosing {
                        if module.name == "set_fact" {
                            raw.push((
                                key.key_start,
                                key.key_end,
                                TokenKind::Variable,
                                vec![TokenModifier::Definition],
                                2,
                            ));
                        } else if module.param(&key.key).is_some() {
                            raw.push((
                                key.key_start,
                                key.key_end,
                                TokenKind::Property,
                                vec![],
                                1,
                            ));
                        }
                    } else if !inside_module
                        && !in_data_mapping
                        && let Some(module) = registry.find(&key.key)
                    {
                        // Module names are painted yellow by the syntax-decorations
                        // provider; a semantic Function token would override that
                        // with the theme's function-call colour.
                        module_here = Some(module);
                    } else if !inside_module
                        && !in_data_mapping
                        && keywords::find(&key.key).is_some()
                    {
                        raw.push((
                            key.key_start,
                            key.key_end,
                            TokenKind::Keyword,
                            vec![],
                            1,
                        ));
                    }
                }
                stack.push((indent, module_here, key.key.as_str()));
            }

            if doc.language.eq_ignore_ascii_case("ansible-inventory") {
                let mut offset = 0;
                for line in doc.text.split('\n') {
                    let start = offset;
                    offset += line.len() + 1;
                    let code = util::strip_ini_comment(line);
                    let trimmed = code.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let lead = code.len() - code.trim_start().len();
                    if trimmed.starts_with('[') && trimmed.ends_with(']') {
                        raw.push((
                            start + lead,
                            start + lead + trimmed.len(),
                            TokenKind::Namespace,
                            vec![],
                            2,
                        ));
                    } else if let Some(eq) = code.find('=') {
                        raw.push((start + lead, start + eq, TokenKind::Property, vec![], 1));
                    }
                }
            }
        }

        raw.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(b.4.cmp(&a.4)));
        let mut seen: HashSet<(usize, usize)> = HashSet::new();
        let mut kept: Vec<(usize, usize, TokenKind, Vec<TokenModifier>)> = Vec::new();
        for (start, end, kind, modifiers, _) in raw {
            if end <= start || !seen.insert((start, end)) {
                continue;
            }
            if kept.len() >= 4000 {
                break;
            }
            kept.push((start, end, kind, modifiers));
        }
        kept.sort_by_key(|(start, _, _, _)| *start);
        kept.into_iter()
            .map(|(start, end, kind, modifiers)| {
                let mut token = SemanticToken::new(range_at_with(doc, &starts, start, end), kind);
                for modifier in modifiers {
                    token = token.modifier(modifier);
                }
                token
            })
            .collect()
    }
}

impl SearchProvider for AnsiblePlugin {
    fn search(
        &mut self,
        category: &str,
        query: &str,
        limit: u32,
        ctx: &Invocation,
    ) -> Result<SearchPage, Error> {
        let query = query.trim().to_ascii_lowercase();
        let mut items = Vec::new();
        match category {
            "ansible-modules" => {
                if let Some(project) = ctx.project() {
                    let _ = self.ensure_cache_for_provider(&project, false);
                }
                let builtins;
                let registry = match self.cache.as_ref() {
                    Some(cache) => &cache.modules,
                    None => {
                        builtins = modules::ModuleRegistry::new();
                        &builtins
                    }
                };
                for module in registry.all() {
                    if !query.is_empty()
                        && !module.name.to_ascii_lowercase().contains(&query)
                        && !module.fqcn.to_ascii_lowercase().contains(&query)
                        && !module.summary.to_ascii_lowercase().contains(&query)
                    {
                        continue;
                    }
                    items.push(SearchItem {
                        id: format!("module:{}", module.fqcn),
                        title: module.fqcn.clone(),
                        description: Some(module.summary.clone()),
                        target: SearchTarget::Command {
                            id: "ansible.module-doc".into(),
                            arg: Some(module.fqcn.clone()),
                        },
                    });
                }
            }
            "ansible-variables" => {
                if let Some(project) = ctx.project()
                    && self.ensure_cache_for_provider(&project, false).is_ok()
                    && let Some(cache) = &self.cache
                {
                    for name in cache.index.names() {
                        if !query.is_empty() && !name.to_ascii_lowercase().contains(&query) {
                            continue;
                        }
                        if let Some(def) = cache.index.lookup(name).first() {
                            items.push(SearchItem {
                                id: format!("variable:{name}"),
                                title: name.clone(),
                                description: Some(vars::describe(def, &cache.root)),
                                target: SearchTarget::Location(vars::location_for(def)),
                            });
                        }
                    }
                    items.sort_by(|a, b| a.title.cmp(&b.title));
                }
            }
            "ansible-commands" => {
                for (id, title) in COMMANDS {
                    if !query.is_empty()
                        && !title.to_ascii_lowercase().contains(&query)
                        && !id.to_ascii_lowercase().contains(&query)
                    {
                        continue;
                    }
                    items.push(SearchItem {
                        id: format!("command:{id}"),
                        title: (*title).to_string(),
                        description: Some((*id).to_string()),
                        target: SearchTarget::Command {
                            id: (*id).to_string(),
                            arg: None,
                        },
                    });
                }
            }
            "ansible-roles" => {
                if let Some(project) = ctx.project()
                    && self.ensure_cache_for_provider(&project, false).is_ok()
                    && let Some(cache) = &self.cache
                {
                    for role in &cache.structure.roles {
                        if !query.is_empty() && !role.name.to_ascii_lowercase().contains(&query) {
                            continue;
                        }
                        let path = role
                            .tasks
                            .first()
                            .or(role.defaults.first())
                            .cloned()
                            .unwrap_or_else(|| format!("{}/tasks/main.yml", role.path));
                        items.push(SearchItem {
                            id: format!("role:{}", role.name),
                            title: role.name.clone(),
                            description: Some(util::display_path(&cache.root, &path)),
                            target: SearchTarget::Location(Location {
                                path,
                                range: default_range(),
                            }),
                        });
                    }
                }
            }
            _ => return Ok(SearchPage::default()),
        }
        let has_more = items.len() > limit as usize;
        items.truncate(limit as usize);
        Ok(SearchPage { items, has_more })
    }
}

impl openidea_plugin::execution::RunAnything for AnsiblePlugin {
    fn suggest(
        &mut self,
        _project: &str,
        prefix: &str,
        text: &str,
    ) -> Vec<openidea_plugin::execution::RunAnythingItem> {
        let tail = if let Some(rest) = text.strip_prefix(prefix) {
            rest.trim_start().to_ascii_lowercase()
        } else if prefix.starts_with(text) {
            String::new()
        } else {
            return Vec::new();
        };
        let options = [
            ("lint", "Run ansible-lint"),
            ("structure", "Show the Ansible project structure"),
            (
                "vault encrypt",
                "Encrypt the current file with Ansible Vault",
            ),
            ("vault decrypt", "Decrypt the current Ansible Vault file"),
            ("vault edit", "Edit an Ansible Vault file"),
            ("vault view", "View decrypted vault contents"),
            ("doc", "Show module documentation"),
            ("refresh", "Rebuild the variable index"),
            ("inventory", "Show the inventory graph"),
        ];
        options
            .iter()
            .filter(|(command, _)| command.starts_with(&tail))
            .map(|(command, detail)| {
                let line = if *command == "doc" {
                    format!("ansible {command} ")
                } else {
                    format!("ansible {command}")
                };
                openidea_plugin::execution::RunAnythingItem {
                    label: format!("ansible {command}"),
                    detail: Some((*detail).to_string()),
                    line: Some(line),
                }
            })
            .collect()
    }

    fn run(&mut self, project: &str, prefix: &str, line: &str) -> bool {
        let rest = line.strip_prefix(prefix).unwrap_or(line).trim();
        let Some(project) = host::invoking_project().or_else(|| host::project_of(project)) else {
            return false;
        };
        let active_path = || -> Option<String> {
            let editors = host::open_editors().ok()?;
            editors
                .iter()
                .find(|e| e.active)
                .or_else(|| editors.first())
                .map(|e| e.path.clone())
        };
        let result: Result<(), Error> = match rest {
            "lint" => self.lint_project(&project, None).map(|_| ()),
            "structure" => self.ensure_cache(&project, true).and_then(|_| {
                let tree = self
                    .cache
                    .as_ref()
                    .map(|c| c.structure.tree())
                    .unwrap_or_default();
                let _ = host::output_clear("Ansible Structure");
                let _ = host::output_append("Ansible Structure", &tree);
                let _ = host::output_reveal("Ansible Structure");
                Ok(())
            }),
            "refresh" => {
                self.clear_installed_modules();
                self.doc_cache.clear();
                self.load_installed_modules(&project);
                let result = self.ensure_cache(&project, true);
                if result.is_ok() {
                    self.preload_module_docs(std::slice::from_ref(&project));
                }
                result
            }
            "inventory" => Self::inventory_graph(&project).map(|graph| {
                let _ = host::output_clear("Ansible Inventory");
                let _ = host::output_append("Ansible Inventory", &graph);
                let _ = host::output_reveal("Ansible Inventory");
            }),
            rest if rest == "doc" || rest.starts_with("doc ") => {
                let name = rest.strip_prefix("doc").unwrap_or("").trim();
                if name.is_empty() {
                    return false;
                }
                self.ensure_cache(&project, false)
                    .and_then(|_| self.module_doc_text(name, Some(&project)))
                    .map(|text| {
                        let _ = host::output_clear("Ansible Modules");
                        let _ = host::output_append("Ansible Modules", &text);
                        let _ = host::output_reveal("Ansible Modules");
                    })
            }
            rest if rest.starts_with("vault ") => {
                let action = match rest.strip_prefix("vault").unwrap_or("").trim() {
                    "encrypt" => VaultAction::Encrypt,
                    "decrypt" => VaultAction::Decrypt,
                    "edit" => VaultAction::Edit,
                    "view" => VaultAction::View,
                    _ => return false,
                };
                let Some(path) = active_path() else {
                    return true;
                };
                self.pending_vault = Some(PendingVault { action, path });
                host::reveal_view("vault-password").map(|_| ())
            }
            _ => return false,
        };
        if let Err(error) = result {
            let _ = host::notify(
                openidea_plugin::NotificationLevel::Error,
                "Ansible",
                &error.to_string(),
            );
        }
        true
    }
}

impl SyntaxDecorations for AnsiblePlugin {
    fn syntax_decorations(&mut self, request: &SyntaxDecorationRequest) -> Vec<SyntaxMark> {
        let doc = &request.document;
        if is_injected_path_language(&doc.path, &doc.language) {
            return Vec::new();
        }
        if is_vault_language(&doc.language) || !relevant_language(&doc.language) {
            clear_missing_module_decorations(&doc.path);
            return Vec::new();
        }
        let Some(project) = host::project_of(&doc.path) else {
            clear_missing_module_decorations(&doc.path);
            return Vec::new();
        };
        let text = host::open_editors()
            .ok()
            .and_then(|editors| {
                editors
                    .iter()
                    .any(|editor| editor.path == doc.path)
                    .then(|| project.document(&doc.path).ok().map(|document| document.text))
                    .flatten()
            })
            .or_else(|| project.read_file(&doc.path).ok());
        let Some(text) = text else {
            clear_missing_module_decorations(&doc.path);
            return Vec::new();
        };
        if vault::is_vault(&text) {
            clear_missing_module_decorations(&doc.path);
            return Vec::new();
        }
        let _ = self.ensure_cache_for_provider(&project, false);
        let builtins;
        let registry = match self.cache.as_ref() {
            Some(cache) => &cache.modules,
            None => {
                builtins = modules::ModuleRegistry::new();
                &builtins
            }
        };
        let starts = line_starts(&text);
        let task_context = is_task_context(&doc.path);
        let keys = yaml_scan::scan_keys(&text);
        let mut stack: Vec<(usize, bool, &str)> = Vec::new();
        let mut marks = Vec::new();
        let mut missing: Vec<openidea_plugin::StyledDecoration> = Vec::new();
        for key in keys.iter().take(2000) {
            let indent = key_column(&starts, key);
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
            let fqcn = task_context && is_module_fqcn(&key.key);
            let installed_unknown =
                self.installed_modules.is_none() && self.installed_modules_attempted;
            let known_module = task_context
                && (self.module_known(&key.key, registry)
                    || (fqcn && installed_unknown));
            let is_module = !inside_module && !in_data_mapping && (known_module || fqcn);
            if is_module {
                let (dark, light) = if known_module {
                    (MODULE_YELLOW_DARK, MODULE_YELLOW_LIGHT)
                } else {
                    (MODULE_MISSING_DARK, MODULE_MISSING_LIGHT)
                };
                let module_range = util::range(&text, &starts, key.key_start, key.key_end);
                marks.push(SyntaxMark::colored(module_range, dark, light));
                if let Some(colon) = key_colon_offset(&text, key) {
                    marks.push(SyntaxMark::colored(
                        util::range(&text, &starts, colon, colon + 1),
                        dark,
                        light,
                    ));
                }
                if !known_module {
                    missing.push(openidea_plugin::StyledDecoration {
                        range: module_range,
                        style: "error".into(),
                        hover: Some(format!(
                            "Unknown Ansible module `{}`. Install the collection or check the module name.",
                            key.key
                        )),
                        after: None,
                        markdown_hover: None,
                        colors: None,
                    });
                }
                if marks.len() >= 2000 {
                    break;
                }
            }
            stack.push((indent, is_module, key.key.as_str()));
        }
        let jinja_color = |class: jinja::TokenClass| match class {
            jinja::TokenClass::Keyword => JINJA_KEYWORD,
            jinja::TokenClass::Operator => JINJA_OPERATOR,
            jinja::TokenClass::String => JINJA_STRING,
            jinja::TokenClass::Number => JINJA_NUMBER,
            jinja::TokenClass::Comment => JINJA_COMMENT,
            jinja::TokenClass::Filter => JINJA_FILTER,
        };
        let mut jinja_marks = |start: usize, end: usize, color: (&str, &str)| {
            if marks.len() < 4000 {
                marks.push(SyntaxMark::colored(
                    util::range(&text, &starts, start, end),
                    color.0,
                    color.1,
                ));
            }
        };
        for span in jinja::spans(&text) {
            for token in jinja::block_tokens(&text, span) {
                jinja_marks(token.start, token.end, jinja_color(token.class));
            }
        }
        for (start, end) in yaml_scan::jinja_expression_ranges(&text) {
            for token in jinja::expression_tokens(&text, start, end) {
                jinja_marks(token.start, token.end, jinja_color(token.class));
            }
        }
        for reference in yaml_scan::references(&text) {
            jinja_marks(reference.start, reference.end, JINJA_VARIABLE);
        }
        for def in jinja::analyze(&text).defs {
            jinja_marks(def.start, def.end, JINJA_VARIABLE);
        }
        let _ = host::set_styled_decorations(&doc.path, "ansible-missing-modules", &missing);
        marks
    }
}

impl SyntaxProvider for AnsiblePlugin {
    fn highlights(&mut self, language: &str, text: &str) -> Vec<Token> {
        match language {
            "ansible-vault" => vault_highlights(text),
            "ansible-inventory" => inventory_highlights(text),
            _ => Vec::new(),
        }
    }

    fn outline(&mut self, language: &str, text: &str) -> Vec<Symbol> {
        let mut out = Vec::new();
        if language == "ansible-inventory" {
            let mut offset = 0;
            for line in text.split('\n') {
                let start = offset;
                let end = offset + line.len();
                offset = end + 1;
                let trimmed = util::strip_ini_comment(line).trim();
                if trimmed.starts_with('[') && trimmed.ends_with(']') {
                    out.push(Symbol {
                        name: trimmed[1..trimmed.len() - 1].to_string(),
                        detail: Some("group".into()),
                        kind: SymbolKind::Namespace,
                        range: start..end,
                        name_range: start..end,
                        parent: None,
                    });
                }
            }
        }
        out
    }

    fn folding(&mut self, _language: &str, text: &str) -> Vec<Fold> {
        yaml_folds(text)
            .into_iter()
            .map(|f| Fold {
                start_line: f.start_line,
                end_line: f.end_line,
                kind: FoldKind::Region,
            })
            .collect()
    }
}

register_plugin!(
    AnsiblePlugin,
    providers,
    language_features,
    indexing,
    injections,
    diagnostics,
    hover,
    semantic_tokens,
    search,
    run_anything,
    syntax,
    syntax_decorations,
    views
);

#[cfg(test)]
mod tests {
    use super::*;
    use openidea_plugin::mock::MockHost;

    fn editor(text: &str) -> Document {
        Document {
            path: "/p/site.yml".into(),
            language: "yaml".into(),
            version: 1,
            text: text.into(),
        }
    }

    fn position_of(text: &str, needle: &str) -> Position {
        let offset = text.find(needle).expect("needle in text") + needle.len() / 2;
        let starts = line_starts(text);
        let line = util::line_of(&starts, offset);
        Position::new(line as u32, (offset - starts[line]) as u32)
    }

    #[test]
    fn definitions_are_found_across_group_vars() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.add_file("/p/group_vars/all.yml", "web_port: 80\n");
        mock.open_editor(
            "/p/site.yml",
            "yaml",
            "- debug:\n    msg: \"{{ web_port }}\"\n",
            &[],
        );
        let mut plugin = AnsiblePlugin::default();
        let doc = editor("- debug:\n    msg: \"{{ web_port }}\"\n");
        let locations = Providers::definition(&mut plugin, &doc, Position::new(1, 16));
        assert_eq!(locations.len(), 1);
        assert_eq!(locations[0].path, "/p/group_vars/all.yml");
        assert_eq!(locations[0].range.start.line, 0);
    }

    #[test]
    fn diagnostics_flag_only_undefined_variables() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.add_file("/p/group_vars/all.yml", "known: 1\n");
        mock.open_editor(
            "/p/site.yml",
            "yaml",
            "- debug:\n    msg: \"{{ known }} {{ missing }}\"\n",
            &[],
        );
        let mut plugin = AnsiblePlugin::default();
        mock.refresh_diagnostics(&mut plugin);
        let diagnostics = mock.provider_diagnostics();
        let messages: Vec<_> = diagnostics["/p/site.yml"]
            .iter()
            .map(|d| d.message.as_str())
            .collect();
        assert_eq!(messages, vec!["Undefined variable `missing`"]);
    }

    #[test]
    fn jinja_blocks_are_injected_into_yaml() {
        let mut plugin = AnsiblePlugin::default();
        let doc = editor("- debug:\n    msg: \"{{ x }}\"\n");
        let injections = Injections::injections(&mut plugin, &doc);
        assert_eq!(injections.len(), 1);
        assert_eq!(injections[0].language, "jinja");
    }

    #[test]
    fn semantic_tokens_highlight_jinja_inside_yaml_strings() {
        let _mock = MockHost::install();
        let mut plugin = AnsiblePlugin::default();
        let doc = editor("- copy:\n    src: \"{{ myvar }}\"\n");
        let tokens = SemanticTokens::semantic_tokens(&mut plugin, &doc);
        let starts = line_starts(&doc.text);
        let kind_of = |needle: &str| {
            tokens.iter().find_map(|t| {
                let start = util::offset(&doc.text, &starts, t.range.start);
                let end = util::offset(&doc.text, &starts, t.range.end);
                (&doc.text[start..end] == needle).then_some(t.kind)
            })
        };
        assert_eq!(kind_of("{{"), Some(TokenKind::Operator));
        assert_eq!(kind_of("myvar"), Some(TokenKind::Variable));
        assert_eq!(kind_of("}}"), Some(TokenKind::Operator));
    }

    #[test]
    fn inventory_semantic_tokens_skip_comments() {
        let _mock = MockHost::install();
        let mut plugin = AnsiblePlugin::default();
        let doc = Document {
            path: "/p/hosts".into(),
            language: "ansible-inventory".into(),
            version: 1,
            text: "# foo=bar\n; baz=qux\nhost1 var=1\n".into(),
        };
        let tokens = SemanticTokens::semantic_tokens(&mut plugin, &doc);
        let starts = line_starts(&doc.text);
        let texts: Vec<_> = tokens
            .iter()
            .map(|token| {
                let start = util::offset(&doc.text, &starts, token.range.start);
                let end = util::offset(&doc.text, &starts, token.range.end);
                &doc.text[start..end]
            })
            .collect();
        assert!(!texts.iter().any(|text| text.contains('#') || text.contains(';')));
        assert!(texts.iter().any(|text| *text == "host1 var"));
    }

    #[test]
    fn hover_documents_jinja_filters_tests_and_functions() {
        let _mock = MockHost::install();
        let mut plugin = AnsiblePlugin::default();
        let text = "- debug:\n    msg: \"{{ items | trim }}\"\n  when: items is defined and range(3) | length > 0\n";
        let doc = editor(text);
        let trim = HoverProvider::hover(&mut plugin, &doc, position_of(text, "trim")).unwrap();
        assert!(
            trim.markdown
                .contains("Strip leading and trailing characters")
        );
        let defined =
            HoverProvider::hover(&mut plugin, &doc, position_of(text, "defined")).unwrap();
        assert!(
            defined
                .markdown
                .contains("Return true if the variable is defined")
        );
        let range = HoverProvider::hover(&mut plugin, &doc, position_of(text, "range")).unwrap();
        assert!(range.markdown.contains("range(stop)"));
        let length = HoverProvider::hover(&mut plugin, &doc, position_of(text, "length")).unwrap();
        assert!(length.markdown.contains("number of items"));
    }

    #[test]
    fn open_path_rejects_paths_outside_the_project() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        mock.add_file("/p/ok.yml", "x: 1\n");
        let mut plugin = AnsiblePlugin::default();
        let ctx = mock.invocation();
        assert!(plugin.run_command("ansible.open-path", &ctx, Some("/etc/passwd")).is_err());
        assert!(plugin.run_command("ansible.open-path", &ctx, Some("../outside")).is_err());
        assert!(plugin.run_command("ansible.open-path", &ctx, Some(r"C:\p\ok.yml")).is_err());
        assert!(plugin.run_command("ansible.open-path", &ctx, Some("/p/ok.yml")).is_ok());
    }

    #[test]
    fn open_path_compares_windows_project_paths_case_insensitively() {
        let mock = MockHost::install();
        mock.add_project(r"C:\Project");
        mock.set_project_root(Some(r"C:\Project"));
        mock.add_file(r"C:\Project\ok.yml", "x: 1\n");
        let mut plugin = AnsiblePlugin::default();
        let ctx = mock.invocation();
        assert!(
            plugin
                .run_command("ansible.open-path", &ctx, Some(r"c:\project\ok.yml"))
                .is_ok()
        );
        assert!(
            plugin
                .run_command("ansible.open-path", &ctx, Some(r"c:\project\..\outside.yml"))
                .is_err()
        );
    }

    #[test]
    fn module_docs_url_rejects_invalid_registry_fqcns() {
        let mut registry = modules::ModuleRegistry::new();
        registry.add(modules::ModuleDoc {
            name: "evil".into(),
            fqcn: "acme.tools.foo/../../evil".into(),
            ..Default::default()
        });
        assert!(plugin_docs_url("evil", "module", &registry).is_none());
        assert!(
            plugin_docs_url("ansible.builtin.copy", "module", &registry)
                .unwrap()
                .starts_with("https://docs.ansible.com/")
        );
    }

    #[test]
    fn process_arguments_reject_option_injection() {
        assert!(!valid_module_name("--list"));
        assert!(!valid_module_name("foo/bar"));
        assert!(valid_module_name("copy"));
        assert!(valid_module_name("ansible.builtin.copy"));
        assert_eq!(safe_path_arg("-task.yml".into()), "./-task.yml");
        assert_eq!(safe_path_arg("task.yml".into()), "task.yml");
    }

    #[test]
    fn enclosing_module_ignores_data_mapping_keys() {
        let registry = modules::ModuleRegistry::new();
        let is_module = |name: &str| registry.find(name).is_some();
        let text = "vars:\n  user:\n    name: bob\n    \n";
        let offset = text.find("    name").unwrap();
        assert!(enclosing_module_key(text, offset, is_module).is_none());
        let task = "- copy:\n    dest: /tmp/x\n    \n";
        let offset = task.find("    dest").unwrap();
        assert_eq!(
            enclosing_module_key(task, offset, is_module)
                .map(|(module, _, _)| module),
            Some("copy".to_string())
        );
    }

    #[test]
    fn enclosing_module_ignores_module_named_parameters() {
        let registry = modules::ModuleRegistry::new();
        let is_module = |name: &str| registry.find(name).is_some();
        let text = "- copy:\n    dest: /tmp/x\n    group: wheel\n    mode: 0644\n";
        let offset = text.find("    mode").unwrap();
        assert_eq!(
            enclosing_module_key(text, offset, is_module).map(|(module, _, _)| module),
            Some("copy".to_string())
        );
    }

    #[test]
    fn installed_collection_modules_support_parameter_completion() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let mock = MockHost::install().with_capabilities(&[
            "project.read",
            "editor.read",
            "process:ansible-doc",
        ]);
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        mock.add_file("/p/site.yml", "- community.general.ufw:\n    \n");
        let process_calls = std::sync::Arc::new(AtomicUsize::new(0));
        let process_calls_clone = process_calls.clone();
        mock.on_process("ansible-doc", move |_, args| {
            process_calls_clone.fetch_add(1, Ordering::SeqCst);
            let stdout = if args.iter().any(|arg| *arg == "--list") {
                r#"{"community.general.ufw":{}}"#
            } else {
                r#"{"community.general.ufw":{"doc":{"module":"community.general.ufw","short_description":"Manage firewall","options":{"state":{"description":"State.","choices":["enabled","disabled"],"type":"str"}}}}}"#
            };
            Ok(openidea_plugin::ProcessOutput {
                status: Some(0),
                stdout: stdout.into(),
                stderr: String::new(),
            })
        });
        let mut plugin = AnsiblePlugin::default();
        plugin.activate(&Context::default()).unwrap();
        let text = "- community.general.ufw:\n    state: enabled\n";
        let doc = Document {
            path: "/p/site.yml".into(),
            language: "yaml".into(),
            version: 1,
            text: text.into(),
        };
        assert_eq!(process_calls.load(Ordering::SeqCst), 2);
        let items = Providers::completion(&mut plugin, &doc, Position::new(1, 4), None);
        assert_eq!(process_calls.load(Ordering::SeqCst), 2);
        assert!(items.iter().any(|item| item.label == "state"));
        let hover = HoverProvider::hover(&mut plugin, &doc, position_of(text, "state")).unwrap();
        assert!(hover.markdown.contains("community.general.ufw.state"));
        assert_eq!(process_calls.load(Ordering::SeqCst), 2);
        let items = Providers::completion(&mut plugin, &doc, Position::new(1, 4), None);
        assert!(items.iter().any(|item| item.label == "state"));
        assert_eq!(process_calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn module_parameter_diagnostics_flag_aliases_and_unknown_params() {
        let mock = MockHost::install().with_capabilities(&[
            "project.read",
            "editor.read",
            "process:ansible-doc",
        ]);
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        let text = "- community.general.ufw:\n    rule: allow\n    src: \"10.0.0.0/8\"\n    bogus: true\n";
        mock.add_file("/p/site.yml", text);
        mock.on_process("ansible-doc", |args, _| {
            let stdout = if args.iter().any(|arg| *arg == "--list") {
                r#"{"community.general.ufw":{}}"#
            } else {
                r#"{"community.general.ufw":{"doc":{"module":"community.general.ufw","short_description":"Manage firewall","options":{"rule":{"description":"Rule.","type":"str"},"from_ip":{"description":"Source.","type":"str","aliases":["from","src"]}}}}}"#
            };
            Ok(openidea_plugin::ProcessOutput {
                status: Some(0),
                stdout: stdout.into(),
                stderr: String::new(),
            })
        });
        let mut plugin = AnsiblePlugin::default();
        plugin.activate(&Context::default()).unwrap();
        let doc = Document {
            path: "/p/site.yml".into(),
            language: "yaml".into(),
            version: 1,
            text: text.into(),
        };
        let diagnostics = DiagnosticsProvider::diagnostics(&mut plugin, &doc);
        assert!(diagnostics.iter().any(|diagnostic| {
            diagnostic.code.as_deref() == Some("module-parameter-alias")
                && diagnostic.message.contains("src")
                && diagnostic.message.contains("from_ip")
        }));
        assert!(diagnostics.iter().any(|diagnostic| {
            diagnostic.code.as_deref() == Some("unknown-module-parameter")
                && diagnostic.message.contains("bogus")
        }));
    }

    #[test]
    fn hover_ignores_injected_virtual_documents() {
        let _mock = MockHost::install();
        let mut plugin = AnsiblePlugin::default();
        let text = "- debug:\n    msg: \"{{ items | trim }}\"\n";
        let injected_jinja = Document {
            path: "/p/site.yml".into(),
            language: "jinja".into(),
            version: 1,
            text: text.into(),
        };
        assert!(
            HoverProvider::hover(
                &mut plugin,
                &injected_jinja,
                position_of(text, "trim")
            )
            .is_none()
        );
        assert!(
            DiagnosticsProvider::diagnostics(&mut plugin, &injected_jinja).is_empty()
        );
        assert!(
            LanguageFeatures::document_links(&mut plugin, &injected_jinja).is_empty()
        );
        assert!(
            Providers::completion(&mut plugin, &injected_jinja, position_of(text, "trim"), None)
                .is_empty()
        );
        let extensionless_text = "{{ items | trim }}\n";
        let extensionless = Document {
            path: "/p/templates/nginx.conf".into(),
            language: "jinja".into(),
            version: 1,
            text: extensionless_text.into(),
        };
        assert!(
            HoverProvider::hover(
                &mut plugin,
                &extensionless,
                position_of(extensionless_text, "trim")
            )
            .is_some()
        );
        let template_text = "{{ items | trim }}\n";
        let template = Document {
            path: "/p/templates/site.yml.j2".into(),
            language: "jinja".into(),
            version: 1,
            text: template_text.into(),
        };
        let hover = HoverProvider::hover(
            &mut plugin,
            &template,
            position_of(template_text, "trim"),
        )
        .unwrap();
        assert!(hover.markdown.contains("Strip leading and trailing characters"));
        let injected_yaml = Document {
            path: "/p/templates/site.yml.j2".into(),
            language: "yaml".into(),
            version: 1,
            text: "name: demo\n          \n".into(),
        };
        assert!(
            HoverProvider::hover(&mut plugin, &injected_yaml, Position::new(0, 3)).is_none()
        );
    }

    #[test]
    fn syntax_decorations_ignore_injected_virtual_documents() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        mock.add_file("/p/templates/site.yml.j2", "- copy:\n    dest: /tmp/x\n");
        let mut plugin = AnsiblePlugin::default();
        let request = |language: &str| SyntaxDecorationRequest {
            document: openidea_plugin::syntax_decorations::SyntaxDocument {
                path: "/p/templates/site.yml.j2".into(),
                language: language.into(),
                version: 1,
            },
            ranges: Vec::new(),
            nodes: Vec::new(),
        };
        assert!(
            SyntaxDecorations::syntax_decorations(&mut plugin, &request("yaml")).is_empty()
        );
        assert!(
            !SyntaxDecorations::syntax_decorations(&mut plugin, &request("jinja")).is_empty()
        );
    }

    #[test]
    fn vault_files_clear_stale_missing_module_decorations() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        mock.add_file("/p/site.yml", "- alpha.bravo.charlie:\n");
        let mut plugin = AnsiblePlugin::default();
        let request = SyntaxDecorationRequest {
            document: openidea_plugin::syntax_decorations::SyntaxDocument {
                path: "/p/site.yml".into(),
                language: "yaml".into(),
                version: 1,
            },
            ranges: Vec::new(),
            nodes: Vec::new(),
        };
        assert!(!SyntaxDecorations::syntax_decorations(&mut plugin, &request).is_empty());
        let key = (
            "ansible-missing-modules".to_string(),
            "/p/site.yml".to_string(),
        );
        assert!(
            mock.styled_decorations()
                .get(&key)
                .is_some_and(|items| !items.is_empty())
        );
        mock.add_file(
            "/p/site.yml",
            "$ANSIBLE_VAULT;1.1;AES256\n00\n",
        );
        assert!(SyntaxDecorations::syntax_decorations(&mut plugin, &request).is_empty());
        assert!(
            mock.styled_decorations()
                .get(&key)
                .is_none_or(|items| items.is_empty())
        );
    }

    #[test]
    fn hover_reports_unknown_jinja_callables() {
        let _mock = MockHost::install();
        let mut plugin = AnsiblePlugin::default();
        let filter_text = "- debug:\n    msg: \"{{ value ~ 'lol' | strip }}\"\n";
        let filter = HoverProvider::hover(
            &mut plugin,
            &editor(filter_text),
            position_of(filter_text, "strip"),
        )
        .unwrap();
        assert!(filter.markdown.contains("Unknown Jinja filter `strip`"));
        assert!(filter.markdown.contains("trim"));
        let test_text = "- debug:\n    msg: \"{{ value is bogus }}\"\n";
        let test = HoverProvider::hover(
            &mut plugin,
            &editor(test_text),
            position_of(test_text, "bogus"),
        )
        .unwrap();
        assert!(test.markdown.contains("Unknown Jinja test `bogus`"));
        let function_text = "- debug:\n    msg: \"{{ bogus_func(1) }}\"\n";
        let function = HoverProvider::hover(
            &mut plugin,
            &editor(function_text),
            position_of(function_text, "bogus_func"),
        )
        .unwrap();
        assert!(
            function
                .markdown
                .contains("Unknown Jinja function `bogus_func`")
        );
    }

    #[test]
    fn unicode_jinja_operators_do_not_panic() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        let text = "- debug:\n    msg: \"{{ myvar ≤ 'lol' | strip }}\"\n  when: myvar ≤ 3\n";
        mock.add_file("/p/site.yml", text);
        let mut plugin = AnsiblePlugin::default();
        let doc = editor(text);
        let _ = SemanticTokens::semantic_tokens(&mut plugin, &doc);
        let request = SyntaxDecorationRequest {
            document: openidea_plugin::syntax_decorations::SyntaxDocument {
                path: "/p/site.yml".into(),
                language: "yaml".into(),
                version: 1,
            },
            ranges: Vec::new(),
            nodes: Vec::new(),
        };
        let _ = SyntaxDecorations::syntax_decorations(&mut plugin, &request);
    }

    #[test]
    fn jinja_highlighting_covers_expressions_and_bare_when_conditions() {
        let _mock = MockHost::install();
        let mut plugin = AnsiblePlugin::default();
        let doc = editor(
            "- debug:\n    msg: \"{{ foo | default('x') }}\"\n  when: foo is defined and bar > 2\n",
        );
        let injections = Injections::injections(&mut plugin, &doc);
        assert_eq!(injections.len(), 2);
        assert!(injections.iter().all(|i| i.language == "jinja"));
        assert!(injections.iter().any(|i| i.range.start.line == 2));
        let tokens = SemanticTokens::semantic_tokens(&mut plugin, &doc);
        let starts = line_starts(&doc.text);
        let kind_of = |needle: &str| {
            tokens.iter().find_map(|t| {
                let start = util::offset(&doc.text, &starts, t.range.start);
                let end = util::offset(&doc.text, &starts, t.range.end);
                (&doc.text[start..end] == needle).then_some(t.kind)
            })
        };
        assert_eq!(kind_of("default"), Some(TokenKind::Function));
        assert_eq!(kind_of("'x'"), Some(TokenKind::String));
        assert_eq!(kind_of("is"), Some(TokenKind::Keyword));
        assert_eq!(kind_of("defined"), Some(TokenKind::Function));
        assert_eq!(kind_of("and"), Some(TokenKind::Keyword));
        assert_eq!(kind_of("2"), Some(TokenKind::Number));
    }

    #[test]
    fn jinja_templates_inject_the_underlying_language() {
        let mut plugin = AnsiblePlugin::default();
        let doc = Document {
            path: "/p/templates/site.yml.j2".into(),
            language: "jinja".into(),
            version: 1,
            text: "name: demo\n{{ x }}\n".into(),
        };
        let injections = Injections::injections(&mut plugin, &doc);
        assert!(injections.iter().any(|i| i.language == "yaml"));

        let doc = Document {
            path: "/p/templates/etc_systemd_system_app.service.j2".into(),
            language: "jinja".into(),
            version: 1,
            text: "[Unit]\nDescription=App {{ version }}\nDocumentation=https://example.test/\nAfter=network.target\n".into(),
        };
        let injections = Injections::injections(&mut plugin, &doc);
        assert!(injections.iter().all(|i| i.language == "ini"));
        assert!(!injections.is_empty());

        let doc = Document {
            path: "/p/templates/unknown.j2".into(),
            language: "jinja".into(),
            version: 1,
            text: "[Unit]\nDescription=App {{ version }}\nDocumentation=https://example.test/\n".into(),
        };
        assert!(Injections::injections(&mut plugin, &doc).is_empty());

        let doc = Document {
            path: "/p/templates/etc_apt_sources-list.d_docker.sources.j2".into(),
            language: "jinja".into(),
            version: 1,
            text: "Types: deb\nURIs: {{ docker_repo_url }}\nSuites: stable\n".into(),
        };
        let injections = Injections::injections(&mut plugin, &doc);
        assert!(injections.iter().all(|i| i.language == "properties"));
        assert!(!injections.is_empty());
    }

    #[test]
    fn module_hover_renders_parameters() {
        let _mock = MockHost::install();
        let mut plugin = AnsiblePlugin::default();
        let doc = editor("- copy:\n    dest: /tmp/x\n");
        let hover = HoverProvider::hover(&mut plugin, &doc, Position::new(0, 4)).unwrap();
        assert!(hover.markdown.contains("Copy files"));
    }

    #[test]
    fn hover_never_fetches_module_docs_for_yaml_values_or_comments() {
        let mock = MockHost::install().with_capabilities(&[
            "project.read",
            "editor.read",
            "net:docs.ansible.com",
        ]);
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        mock.on_fetch(|request| {
            Ok(openidea_plugin::HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: format!("<html><title>{} module</title></html>", request.url).into_bytes(),
            })
        });
        let mut plugin = AnsiblePlugin::default();
        let value = editor("db_password: \"alpha.bravo.charlie\"\n");
        let _ = HoverProvider::hover(&mut plugin, &value, Position::new(0, 16));
        let comment = editor("# alpha.bravo.charlie\n");
        let _ = HoverProvider::hover(&mut plugin, &comment, Position::new(0, 4));
        let nested = editor(
            "- copy:\n    content: \"alpha.bravo.charlie\"\n    # dest alpha.bravo.charlie\n",
        );
        let _ = HoverProvider::hover(&mut plugin, &nested, Position::new(1, 16));
        let _ = HoverProvider::hover(&mut plugin, &nested, Position::new(2, 7));
        let _ = HoverProvider::hover(&mut plugin, &nested, Position::new(2, 13));
        let known = editor("note: copy\n# copy\n");
        let _ = HoverProvider::hover(&mut plugin, &known, Position::new(0, 7));
        let _ = HoverProvider::hover(&mut plugin, &known, Position::new(1, 3));
        let unknown_task = editor("- alpha.bravo.charlie:\n    state: present\n");
        let _ = HoverProvider::hover(&mut plugin, &unknown_task, Position::new(0, 4));
        assert!(mock.requests().is_empty());
        assert!(mock.process_runs().is_empty());
    }

    #[test]
    fn confirmed_task_module_hover_fetches_current_online_docs() {
        let mock = MockHost::install().with_capabilities(&[
            "project.read",
            "editor.read",
            "net:docs.ansible.com",
        ]);
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        mock.on_fetch(|request| {
            assert_eq!(
                request.url,
                "https://docs.ansible.com/ansible/latest/collections/ansible/builtin/copy_module.html"
            );
            Ok(openidea_plugin::HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: r#"<html><head><title>ansible.builtin.copy module – Copy files to remote locations — Ansible Community Documentation</title></head><body><section id="synopsis"><p>Copies files.</p></section></body></html>"#
                    .as_bytes()
                    .to_vec(),
            })
        });
        let mut plugin = AnsiblePlugin::default();
        let doc = editor("- copy:\n    dest: /tmp/x\n");
        let hover = HoverProvider::hover(&mut plugin, &doc, Position::new(0, 4)).unwrap();
        assert!(hover.markdown.contains("Copy files to remote locations"));
        assert_eq!(mock.requests().len(), 1);
    }

    #[test]
    fn completion_offers_module_parameters() {
        let _mock = MockHost::install();
        let mut plugin = AnsiblePlugin::default();
        let doc = editor("- copy:\n    \n");
        let list = Providers::completion(&mut plugin, &doc, Position::new(1, 4), None);
        assert!(list.iter().any(|i| i.label == "dest"));
        assert!(
            !list
                .iter()
                .any(|i| i.label == "src" && i.insert_text.is_empty())
        );
    }

    #[test]
    fn completion_offers_keywords_modules_and_parameter_help() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.add_file(
            "/p/collections/ansible_collections/acme/tools/plugins/modules/widget.py",
            "DOCUMENTATION = r'''\nmodule: widget\nshort_description: Manage widgets\noptions:\n  state:\n    description: Desired state.\n    choices: [present, absent]\n    default: present\n    type: str\n'''\n",
        );
        let mut plugin = AnsiblePlugin::default();
        let doc = editor("- \n");
        let list = Providers::completion(&mut plugin, &doc, Position::new(0, 2), None);
        assert!(
            list.iter()
                .any(|i| i.label == "name" && i.kind == Some(CompletionKind::Keyword))
        );
        assert!(list.iter().any(|i| {
            i.label == "when"
                && i.documentation
                    .as_deref()
                    .is_some_and(|d| d.contains("Conditional expression"))
        }));
        assert!(
            list.iter()
                .any(|i| i.label == "copy" && i.kind == Some(CompletionKind::Module))
        );

        let params_doc = editor("- acme.tools.widget:\n    state: \n");
        let params = Providers::completion(&mut plugin, &params_doc, Position::new(1, 11), None);
        assert!(params.iter().any(|i| i.label == "present"));
        assert!(
            params
                .iter()
                .all(|i| i.kind == Some(CompletionKind::EnumMember))
        );
    }

    #[test]
    fn parameter_completion_ignores_previous_tasks_and_filters_prefix() {
        let _mock = MockHost::install();
        let mut plugin = AnsiblePlugin::default();
        let doc = editor("- copy:\n    dest: /tmp/a\n- copy:\n    de\n");
        let list = Providers::completion(&mut plugin, &doc, Position::new(3, 6), None);
        assert!(list.iter().any(|i| i.label == "dest"));
        assert!(list.iter().all(|i| i.label.starts_with("de")));
        assert!(list.iter().any(|i| {
            i.documentation
                .as_deref()
                .is_some_and(|d| d.contains("Required"))
        }));
    }

    #[test]
    fn keyword_hover_has_help_text() {
        let _mock = MockHost::install();
        let mut plugin = AnsiblePlugin::default();
        let doc = editor("- name: demo\n  when: true\n");
        let hover = HoverProvider::hover(&mut plugin, &doc, Position::new(1, 3)).unwrap();
        assert!(hover.markdown.contains("Conditional expression"));
        assert!(hover.markdown.contains("Ansible task/play keyword"));
    }

    #[test]
    fn hover_resolves_bare_dotted_references() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        mock.add_file("/p/group_vars/all.yml", "foo: 1\n");
        let mut plugin = AnsiblePlugin::default();
        let text = "when: foo.bar\n";
        let doc = editor(text);
        let hover = HoverProvider::hover(&mut plugin, &doc, position_of(text, "foo")).unwrap();
        assert!(hover.markdown.contains("Variable `foo`"));
        let range = hover.range.unwrap();
        assert_eq!(range.start.character, 6);
        assert_eq!(range.end.character, 9);
    }

    #[test]
    fn syntax_decorations_color_module_names_and_colons_yellow() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        mock.add_file(
            "/p/site.yml",
            "- copy:\n    dest: /tmp/x\n  community.general.ufw:\n    state: enabled\n  ansible.builtin.template:\n    src: x\n  when: true\n",
        );
        let mut plugin = AnsiblePlugin::default();
        let request = SyntaxDecorationRequest {
            document: openidea_plugin::syntax_decorations::SyntaxDocument {
                path: "/p/site.yml".into(),
                language: "yaml".into(),
                version: 1,
            },
            ranges: Vec::new(),
            nodes: Vec::new(),
        };
        let marks = SyntaxDecorations::syntax_decorations(&mut plugin, &request);
        let mark_at = |line: u32, character: u32| {
            marks.iter().find(|m| {
                m.range.start.line == line
                    && m.range.start.character == character
                    && m.range.start.line == m.range.end.line
            })
        };
        let name = mark_at(0, 2).unwrap();
        assert_eq!(
            (name.range.start.character, name.range.end.character),
            (2, 6)
        );
        let colon = mark_at(0, 6).unwrap();
        assert_eq!(
            (colon.range.start.character, colon.range.end.character),
            (6, 7)
        );
        let color = |m: &SyntaxMark| {
            m.foreground
                .as_ref()
                .map(|f| (f.dark.clone(), f.light.clone()))
        };
        assert_eq!(
            color(name),
            Some((
                MODULE_YELLOW_DARK.to_string(),
                MODULE_YELLOW_LIGHT.to_string()
            ))
        );
        assert_eq!(
            color(colon),
            Some((
                MODULE_YELLOW_DARK.to_string(),
                MODULE_YELLOW_LIGHT.to_string()
            ))
        );
        let ufw = mark_at(2, 2).unwrap();
        assert_eq!(
            (ufw.range.start.character, ufw.range.end.character),
            (2, 23)
        );
        assert_eq!(
            color(ufw),
            Some((
                MODULE_MISSING_DARK.to_string(),
                MODULE_MISSING_LIGHT.to_string()
            ))
        );
        assert!(mark_at(2, 23).is_some(), "missing FQCN colon is red too");
        let template = mark_at(4, 2).unwrap();
        assert_eq!(
            (template.range.start.character, template.range.end.character),
            (2, 26)
        );
        assert_eq!(
            color(template),
            Some((
                MODULE_YELLOW_DARK.to_string(),
                MODULE_YELLOW_LIGHT.to_string()
            ))
        );
        assert!(mark_at(4, 26).is_some(), "known FQCN colon is yellow too");
        assert!(
            mark_at(6, 2).is_none(),
            "task keywords are not module calls"
        );
        let decorations = mock.styled_decorations();
        let missing_decorations = decorations
            .iter()
            .find(|((set, path), _)| set == "ansible-missing-modules" && path == "/p/site.yml")
            .map(|(_, items)| items)
            .unwrap();
        assert_eq!(missing_decorations.len(), 1);
        assert_eq!(missing_decorations[0].style, "error");
        assert_eq!(missing_decorations[0].range.start.line, 2);
        assert_eq!(missing_decorations[0].range.start.character, 2);
        assert_eq!(missing_decorations[0].range.end.character, 23);
        assert!(
            missing_decorations[0]
                .hover
                .as_deref()
                .is_some_and(|h| h.contains("community.general.ufw"))
        );
    }

    #[test]
    fn nested_data_mapping_keys_are_not_modules() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        let text = "- hosts: all\n  vars:\n    config:\n      copy:\n        dest: /tmp/x\n";
        mock.add_file("/p/site.yml", text);
        let mut plugin = AnsiblePlugin::default();
        let request = SyntaxDecorationRequest {
            document: openidea_plugin::syntax_decorations::SyntaxDocument {
                path: "/p/site.yml".into(),
                language: "yaml".into(),
                version: 1,
            },
            ranges: Vec::new(),
            nodes: Vec::new(),
        };
        assert!(
            SyntaxDecorations::syntax_decorations(&mut plugin, &request).is_empty()
        );
        let doc = editor(text);
        let tokens = SemanticTokens::semantic_tokens(&mut plugin, &doc);
        let starts = line_starts(text);
        let kind_at = |line: u32, character: u32| {
            let offset = util::offset(&doc.text, &starts, Position::new(line, character));
            tokens
                .iter()
                .find(|t| {
                    let start = util::offset(&doc.text, &starts, t.range.start);
                    let end = util::offset(&doc.text, &starts, t.range.end);
                    start <= offset && offset < end
                })
                .map(|t| t.kind)
        };
        assert_ne!(kind_at(4, 8), Some(TokenKind::Property));
    }

    #[test]
    fn provider_cache_keeps_installed_modules_across_project_switch() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let mock = MockHost::install().with_capabilities(&[
            "project.read",
            "process:ansible-doc",
        ]);
        mock.add_project("/p");
        mock.add_project("/q");
        mock.set_project_root(Some("/p"));
        mock.add_file(
            "/q/site.yml",
            "- community.general.ufw:\n    state: enabled\n",
        );
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let calls_clone = calls.clone();
        mock.on_process("ansible-doc", move |args, _| {
            let stdout = if args.iter().any(|arg| *arg == "--list") {
                calls_clone.fetch_add(1, Ordering::SeqCst);
                r#"{"community.general.ufw":"Manage firewall rules"}"#.into()
            } else {
                r#"{"community.general.ufw":{"doc":{"module":"community.general.ufw","short_description":"Manage firewall rules","options":{"state":{"description":"State.","type":"str"}}}}}"#.into()
            };
            Ok(openidea_plugin::ProcessOutput {
                status: Some(0),
                stdout,
                stderr: String::new(),
            })
        });
        let mut plugin = AnsiblePlugin::default();
        plugin.activate(&Context::default()).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let request = SyntaxDecorationRequest {
            document: openidea_plugin::syntax_decorations::SyntaxDocument {
                path: "/q/site.yml".into(),
                language: "yaml".into(),
                version: 1,
            },
            ranges: Vec::new(),
            nodes: Vec::new(),
        };
        let marks = SyntaxDecorations::syntax_decorations(&mut plugin, &request);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(marks.iter().any(|mark| {
            mark.range.start.line == 0
                && mark.foreground.as_ref().is_some_and(|f| f.dark == MODULE_YELLOW_DARK)
        }));
        assert!(
            mock.styled_decorations()
                .values()
                .all(|items| items.is_empty())
        );
    }

    #[test]
    fn installed_collection_modules_are_not_marked_missing() {
        let mock = MockHost::install().with_capabilities(&["project.read", "process:ansible-doc"]);
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        mock.add_file(
            "/p/site.yml",
            "- community.general.ufw:\n    state: enabled\n",
        );
        mock.on_process("ansible-doc", |_, _| {
            Ok(openidea_plugin::ProcessOutput {
                status: Some(0),
                stdout: r#"{"community.general.ufw":"Manage firewall rules"}"#.into(),
                stderr: String::new(),
            })
        });
        let mut plugin = AnsiblePlugin::default();
        plugin.activate(&Context::default()).unwrap();
        let request = SyntaxDecorationRequest {
            document: openidea_plugin::syntax_decorations::SyntaxDocument {
                path: "/p/site.yml".into(),
                language: "yaml".into(),
                version: 1,
            },
            ranges: Vec::new(),
            nodes: Vec::new(),
        };
        let marks = SyntaxDecorations::syntax_decorations(&mut plugin, &request);
        let name = marks
            .iter()
            .find(|m| m.range.start.line == 0 && m.range.start.character == 2)
            .unwrap();
        assert_eq!(
            name.foreground.as_ref().map(|f| f.dark.as_str()),
            Some(MODULE_YELLOW_DARK)
        );
        assert!(
            mock.styled_decorations()
                .values()
                .all(|items| items.is_empty())
        );
    }

    #[test]
    fn semantic_tokens_mark_keywords_modules_and_params() {
        let _mock = MockHost::install();
        let mut plugin = AnsiblePlugin::default();
        let doc = editor("- copy:\n    dest: /tmp/x\n  when: true\n");
        let tokens = SemanticTokens::semantic_tokens(&mut plugin, &doc);
        let starts = line_starts(&doc.text);
        let kind_at = |line: u32, character: u32| {
            let offset = util::offset(&doc.text, &starts, Position::new(line, character));
            tokens
                .iter()
                .find(|t| {
                    let start = util::offset(&doc.text, &starts, t.range.start);
                    let end = util::offset(&doc.text, &starts, t.range.end);
                    start <= offset && offset < end
                })
                .map(|t| t.kind)
        };
        assert_eq!(kind_at(0, 3), None);
        assert_eq!(kind_at(1, 5), Some(TokenKind::Property));
        assert_eq!(kind_at(2, 3), Some(TokenKind::Keyword));
    }

    #[test]
    fn document_links_cover_every_variable_reference() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.add_file("/p/group_vars/all.yml", "web_port: 80\n");
        let mut plugin = AnsiblePlugin::default();
        let doc = editor("- debug:\n    msg: \"{{ web_port }} {{ web_port }}\"\n");
        let links = LanguageFeatures::document_links(&mut plugin, &doc);
        let var_links: Vec<_> = links
            .iter()
            .filter(|l| l.target == "/p/group_vars/all.yml")
            .collect();
        assert_eq!(var_links.len(), 2);
        assert!(
            links
                .iter()
                .any(|l| l.target.contains("template_module.html")
                    || l.target.contains("debug_module.html"))
        );
    }

    #[test]
    fn navigation_handles_templates_handlers_and_module_docs() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        mock.add_file(
            "/p/playbooks/roles/web/tasks/main.yml",
            "- ansible.builtin.template:\n    src: app.j2\n  notify: Restart web\n",
        );
        mock.add_file("/p/playbooks/roles/web/templates/app.j2", "hi\n");
        mock.add_file(
            "/p/playbooks/roles/web/handlers/main.yml",
            "- name: Restart web\n  ansible.builtin.systemd:\n    name: web\n",
        );
        let mut plugin = AnsiblePlugin::default();
        let doc = Document {
            path: "/p/playbooks/roles/web/tasks/main.yml".into(),
            language: "yaml".into(),
            version: 1,
            text: "- ansible.builtin.template:\n    src: app.j2\n  notify: Restart web\n".into(),
        };
        let file_loc = Providers::definition(&mut plugin, &doc, Position::new(1, 10));
        assert_eq!(file_loc.len(), 1);
        assert_eq!(file_loc[0].path, "/p/playbooks/roles/web/templates/app.j2");
        let handler_loc = Providers::definition(&mut plugin, &doc, Position::new(2, 12));
        assert_eq!(handler_loc.len(), 1);
        assert_eq!(
            handler_loc[0].path,
            "/p/playbooks/roles/web/handlers/main.yml"
        );
        assert_eq!(handler_loc[0].range.start.line, 0);
        let links = LanguageFeatures::document_links(&mut plugin, &doc);
        assert!(links.iter().any(|l| {
            l.range.start.line == 0
                && l.target
                    == "https://docs.ansible.com/ansible/latest/collections/ansible/builtin/template_module.html"
        }));
        assert!(links.iter().any(|l| {
            l.range.start.line == 1 && l.target == "/p/playbooks/roles/web/templates/app.j2"
        }));
        assert!(links.iter().any(|l| {
            l.range.start.line == 2 && l.target == "/p/playbooks/roles/web/handlers/main.yml"
        }));
    }

    #[test]
    fn special_values_validate_and_link() {
        let _mock = MockHost::install();
        let mut plugin = AnsiblePlugin::default();
        let doc = editor(
            "- hosts: all\n  vars:\n    become_method: sudu\n    connection: ssh\n    become: maybe\n  collections:\n    - badname\n    - community.general\n",
        );
        let diagnostics = DiagnosticsProvider::diagnostics(&mut plugin, &doc);
        let codes: Vec<_> = diagnostics
            .iter()
            .filter_map(|d| d.code.as_deref())
            .collect();
        assert!(codes.contains(&"unknown-ansible-plugin"));
        assert!(codes.contains(&"invalid-boolean"));
        assert!(codes.contains(&"invalid-collection-name"));
        let links = LanguageFeatures::document_links(&mut plugin, &doc);
        assert!(links.iter().any(|l| {
            l.range.start.line == 3 && l.target.ends_with("/ansible/builtin/ssh_connection.html")
        }));
        assert!(links.iter().any(|l| {
            l.range.start.line == 7
                && l.target
                    == "https://docs.ansible.com/ansible/latest/collections/community/general/index.html"
        }));
    }

    #[test]
    fn module_docs_prefer_installed_ansible_over_hardcoded_catalogue() {
        let mock = MockHost::install().with_capabilities(&["project.read", "process:ansible-doc"]);
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        mock.on_process("ansible-doc", |_, _| {
            Ok(openidea_plugin::ProcessOutput {
                status: Some(0),
                stdout: r#"{"ansible.builtin.copy":{"doc":{"module":"ansible.builtin.copy","short_description":"Current installed copy docs","description":["Fresh description."],"options":{"dest":{"description":"Fresh destination.","required":true,"type":"path"}}}}}"#.into(),
                stderr: String::new(),
            })
        });
        let mut plugin = AnsiblePlugin::default();
        let project = host::project_of("/p").unwrap();
        let text = plugin.module_doc_text("copy", Some(&project)).unwrap();
        assert!(text.contains("Current installed copy docs"));
        assert!(text.contains("Fresh destination"));
        assert!(!text.contains("Copy files to remote locations"));
    }

    #[test]
    fn plugin_fqcn_values_link_to_their_plugin_docs() {
        let _mock = MockHost::install();
        let mut plugin = AnsiblePlugin::default();
        let doc = editor("- hosts: all\n  vars:\n    become_method: ansible.builtin.su\n");
        let links = LanguageFeatures::document_links(&mut plugin, &doc);
        assert!(links.iter().any(|link| {
            link.range.start.line == 2
                && link.target
                    == "https://docs.ansible.com/ansible/latest/collections/ansible/builtin/su_become.html"
        }));
    }

    #[test]
    fn navigation_handles_inventory_hosts_and_roles() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        mock.add_file(
            "/p/playbooks/hosts.yml",
            "all:\n  hosts:\n    arm-runner:\n",
        );
        mock.add_file(
            "/p/playbooks/runners.yml",
            "- hosts:\n    - all\n  roles:\n    - web\n",
        );
        mock.add_file("/p/playbooks/roles/web/tasks/main.yml", "- debug:\n");
        let mut plugin = AnsiblePlugin::default();
        let doc = Document {
            path: "/p/playbooks/runners.yml".into(),
            language: "yaml".into(),
            version: 1,
            text: "- hosts:\n    - all\n  roles:\n    - web\n".into(),
        };
        let host_loc = Providers::definition(&mut plugin, &doc, Position::new(1, 7));
        assert_eq!(host_loc.len(), 1);
        assert_eq!(host_loc[0].path, "/p/playbooks/hosts.yml");
        assert_eq!(host_loc[0].range.start.line, 0);
        let role_loc = Providers::definition(&mut plugin, &doc, Position::new(3, 7));
        assert_eq!(role_loc.len(), 1);
        assert_eq!(role_loc[0].path, "/p/playbooks/roles/web/tasks/main.yml");
        let links = LanguageFeatures::document_links(&mut plugin, &doc);
        assert!(
            links
                .iter()
                .any(|l| { l.range.start.line == 1 && l.target == "/p/playbooks/hosts.yml" })
        );
        assert!(links.iter().any(|l| {
            l.range.start.line == 3 && l.target == "/p/playbooks/roles/web/tasks/main.yml"
        }));
    }

    #[test]
    fn definition_prefers_the_nearest_variable_declaration() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        mock.add_file("/p/playbooks/group_vars/all.yml", "web_port: 80\n");
        mock.add_file(
            "/p/playbooks/roles/web/defaults/main.yml",
            "web_port: 8080\n",
        );
        mock.add_file(
            "/p/playbooks/roles/web/tasks/main.yml",
            "- debug:\n    msg: \"{{ web_port }}\"\n",
        );
        let mut plugin = AnsiblePlugin::default();
        let doc = Document {
            path: "/p/playbooks/roles/web/tasks/main.yml".into(),
            language: "yaml".into(),
            version: 1,
            text: "- debug:\n    msg: \"{{ web_port }}\"\n".into(),
        };
        let locs = Providers::definition(&mut plugin, &doc, Position::new(1, 16));
        assert_eq!(locs.len(), 1);
        assert_eq!(locs[0].path, "/p/playbooks/roles/web/defaults/main.yml");
    }

    #[test]
    fn nested_module_parameters_do_not_leak_module_context() {
        let _mock = MockHost::install();
        let mut plugin = AnsiblePlugin::default();
        let text = "- copy:\n    extra:\n      mode: 0644\n      when: true\n";
        let doc = editor(text);
        assert!(
            HoverProvider::hover(&mut plugin, &doc, position_of(text, "mode")).is_none(),
            "nested data key must not show the copy module parameter"
        );
        let tokens = SemanticTokens::semantic_tokens(&mut plugin, &doc);
        let starts = line_starts(text);
        let kind_at = |needle: &str| {
            let offset = text.find(needle).unwrap() + needle.len() / 2;
            tokens.iter().find_map(|t| {
                let start = util::offset(&doc.text, &starts, t.range.start);
                let end = util::offset(&doc.text, &starts, t.range.end);
                (start <= offset && offset < end).then_some(t.kind)
            })
        };
        assert_ne!(kind_at("mode"), Some(TokenKind::Property));
        assert_ne!(kind_at("when"), Some(TokenKind::Keyword));
        let completion = Providers::completion(&mut plugin, &doc, Position::new(2, 10), None);
        assert!(
            !completion.iter().any(|item| item.label == "dest"),
            "nested data key completion must not suggest copy parameters"
        );
    }

    #[test]
    fn cached_module_docs_take_precedence_for_parameter_hover() {
        let _mock = MockHost::install();
        let mut plugin = AnsiblePlugin::default();
        plugin.cache_module_doc(
            "copy",
            modules::ModuleDoc {
                name: "copy".into(),
                fqcn: "ansible.builtin.copy".into(),
                summary: "Fresh summary".into(),
                description: String::new(),
                params: vec![modules::ParamDoc {
                    name: "dest".into(),
                    description: "Fresh destination docs.".into(),
                    required: true,
                    ..Default::default()
                }],
                source: Some("ansible-doc".into()),
            },
        );
        let text = "- copy:\n    dest: /tmp/x\n";
        let doc = editor(text);
        let hover = HoverProvider::hover(&mut plugin, &doc, position_of(text, "dest")).unwrap();
        assert!(hover.markdown.contains("Fresh destination docs."));
    }

    #[test]
    fn yaml_injections_skip_fragments_split_by_jinja_flow_syntax() {
        let mut plugin = AnsiblePlugin::default();
        let text = "server:\n  connections:\n    {% for c in x %}\n    {{ c.name }}:\n      url: {{ c.url }}\n    {% endfor %}\nlabels: [{% for label in labels %}'{{ label }}'{% if not loop.last %},{% endif %}{% endfor %}]\ncache:\n  enabled: true\n";
        let doc = Document {
            path: "/p/templates/home.yml.j2".into(),
            language: "jinja".into(),
            version: 1,
            text: text.into(),
        };
        let injections = Injections::injections(&mut plugin, &doc);
        assert!(injections.iter().all(|injection| injection.language == "yaml"));
        let starts = line_starts(text);
        let slices: Vec<String> = injections
            .iter()
            .map(|injection| {
                let start = util::offset(text, &starts, injection.range.start);
                let end = util::offset(text, &starts, injection.range.end);
                text[start..end].to_string()
            })
            .collect();
        assert!(slices.iter().any(|slice| slice.contains("server:")));
        assert!(slices.iter().any(|slice| slice.contains("cache:")));
        assert!(slices.iter().any(|slice| slice.contains("labels:")));
        assert!(!slices.iter().any(|slice| slice.contains("labels: [")));
        assert!(!slices.iter().any(|slice| slice.trim_start().starts_with(']')));
        assert!(slices.iter().all(|slice| yaml_flow_balanced(slice)));

        let text = "cache:\n  host: {{ cache_host }}\n  port: 80\n  # comment\ncontainer:\n  enabled: true\n";
        let doc = Document {
            path: "/p/templates/home.yml.j2".into(),
            language: "jinja".into(),
            version: 1,
            text: text.into(),
        };
        let injections = Injections::injections(&mut plugin, &doc);
        let starts = line_starts(text);
        let slices: Vec<String> = injections
            .iter()
            .map(|injection| {
                let start = util::offset(text, &starts, injection.range.start);
                let end = util::offset(text, &starts, injection.range.end);
                text[start..end].to_string()
            })
            .collect();
        assert!(slices.iter().any(|slice| slice.starts_with("container:")));
        assert!(!slices.iter().any(|slice| slice.contains("  port: 80")));
    }

    #[test]
    fn jinja_template_language_injection_supports_all_suffixes() {
        let mut plugin = AnsiblePlugin::default();
        for (path, language, text) in [
            ("/p/templates/site.yml.jinja2", "yaml", "name: demo\n{{ x }}\n"),
            ("/p/templates/index.html.jinja2", "html", "<p>{{ x }}</p>\n"),
            ("/p/templates/config.ini.jinja", "ini", "a=1\n{{ x }}\n"),
        ] {
            let doc = Document {
                path: path.into(),
                language: "jinja".into(),
                version: 1,
                text: text.into(),
            };
            let injections = Injections::injections(&mut plugin, &doc);
            assert!(
                injections.iter().any(|i| i.language == language),
                "missing {language} injection for {path}"
            );
        }
    }

    #[test]
    fn inventory_highlights_do_not_treat_comments_as_assignments() {
        let mut plugin = AnsiblePlugin::default();
        let text = "host1 # foo=bar\n[web] # group\n";
        let tokens = SyntaxProvider::highlights(&mut plugin, "ansible-inventory", text);
        let texts: Vec<_> = tokens
            .iter()
            .map(|token| &text[token.range.clone()])
            .collect();
        assert!(texts.iter().any(|text| *text == "# foo=bar"));
        assert!(!tokens.iter().any(|token| {
            matches!(token.kind, Highlight::Property | Highlight::String)
                && text[token.range.clone()].contains("foo=")
        }));
        assert!(texts.iter().any(|text| *text == "[web]"));
        assert!(texts.iter().any(|text| *text == "# group"));
        let outline = SyntaxProvider::outline(&mut plugin, "ansible-inventory", text);
        assert_eq!(outline.len(), 1);
        assert_eq!(outline[0].name, "web");
    }

    #[test]
    fn definition_resolves_bare_dotted_reference_root() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        mock.add_file("/p/group_vars/all.yml", "foo: 1\n");
        let mut plugin = AnsiblePlugin::default();
        let text = "when: foo.bar\n";
        let doc = editor(text);
        let locs = Providers::definition(&mut plugin, &doc, position_of(text, "bar"));
        assert_eq!(locs.len(), 1);
        assert_eq!(locs[0].path, "/p/group_vars/all.yml");
    }

    #[test]
    fn yaml_folds_cover_nested_keys() {
        let text = "a:\n  b:\n    c: 1\nd: 2\n";
        let folds = yaml_folds(text);
        assert!(
            folds
                .iter()
                .any(|f| f.start_line == 0 && f.end_line == 2)
        );
        assert!(
            folds
                .iter()
                .any(|f| f.start_line == 1 && f.end_line == 2)
        );
        assert!(!folds.iter().any(|f| f.start_line == 2));
    }

    #[test]
    fn document_indexer_exposes_variable_usages() {
        let mut plugin = AnsiblePlugin::default();
        let doc = IndexDocument {
            path: "/p/site.yml".into(),
            text: "vars:\n  web_port: 80\ntasks:\n  - debug:\n      msg: \"{{ web_port }}\"\n"
                .into(),
            symbols: Vec::new(),
        };
        let edges = DocumentIndexer::index(&mut plugin, &doc);
        assert!(
            edges
                .definitions
                .iter()
                .any(|a| { a.key == "ansible:var:web_port" && a.range.start.line == 1 })
        );
        assert!(
            edges
                .references
                .iter()
                .any(|a| { a.key == "ansible:var:web_port" && a.range.start.line == 4 })
        );
    }

    #[test]
    fn run_anything_suggests_for_partial_prefix_and_runs_doc() {
        let mock = MockHost::install();
        mock.add_project("/p");
        let mut plugin = AnsiblePlugin::default();
        let partial = mock.run_anything_suggest(&mut plugin, "ansible", "ans");
        assert!(!partial.is_empty());
        assert!(mock.run_anything_run(&mut plugin, "ansible", "ansible doc copy"));
    }

    #[test]
    fn run_playbook_opens_terminal_in_project_root() {
        let mock = MockHost::install().with_capabilities(&[
            "project.read",
            "process:ansible-playbook",
        ]);
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        mock.add_file("/p/site.yml", "- hosts: all\n");
        mock.select_paths(&["/p/site.yml"]);
        let mut plugin = AnsiblePlugin::default();
        let ctx = mock.invocation();
        plugin
            .run_command("ansible.run-playbook", &ctx, None)
            .unwrap();
        assert_eq!(
            mock.terminal_cwd("ansible-playbook").as_deref(),
            Some("")
        );
    }

    #[test]
    fn lint_clears_stale_diagnostics_and_reports_tool_failure() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let mock = MockHost::install().with_capabilities(&["project.read", "editor.read", "process:ansible-lint"]);
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        mock.add_file("/p/site.yml", "- hosts: all\n");
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let calls_clone = calls.clone();
        mock.on_process("ansible-lint", move |_, _| {
            let call = calls_clone.fetch_add(1, Ordering::SeqCst);
            Ok(openidea_plugin::ProcessOutput {
                status: Some(if call == 2 { 1 } else { 2 }),
                stdout: match call {
                    0 => r#"[{"type":"issue","check_name":"name[play]","message":"Name it.","filename":"site.yml","lineno":1,"column":1,"severity":"major"}]"#.into(),
                    1 => "[]".into(),
                    _ => String::new(),
                },
                stderr: if call == 2 { "config error".into() } else { String::new() },
            })
        });
        let mut plugin = AnsiblePlugin::default();
        let ctx = mock.invocation();
        plugin.run_command("ansible.lint", &ctx, None).unwrap();
        assert!(!mock.diagnostics().get("/p/site.yml").is_none_or(|d| d.is_empty()));
        plugin.run_command("ansible.lint", &ctx, None).unwrap();
        assert!(mock.diagnostics().get("/p/site.yml").is_none_or(|d| d.is_empty()));
        let err = plugin.run_command("ansible.lint", &ctx, None).unwrap_err();
        assert!(err.to_string().contains("config error"));
    }

    #[test]
    fn lint_with_project_root_target_lints_the_whole_project() {
        let mock = MockHost::install().with_capabilities(&[
            "project.read",
            "editor.read",
            "process:ansible-lint",
        ]);
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        mock.add_file("/p/site.yml", "- hosts: all\n");
        mock.select_paths(&["/p"]);
        mock.on_process("ansible-lint", |_, _| {
            Ok(openidea_plugin::ProcessOutput {
                status: Some(0),
                stdout: "[]".into(),
                stderr: String::new(),
            })
        });
        let mut plugin = AnsiblePlugin::default();
        let ctx = mock.invocation();
        plugin.run_command("ansible.lint", &ctx, None).unwrap();
        let runs = mock.process_runs();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].args, vec!["-f", "json"]);
    }

    #[test]
    fn lint_diagnostic_ranges_are_clamped_to_line_bounds() {
        let range = lint_diagnostic_range(Some("short\n"), 1, 99);
        assert_eq!(range.start, Position::new(0, 5));
        assert_eq!(range.end, Position::new(0, 5));
        let range = lint_diagnostic_range(Some("abc\n"), 99, 2);
        assert_eq!(range.start, Position::new(1, 0));
        assert_eq!(range.end, Position::new(1, 0));
    }

    #[test]
    fn lint_paths_normalize_windows_absolutes_and_reject_escape() {
        assert_eq!(
            lint_diagnostic_path("/p", "site.yml").as_deref(),
            Some("/p/site.yml")
        );
        assert_eq!(
            lint_diagnostic_path("/p", "/p/site.yml").as_deref(),
            Some("/p/site.yml")
        );
        assert_eq!(
            lint_diagnostic_path(r"C:\p", r"C:\p\site.yml").as_deref(),
            Some("C:/p/site.yml")
        );
        assert!(lint_diagnostic_path("/p", "../../outside.yml").is_none());
        assert!(lint_diagnostic_path("/p", "/outside.yml").is_none());
    }

    #[test]
    fn project_closed_clears_project_cache_and_lint_state() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.set_project_root(Some("/p"));
        mock.add_file("/p/site.yml", "- debug:\n");
        let mut plugin = AnsiblePlugin::default();
        let project = host::project_of("/p/site.yml").unwrap();
        plugin.ensure_cache(&project, false).unwrap();
        plugin.lint_paths.insert("/p/site.yml".into());
        plugin
            .doc_cache
            .insert("copy".into(), modules::ModuleDoc::default());
        plugin.installed_modules = Some(HashSet::from(["stale.module".into()]));
        let ctx = mock.invocation();
        plugin.handle_events(&[Event::ProjectClosed("/p".into())], &ctx);
        assert!(plugin.cache.is_none());
        assert!(plugin.lint_paths.is_empty());
        assert!(plugin.doc_cache.is_empty());
        assert!(plugin.installed_modules.is_none());
        plugin.ensure_cache(&project, false).unwrap();
        plugin.deactivate();
        assert!(plugin.cache.is_none());
    }

    #[test]
    fn cache_rebuild_reloads_installed_modules_for_a_new_project() {
        let mock = MockHost::install().with_capabilities(&[
            "project.read",
            "process:ansible-doc",
        ]);
        mock.add_project("/p");
        mock.add_project("/q");
        mock.on_process("ansible-doc", |args, _| {
            assert!(args.iter().any(|arg| *arg == "--list"));
            Ok(openidea_plugin::ProcessOutput {
                status: Some(0),
                stdout: r#"{"community.general.ufw":{}}"#.into(),
                stderr: String::new(),
            })
        });
        let mut plugin = AnsiblePlugin::default();
        let first = host::project_of("/p/site.yml").unwrap();
        plugin.ensure_cache(&first, false).unwrap();
        plugin.installed_modules = Some(HashSet::from(["stale.module".into()]));
        plugin
            .doc_cache
            .insert("stale.module".into(), modules::ModuleDoc::default());
        let second = host::project_of("/q/site.yml").unwrap();
        plugin.ensure_cache(&second, false).unwrap();
        let installed = plugin.installed_modules.as_ref().unwrap();
        assert!(installed.contains("community.general.ufw"));
        assert!(!installed.contains("stale.module"));
        assert!(plugin.doc_cache.is_empty());
    }

    #[test]
    fn installed_modules_ignore_a_cache_belonging_to_another_project() {
        let mock = MockHost::install().with_capabilities(&[
            "project.read",
            "process:ansible-doc",
        ]);
        mock.add_project("/p");
        mock.on_process("ansible-doc", |args, _| {
            assert!(args.iter().any(|arg| *arg == "--list"));
            Ok(openidea_plugin::ProcessOutput {
                status: Some(0),
                stdout: r#"{"community.general.ufw":{}}"#.into(),
                stderr: String::new(),
            })
        });
        let mut plugin = AnsiblePlugin::default();
        plugin.installed_modules = Some(HashSet::from(["stale.module".into()]));
        plugin.installed_modules_root = Some("/other".into());
        let project = host::project_of("/p/site.yml").unwrap();
        plugin.ensure_cache(&project, false).unwrap();
        let installed = plugin.installed_modules.as_ref().unwrap();
        assert!(installed.contains("community.general.ufw"));
        assert!(!installed.contains("stale.module"));
        assert_eq!(plugin.installed_modules_root.as_deref(), Some("/p"));
    }

    #[test]
    fn replacing_cached_vault_password_keeps_only_the_new_session() {
        let mut plugin = AnsiblePlugin::default();
        plugin
            .vault_passwords
            .insert("/p/secret.yml".into(), b"old-password".to_vec());
        plugin.cache_vault_password("/p/secret.yml", "new-password");
        assert_eq!(
            plugin.vault_passwords.get("/p/secret.yml").unwrap(),
            b"new-password"
        );
    }

    #[test]
    fn encrypt_and_decrypt_drop_cached_edit_passwords() {
        let mock = MockHost::install();
        mock.set_project_root(Some("/p"));
        mock.add_file("/p/secret.yml", "password: hunter2\n");
        mock.select_paths(&["/p/secret.yml"]);
        let mut plugin = AnsiblePlugin::default();
        let ctx = mock.invocation();
        plugin.cache_vault_password("/p/secret.yml", "stale");
        plugin
            .run_command("ansible.vault.encrypt", &ctx, None)
            .unwrap();
        Views::handle(
            &mut plugin,
            "vault-password",
            ViewEvent::Message(r#"{"password":"pw"}"#.into()),
            &ctx,
        )
        .unwrap();
        assert!(plugin.vault_passwords.is_empty());
        mock.answer_next_prompt(Some(&[]));
        plugin
            .run_command("ansible.vault.decrypt", &ctx, None)
            .unwrap();
        Views::handle(
            &mut plugin,
            "vault-password",
            ViewEvent::Message(r#"{"password":"pw"}"#.into()),
            &ctx,
        )
        .unwrap();
        assert!(plugin.vault_passwords.is_empty());
    }

    #[test]
    fn vault_command_encrypts_and_decrypts() {
        let mock = MockHost::install();
        mock.set_project_root(Some("/p"));
        mock.add_file("/p/secret.yml", "password: hunter2\n");
        mock.select_paths(&["/p/secret.yml"]);
        let mut plugin = AnsiblePlugin::default();
        let ctx = mock.invocation();
        plugin
            .run_command("ansible.vault.encrypt", &ctx, None)
            .unwrap();
        Views::handle(
            &mut plugin,
            "vault-password",
            ViewEvent::Message(r#"{"password":"pw"}"#.into()),
            &ctx,
        )
        .unwrap();
        let encrypted = host::project_of("/p/secret.yml")
            .unwrap()
            .read_file("/p/secret.yml")
            .unwrap();
        assert!(vault::is_vault(&encrypted));
        mock.answer_next_prompt(Some(&[]));
        plugin
            .run_command("ansible.vault.decrypt", &ctx, None)
            .unwrap();
        Views::handle(
            &mut plugin,
            "vault-password",
            ViewEvent::Message(r#"{"password":"pw"}"#.into()),
            &ctx,
        )
        .unwrap();
        let plain = host::project_of("/p/secret.yml")
            .unwrap()
            .read_file("/p/secret.yml")
            .unwrap();
        assert_eq!(plain, "password: hunter2\n");
    }
}

//! Cross-file variable index for an Ansible project.

use std::collections::HashMap;

use openidea_plugin::Error;
use openidea_plugin::host::Project;

use crate::structure::Structure;
use crate::util;
use crate::yaml_scan::{self, FileKind};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VarDef {
    pub name: String,
    pub path: String,
    pub line: usize,
    pub start: usize,
    pub end: usize,
    /// UTF-16 column of the name on its line.
    pub column: u32,
    pub end_column: u32,
    /// `group_vars`, `host_vars`, `role defaults`, `vars`, `playbook`, `inventory`, `document`.
    pub source: String,
}

#[derive(Clone, Debug, Default)]
pub struct VarIndex {
    pub defs: HashMap<String, Vec<VarDef>>,
    pub files: usize,
}

fn source_of(path: &str) -> &'static str {
    let p = path.replace('\\', "/");
    if p.contains("/group_vars/") {
        "group_vars"
    } else if p.contains("/host_vars/") {
        "host_vars"
    } else if p.contains("/defaults/") {
        "role defaults"
    } else if p.contains("/vars/") {
        "role vars"
    } else if p.ends_with(".ini") || p.ends_with("/hosts") || p.contains("/inventory") {
        "inventory"
    } else {
        "playbook"
    }
}

impl VarIndex {
    pub fn build(
        project: &Project,
        structure: &Structure,
        max_files: usize,
    ) -> Result<Self, Error> {
        let mut index = VarIndex::default();
        let mut files: Vec<String> = Vec::new();
        files.extend(structure.group_vars.iter().cloned());
        files.extend(structure.host_vars.iter().cloned());
        for role in &structure.roles {
            files.extend(role.defaults.iter().cloned());
            files.extend(role.vars.iter().cloned());
            files.extend(role.tasks.iter().cloned());
            files.extend(role.handlers.iter().cloned());
        }
        files.extend(structure.molecule.iter().cloned());
        for path in &structure.yaml_files {
            if matches!(yaml_scan::file_kind(path), FileKind::Vars) {
                files.push(path.clone());
            }
        }
        files.extend(structure.inventories.iter().cloned());
        for path in &structure.playbooks {
            if files.len() >= max_files {
                break;
            }
            files.push(path.clone());
        }
        files.sort();
        files.dedup();
        for path in files.into_iter().take(max_files) {
            let Ok(text) = project.read_file(&path) else {
                continue;
            };
            if text.trim_start().starts_with("$ANSIBLE_VAULT") {
                continue;
            }
            index.add_file(&path, &text);
        }
        Ok(index)
    }

    pub fn add_file(&mut self, path: &str, text: &str) {
        self.files += 1;
        let source = source_of(path);
        let starts = util::line_starts(text);
        let defs = match yaml_scan::file_kind(path) {
            FileKind::Inventory => yaml_scan::inventory_definitions(text),
            _ => yaml_scan::definitions(text, path),
        };
        for def in defs {
            let start = util::position(text, &starts, def.start);
            let end = util::position(text, &starts, def.end);
            self.insert(VarDef {
                name: def.name,
                path: path.to_string(),
                line: def.line,
                start: def.start,
                end: def.end,
                column: start.character,
                end_column: end.character,
                source: source.to_string(),
            });
        }
    }

    pub fn insert(&mut self, def: VarDef) {
        let entry = self.defs.entry(def.name.clone()).or_default();
        if !entry
            .iter()
            .any(|d| d.path == def.path && d.line == def.line)
        {
            entry.push(def);
        }
    }

    pub fn lookup(&self, name: &str) -> &[VarDef] {
        self.defs.get(name).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn names(&self) -> Vec<&String> {
        let mut names: Vec<&String> = self.defs.keys().collect();
        names.sort();
        names
    }
}

/// Names that Ansible/Jinja provide without a definition in the project.
pub fn is_magic(name: &str) -> bool {
    if name.starts_with("ansible_") || name.starts_with("ANSIBLE_") {
        return true;
    }
    matches!(
        name,
        "inventory_hostname"
            | "inventory_hostname_short"
            | "inventory_dir"
            | "inventory_file"
            | "hostvars"
            | "groups"
            | "group_names"
            | "vars"
            | "item"
            | "loop"
            | "index"
            | "role_name"
            | "role_path"
            | "role_names"
            | "playbook_dir"
            | "play_hosts"
            | "omit"
            | "environment"
            | "lookup"
            | "query"
            | "q"
            | "undef"
            | "range"
            | "dict"
            | "lipsum"
            | "cycler"
            | "joiner"
            | "namespace"
            | "now"
            | "true"
            | "false"
            | "none"
            | "True"
            | "False"
            | "None"
    )
}

/// Paths of files that may define variables, for diagnostics/hover messages.
pub fn location_for(def: &VarDef) -> openidea_plugin::Location {
    openidea_plugin::Location {
        path: def.path.clone(),
        range: openidea_plugin::Range {
            start: openidea_plugin::Position {
                line: def.line as u32,
                character: def.column,
            },
            end: openidea_plugin::Position {
                line: def.line as u32,
                character: def.end_column,
            },
        },
    }
}

pub fn describe(def: &VarDef, root: &str) -> String {
    format!(
        "`{}` ({}) — {}:{}",
        def.name,
        def.source,
        util::display_path(root, &def.path),
        def.line + 1
    )
}

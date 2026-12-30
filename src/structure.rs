//! Detection of the usual Ansible project layout.

use openidea_plugin::Error;
use openidea_plugin::host::Project;

use crate::util::display_path;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Role {
    pub name: String,
    pub path: String,
    pub defaults: Vec<String>,
    pub vars: Vec<String>,
    pub tasks: Vec<String>,
    pub handlers: Vec<String>,
    pub templates: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Collection {
    pub namespace: String,
    pub name: String,
    pub path: String,
}

impl Collection {
    pub fn fqcn(&self) -> String {
        format!("{}.{}", self.namespace, self.name)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Structure {
    pub root: String,
    pub playbooks: Vec<String>,
    pub yaml_files: Vec<String>,
    pub roles: Vec<Role>,
    pub group_vars: Vec<String>,
    pub host_vars: Vec<String>,
    pub inventories: Vec<String>,
    pub collections: Vec<Collection>,
    pub templates: Vec<String>,
    pub requirements: Vec<String>,
    pub molecule: Vec<String>,
    /// Python module files with the FQCN prefix they belong to
    /// (`acme.tools` for a collection, `None` for a local `library/`).
    pub module_sources: Vec<(String, Option<String>)>,
}

fn dedup_preserve(vec: &mut Vec<String>) {
    let mut seen = std::collections::HashSet::new();
    vec.retain(|item| seen.insert(item.clone()));
}

fn push_module(structure: &mut Structure, path: String, base: Option<String>) {
    if !structure.module_sources.iter().any(|(p, _)| *p == path) {
        structure.module_sources.push((path, base));
    }
}

/// The collection root above `.../plugins/modules/...`, if the path has one.
fn collection_root(path: &str) -> Option<&str> {
    path.rfind("/plugins/modules/").map(|pos| &path[..pos])
}

/// Derives `namespace.name` for a collection root, reading `galaxy.yml` when
/// the directory is not inside `ansible_collections/<namespace>/<name>`.
fn collection_identity(project: &Project, root: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = root.split('/').filter(|p| !p.is_empty()).collect();
    if let Some(pos) = parts.iter().rposition(|p| *p == "ansible_collections")
        && parts.len() == pos + 3
    {
        return Some((parts[pos + 1].to_string(), parts[pos + 2].to_string()));
    }
    for file in ["galaxy.yml", "galaxy.yaml"] {
        let path = format!("{}/{}", root.trim_end_matches('/'), file);
        if let Ok(text) = project.read_file(&path) {
            let keys = crate::yaml_scan::scan_keys(&text);
            let value = |name: &str| {
                keys.iter()
                    .find(|key| key.indent == 0 && key.key == name)
                    .map(|key| key.value.trim().trim_matches(['\'', '"']).to_string())
                    .filter(|value| !value.is_empty())
            };
            if let (Some(namespace), Some(name)) = (value("namespace"), value("name")) {
                return Some((namespace, name));
            }
        }
    }
    None
}

fn add_collection(structure: &mut Structure, project: &Project, root: &str) -> Option<String> {
    if let Some(existing) = structure.collections.iter().find(|c| c.path == root) {
        return Some(existing.fqcn());
    }
    let (namespace, name) = collection_identity(project, root)?;
    let fqcn = format!("{namespace}.{name}");
    structure.collections.push(Collection {
        namespace,
        name,
        path: root.to_string(),
    });
    Some(fqcn)
}

fn has_path_segment(path: &str, segment: &str) -> bool {
    path.split('/').any(|part| part == segment)
}

fn is_inventory_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    name == "hosts"
        || name == "inventory"
        || name.ends_with(".yml")
        || name.ends_with(".yaml")
        || name.ends_with(".json")
        || name.ends_with(".ini")
}

/// Whether a YAML path is variable/task data rather than a playbook.
fn is_playbook_candidate(rel: &str) -> bool {
    if has_path_segment(rel, "group_vars")
        || has_path_segment(rel, "host_vars")
        || has_path_segment(rel, "inventory")
        || has_path_segment(rel, "molecule")
    {
        return false;
    }
    if rel.starts_with("templates/") || rel.contains("/templates/") {
        return false;
    }
    if rel.contains("/roles/") || rel.starts_with("roles/") {
        for dir in [
            "/defaults/",
            "/vars/",
            "/tasks/",
            "/handlers/",
            "/templates/",
            "/meta/",
            "/files/",
        ] {
            if rel.contains(dir) {
                return false;
            }
        }
    }
    let name = rel.rsplit('/').next().unwrap_or(rel);
    !(name == "vars.yml"
        || name == "vars.yaml"
        || name.starts_with("vars.")
        || matches!(
            name,
            "requirements.yml"
                | "requirements.yaml"
                | "galaxy.yml"
                | "galaxy.yaml"
                | "hosts.yml"
                | "hosts.yaml"
                | "inventory.yml"
                | "inventory.yaml"
        )
        || name.starts_with("inventory."))
}

impl Structure {
    pub fn detect(project: &Project) -> Result<Self, Error> {
        let root = project.root()?;
        let mut s = Structure {
            root: root.clone(),
            ..Structure::default()
        };
        let root_trim = root.trim_end_matches('/');
        let root_is_role = project
            .exists(&format!("{root_trim}/tasks/main.yml"))
            .unwrap_or(false)
            || project
                .exists(&format!("{root_trim}/tasks/main.yaml"))
                .unwrap_or(false);
        let mut yaml = project.find_files("**/*.yml", 5000)?;
        yaml.extend(project.find_files("**/*.yaml", 5000)?);
        yaml.extend(project.find_files("**/*.json", 2000)?);
        yaml.sort();
        yaml.dedup();
        for path in &yaml {
            let rel = display_path(&root, path);
            if has_path_segment(&rel, "group_vars") {
                s.group_vars.push(path.clone());
            } else if has_path_segment(&rel, "host_vars") {
                s.host_vars.push(path.clone());
            } else if let Some(pos) = rel.split('/').position(|part| part == "roles")
                && let Some(category) = rel.split('/').nth(pos + 2)
                && matches!(
                    category,
                    "defaults" | "vars" | "tasks" | "handlers" | "templates"
                )
            {
                let parts: Vec<&str> = rel.split('/').collect();
                if let Some(name) = parts.get(pos + 1) {
                    let role_rel = parts[..pos + 2].join("/");
                    let role_path = format!("{}/{}", root_trim, role_rel);
                    let idx = s
                        .roles
                        .iter()
                        .position(|r| r.path == role_path)
                        .unwrap_or_else(|| {
                            s.roles.push(Role {
                                name: (*name).to_string(),
                                path: role_path.clone(),
                                ..Role::default()
                            });
                            s.roles.len() - 1
                        });
                    let role = &mut s.roles[idx];
                    match category {
                        "defaults" => role.defaults.push(path.clone()),
                        "vars" => role.vars.push(path.clone()),
                        "tasks" => role.tasks.push(path.clone()),
                        "handlers" => role.handlers.push(path.clone()),
                        _ => role.templates.push(path.clone()),
                    }
                }
            } else if has_path_segment(&rel, "molecule") {
                s.molecule.push(path.clone());
            }
            let root_role_file = root_is_role
                && matches!(
                    rel.split('/').next(),
                    Some("defaults" | "vars" | "tasks" | "handlers" | "templates" | "meta" | "files")
                );
            if !root_role_file
                && is_playbook_candidate(&rel)
                && (rel.ends_with(".yml") || rel.ends_with(".yaml"))
            {
                s.playbooks.push(path.clone());
            }
        }
        s.yaml_files = yaml;
        dedup_preserve(&mut s.group_vars);
        dedup_preserve(&mut s.host_vars);
        dedup_preserve(&mut s.playbooks);
        dedup_preserve(&mut s.molecule);
        for role in &mut s.roles {
            dedup_preserve(&mut role.defaults);
            dedup_preserve(&mut role.vars);
            dedup_preserve(&mut role.tasks);
            dedup_preserve(&mut role.handlers);
            dedup_preserve(&mut role.templates);
        }

        // The project root itself may be a role (tasks/main.yml next to meta/main.yml).
        let root_name = root
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or("role")
            .to_string();
        if root_is_role {
            let mut role = Role {
                name: root_name.clone(),
                path: root.clone(),
                ..Role::default()
            };
            for path in &s.yaml_files {
                let rel = display_path(&root, path);
                let Some((dir, _)) = rel.split_once('/') else {
                    continue;
                };
                let target = match dir {
                    "defaults" => &mut role.defaults,
                    "vars" => &mut role.vars,
                    "tasks" => &mut role.tasks,
                    "handlers" => &mut role.handlers,
                    "templates" => &mut role.templates,
                    _ => continue,
                };
                target.push(path.clone());
            }
            if !role.tasks.is_empty() {
                s.roles.push(role);
            }
        }

        for pattern in [
            "**/hosts",
            "**/hosts.*",
            "**/inventory",
            "**/inventory.*",
            "**/inventory/**",
            "**/group_vars/**",
            "**/host_vars/**",
        ] {
            if let Ok(found) = project.find_files(pattern, 2000) {
                for path in found {
                    let rel = display_path(&root, &path);
                    if has_path_segment(&rel, "group_vars") {
                        s.group_vars.push(path);
                    } else if has_path_segment(&rel, "host_vars") {
                        s.host_vars.push(path);
                    } else if is_inventory_file(&path) {
                        s.inventories.push(path);
                    }
                }
            }
        }
        dedup_preserve(&mut s.group_vars);
        dedup_preserve(&mut s.host_vars);
        dedup_preserve(&mut s.inventories);
        for pattern in ["**/templates/**", "**/*.j2", "**/*.jinja", "**/*.jinja2"] {
            if let Ok(found) = project.find_files(pattern, 2000) {
                for path in found {
                    s.templates.push(path);
                }
            }
        }
        dedup_preserve(&mut s.templates);
        for path in s.templates.clone() {
            let rel = display_path(&root, &path);
            let role_info = if root_is_role && rel.starts_with("templates/") {
                Some((root.clone(), root_name.clone()))
            } else {
                let parts: Vec<&str> = rel.split('/').collect();
                parts
                    .iter()
                    .position(|part| *part == "roles")
                    .and_then(|pos| {
                        if !parts
                            .get(pos + 2)
                            .is_some_and(|category| *category == "templates")
                        {
                            return None;
                        }
                        let name = parts.get(pos + 1)?;
                        Some((
                            format!("{}/{}", root_trim, parts[..pos + 2].join("/")),
                            (*name).to_string(),
                        ))
                    })
            };
            let Some((role_path, name)) = role_info else {
                continue;
            };
            let idx = s
                .roles
                .iter()
                .position(|role| role.path == role_path)
                .unwrap_or_else(|| {
                    s.roles.push(Role {
                        name,
                        path: role_path,
                        ..Role::default()
                    });
                    s.roles.len() - 1
                });
            s.roles[idx].templates.push(path);
        }
        for role in &mut s.roles {
            dedup_preserve(&mut role.templates);
        }
        for pattern in [
            "**/requirements.yml",
            "**/requirements.yaml",
            "**/galaxy.yml",
            "**/galaxy.yaml",
        ] {
            if let Ok(found) = project.find_files(pattern, 500) {
                s.requirements.extend(found);
            }
        }
        dedup_preserve(&mut s.requirements);

        // Collection and local modules, for documentation and completion.
        if let Ok(found) = project.find_files("**/plugins/modules/**/*.py", 3000) {
            for path in found {
                let base = collection_root(&path)
                    .and_then(|collection| add_collection(&mut s, project, collection));
                push_module(&mut s, path, base);
            }
        }
        if let Ok(found) = project.find_files("**/library/*.py", 1000) {
            for path in found {
                push_module(&mut s, path, None);
            }
        }
        let mut seen_modules = std::collections::HashSet::new();
        s.module_sources
            .retain(|(path, _)| seen_modules.insert(path.clone()));

        s.roles.sort_by(|a, b| a.name.cmp(&b.name));
        s.collections.sort_by(|a, b| a.fqcn().cmp(&b.fqcn()));
        Ok(s)
    }

    /// A human-readable tree for the output panel.
    pub fn tree(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("Ansible project: {}\n", self.root));
        let has_structure = !self.roles.is_empty()
            || !self.playbooks.is_empty()
            || !self.inventories.is_empty()
            || !self.group_vars.is_empty()
            || !self.host_vars.is_empty()
            || !self.collections.is_empty()
            || !self.templates.is_empty()
            || !self.requirements.is_empty()
            || !self.molecule.is_empty()
            || !self.module_sources.is_empty();
        if !has_structure {
            out.push_str("  (no Ansible structure detected)\n");
            return out;
        }
        if !self.roles.is_empty() {
            out.push_str(&format!("roles ({})\n", self.roles.len()));
            for role in &self.roles {
                out.push_str(&format!("  {}/\n", role.name));
                for (label, files) in [
                    ("defaults", &role.defaults),
                    ("vars", &role.vars),
                    ("tasks", &role.tasks),
                    ("handlers", &role.handlers),
                    ("templates", &role.templates),
                ] {
                    for f in files {
                        out.push_str(&format!("    {}: {}\n", label, display_path(&self.root, f)));
                    }
                }
            }
        }
        if !self.collections.is_empty() {
            out.push_str(&format!("collections ({})\n", self.collections.len()));
            for collection in &self.collections {
                out.push_str(&format!(
                    "  {} ({})\n",
                    collection.fqcn(),
                    display_path(&self.root, &collection.path)
                ));
            }
        }
        for (label, files) in [
            ("group_vars", &self.group_vars),
            ("host_vars", &self.host_vars),
            ("inventories", &self.inventories),
            ("playbooks", &self.playbooks),
            ("templates", &self.templates),
            ("requirements", &self.requirements),
            ("molecule", &self.molecule),
        ] {
            if files.is_empty() {
                continue;
            }
            out.push_str(&format!("{label} ({})\n", files.len()));
            for f in files.iter().take(200) {
                out.push_str(&format!("  {}\n", display_path(&self.root, f)));
            }
        }
        if !self.module_sources.is_empty() {
            out.push_str(&format!("modules ({})\n", self.module_sources.len()));
            for (path, base) in self.module_sources.iter().take(200) {
                out.push_str(&format!(
                    "  {}{}\n",
                    base.as_deref().map(|b| format!("{b}.")).unwrap_or_default(),
                    display_path(&self.root, path)
                ));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openidea_plugin::mock::MockHost;

    #[test]
    fn role_classification_uses_path_segments_and_root_roles_collect_files() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.add_file("/p/tasks/main.yml", "- debug:\n");
        mock.add_file("/p/tasks/other.yml", "- debug:\n");
        mock.add_file("/p/vars/main.yml", "a: 1\n");
        mock.add_file("/p/roles/vars/tasks/main.yml", "- debug:\n");
        let project = openidea_plugin::host::project_of("/p/site.yml").unwrap();
        let structure = Structure::detect(&project).unwrap();
        let root_role = structure.roles.iter().find(|r| r.path == "/p").unwrap();
        assert!(root_role.tasks.contains(&"/p/tasks/main.yml".to_string()));
        assert!(root_role.tasks.contains(&"/p/tasks/other.yml".to_string()));
        assert!(!structure.playbooks.contains(&"/p/tasks/other.yml".to_string()));
        let named_vars = structure
            .roles
            .iter()
            .find(|r| r.name == "vars")
            .unwrap();
        assert_eq!(named_vars.tasks, vec!["/p/roles/vars/tasks/main.yml"]);
        assert!(named_vars.vars.is_empty());
    }

    #[test]
    fn role_templates_include_jinja_files() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.add_file("/p/tasks/main.yml", "- debug:\n");
        mock.add_file("/p/templates/base.j2", "hi\n");
        mock.add_file("/p/roles/web/tasks/main.yml", "- debug:\n");
        mock.add_file("/p/roles/web/templates/app.j2", "hi\n");
        let project = openidea_plugin::host::project_of("/p/site.yml").unwrap();
        let structure = Structure::detect(&project).unwrap();
        let root_role = structure.roles.iter().find(|r| r.path == "/p").unwrap();
        assert!(root_role.templates.contains(&"/p/templates/base.j2".to_string()));
        let web = structure.roles.iter().find(|r| r.name == "web").unwrap();
        assert!(web.templates.contains(&"/p/roles/web/templates/app.j2".to_string()));
    }

    #[test]
    fn root_role_metadata_and_files_are_not_playbooks() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.add_file("/p/tasks/main.yml", "- debug:\n");
        mock.add_file("/p/meta/main.yml", "galaxy_info: {}\n");
        mock.add_file("/p/files/data.yml", "a: 1\n");
        mock.add_file("/p/site.yml", "- hosts: all\n");
        let project = openidea_plugin::host::project_of("/p/site.yml").unwrap();
        let structure = Structure::detect(&project).unwrap();
        assert!(structure.playbooks.contains(&"/p/site.yml".to_string()));
        assert!(!structure.playbooks.contains(&"/p/meta/main.yml".to_string()));
        assert!(!structure.playbooks.contains(&"/p/files/data.yml".to_string()));
    }

    #[test]
    fn inventory_patterns_only_accept_supported_formats() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.add_file("/p/inventory.yml", "all:\n  hosts:\n    web1:\n");
        mock.add_file("/p/inventory.j2", "{{ inventory }}\n");
        mock.add_file("/p/inventory.example", "all:\n");
        mock.add_file("/p/hosts.yml", "all:\n  hosts:\n    web1:\n");
        mock.add_file("/p/hosts.j2", "{{ inventory }}\n");
        mock.add_file("/p/inventory/production.yml", "all:\n  hosts:\n    web1:\n");
        let project = openidea_plugin::host::project_of("/p/site.yml").unwrap();
        let structure = Structure::detect(&project).unwrap();
        assert!(structure.inventories.contains(&"/p/inventory.yml".to_string()));
        assert!(!structure.inventories.contains(&"/p/inventory.j2".to_string()));
        assert!(!structure.inventories.contains(&"/p/inventory.example".to_string()));
        assert!(structure.inventories.contains(&"/p/hosts.yml".to_string()));
        assert!(!structure.inventories.contains(&"/p/hosts.j2".to_string()));
        assert!(
            structure
                .inventories
                .contains(&"/p/inventory/production.yml".to_string())
        );
        assert!(
            !structure
                .playbooks
                .contains(&"/p/inventory/production.yml".to_string())
        );
    }

    #[test]
    fn tree_lists_group_vars_only_projects() {
        let structure = Structure {
            root: "/p".into(),
            group_vars: vec!["/p/group_vars/all.yml".into()],
            ..Structure::default()
        };
        let tree = structure.tree();
        assert!(tree.contains("group_vars (1)"));
        assert!(!tree.contains("no Ansible structure detected"));
    }

    #[test]
    fn directory_matching_requires_path_segments() {
        assert!(is_playbook_candidate("mygroup_vars/all.yml"));
        assert!(is_playbook_candidate("notmolecule/x.yml"));
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.add_file("/p/mygroup_vars/all.yml", "a: 1\n");
        mock.add_file("/p/notmolecule/x.yml", "a: 1\n");
        let project = openidea_plugin::host::project_of("/p/site.yml").unwrap();
        let structure = Structure::detect(&project).unwrap();
        assert!(structure.group_vars.is_empty());
        assert!(structure.molecule.is_empty());
        assert!(structure.playbooks.contains(&"/p/mygroup_vars/all.yml".to_string()));
    }

    #[test]
    fn metadata_files_are_not_playbook_candidates() {
        assert!(!is_playbook_candidate("requirements.yml"));
        assert!(!is_playbook_candidate("galaxy.yaml"));
        assert!(!is_playbook_candidate("hosts.yml"));
        assert!(!is_playbook_candidate("inventory.yml"));
        assert!(is_playbook_candidate("site.yml"));
    }

    #[test]
    fn collection_identity_does_not_guess_from_arbitrary_paths() {
        let mock = MockHost::install();
        mock.add_project("/Users/me/proj");
        let project = openidea_plugin::host::project_of("/Users/me/proj/site.yml").unwrap();
        assert_eq!(collection_identity(&project, "/Users/me/proj"), None);
    }

    #[test]
    fn galaxy_metadata_ignores_comments_and_block_scalars() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.add_file(
            "/p/galaxy.yml",
            "namespace: acme\nname: tools # collection name\ndescription: |\n  name: fake\n",
        );
        let project = openidea_plugin::host::project_of("/p/site.yml").unwrap();
        assert_eq!(
            collection_identity(&project, "/p"),
            Some(("acme".into(), "tools".into()))
        );
    }

    #[test]
    fn detects_roles_vars_and_collections() {
        let mock = MockHost::install();
        mock.add_project("/p");
        mock.add_file("/p/site.yml", "- hosts: all\n");
        mock.add_file("/p/group_vars/all.yml", "a: 1\n");
        mock.add_file("/p/roles/web/tasks/main.yml", "- debug:\n");
        mock.add_file(
            "/p/collections/ansible_collections/acme/tools/plugins/modules/widget.py",
            "DOCUMENTATION = r'''\nmodule: widget\nshort_description: A widget\n'''\n",
        );
        let project = openidea_plugin::host::project_of("/p/site.yml").unwrap();
        let structure = Structure::detect(&project).unwrap();
        assert_eq!(structure.group_vars, vec!["/p/group_vars/all.yml"]);
        assert_eq!(structure.roles.len(), 1);
        assert_eq!(structure.roles[0].name, "web");
        assert_eq!(structure.collections[0].fqcn(), "acme.tools");
        assert_eq!(structure.module_sources.len(), 1);
        assert_eq!(structure.module_sources[0].1.as_deref(), Some("acme.tools"));
    }
}

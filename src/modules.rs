//! Documentation for Ansible modules and their parameters.
//!
//! The most common built-in and popular collection modules carry a compact
//! description here so the IDE works offline. Modules of collections in the
//! open project are read from their Python `DOCUMENTATION` block, and
//! `ansible-doc` is used by the module-documentation command when available.

use crate::yaml_scan;

#[derive(Clone, Copy, Debug)]
pub struct Module {
    pub name: &'static str,
    pub summary: &'static str,
    pub description: &'static str,
    /// (name, description, required)
    pub params: &'static [(&'static str, &'static str, bool)],
}

/// One documented module parameter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParamDoc {
    pub name: String,
    pub description: String,
    pub required: bool,
    pub ty: String,
    pub default: Option<String>,
    pub choices: Vec<String>,
    pub aliases: Vec<String>,
}

/// A module known to the editor: built in, shipped by a collection, or a
/// local `library/` module.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModuleDoc {
    pub name: String,
    pub fqcn: String,
    pub summary: String,
    pub description: String,
    pub params: Vec<ParamDoc>,
    /// File the documentation came from, for collection/local modules.
    pub source: Option<String>,
}

/// The modules of one project: built-ins plus discovered collection modules.
#[derive(Clone, Debug, Default)]
pub struct ModuleRegistry {
    docs: Vec<ModuleDoc>,
}

pub static MODULES: &[Module] = &[
    Module {
        name: "copy",
        summary: "Copy files to remote locations",
        description: "Copies a file from the controller to the managed host, or writes inline `content`.",
        params: &[
            ("src", "Local path of the file to copy.", false),
            ("dest", "Remote absolute path (or directory).", true),
            ("content", "Inline content instead of `src`.", false),
            ("mode", "Permissions, e.g. `0644` or `u=rw,g=r`.", false),
            ("owner", "Owner of the file.", false),
            ("group", "Group of the file.", false),
            ("backup", "Create a backup before overwriting.", false),
            ("remote_src", "`src` is on the managed host.", false),
            (
                "validate",
                "Command used to validate the file before moving it.",
                false,
            ),
        ],
    },
    Module {
        name: "file",
        summary: "Manage files and file properties",
        description: "Sets attributes of files, symlinks and directories, or removes them.",
        params: &[
            ("path", "Path to the file.", true),
            (
                "state",
                "`file`, `directory`, `link`, `hard`, `touch` or `absent`.",
                false,
            ),
            ("mode", "Permissions.", false),
            ("owner", "Owner.", false),
            ("group", "Group.", false),
            ("src", "Source for `state=link`/`hard`.", false),
            ("recurse", "Recurse into directories.", false),
            ("force", "Force link creation.", false),
            ("backup", "Back up an existing file.", false),
        ],
    },
    Module {
        name: "template",
        summary: "Template a file out to a target host",
        description: "Renders a Jinja2 template and copies the result to the managed host.",
        params: &[
            ("src", "Local Jinja2 template.", true),
            ("dest", "Remote path.", true),
            ("mode", "Permissions.", false),
            ("owner", "Owner.", false),
            ("group", "Group.", false),
            ("backup", "Back up the destination.", false),
            ("validate", "Validation command.", false),
            ("variable_start_string", "Override `{{`.", false),
            ("variable_end_string", "Override `}}`.", false),
        ],
    },
    Module {
        name: "command",
        summary: "Execute commands on targets",
        description: "Runs a command on the managed host; no shell expansion.",
        params: &[
            ("cmd", "Command to run.", false),
            ("argv", "Command as a list.", false),
            ("chdir", "Change into this directory first.", false),
            ("creates", "Skip if this path exists.", false),
            ("removes", "Only run if this path exists.", false),
            ("executable", "Shell/executable to use.", false),
            ("stdin", "Data passed to stdin.", false),
            ("warn", "Enable task warnings.", false),
        ],
    },
    Module {
        name: "shell",
        summary: "Execute shell commands on targets",
        description: "Runs a command through `/bin/sh`, allowing redirection and pipes.",
        params: &[
            ("cmd", "Shell command.", false),
            ("chdir", "Working directory.", false),
            ("creates", "Skip if this path exists.", false),
            ("removes", "Only run if this path exists.", false),
            ("executable", "Shell to use.", false),
            ("stdin", "Data passed to stdin.", false),
        ],
    },
    Module {
        name: "package",
        summary: "Generic package manager",
        description: "Installs or removes packages with the target's package manager.",
        params: &[
            ("name", "Package name(s).", true),
            ("state", "`present`, `absent`, `latest`.", false),
            ("use", "Package manager to use.", false),
            ("enablerepo", "Repositories to enable.", false),
            ("disablerepo", "Repositories to disable.", false),
        ],
    },
    Module {
        name: "apt",
        summary: "Manages apt-packages",
        description: "Manages Debian/Ubuntu packages.",
        params: &[
            ("name", "Package name(s).", false),
            (
                "state",
                "`present`, `absent`, `latest`, `build-dep`.",
                false,
            ),
            ("update_cache", "Run `apt-get update` first.", false),
            (
                "cache_valid_time",
                "Skip update when the cache is younger.",
                false,
            ),
            ("purge", "Purge config files when removing.", false),
            ("autoremove", "Remove unused dependencies.", false),
            ("deb", "Path to a .deb file.", false),
        ],
    },
    Module {
        name: "dnf",
        summary: "Manages packages with dnf",
        description: "Manages RPM packages on Fedora/RHEL.",
        params: &[
            ("name", "Package name(s).", false),
            ("state", "`present`, `absent`, `latest`.", false),
            ("enablerepo", "Repositories to enable.", false),
            ("disablerepo", "Repositories to disable.", false),
            ("update_cache", "Update the metadata cache.", false),
        ],
    },
    Module {
        name: "yum",
        summary: "Manages packages with yum",
        description: "Manages RPM packages (yum).",
        params: &[
            ("name", "Package name(s).", false),
            ("state", "`present`, `absent`, `latest`.", false),
            ("enablerepo", "Repositories to enable.", false),
            ("disablerepo", "Repositories to disable.", false),
            ("update_cache", "Update the metadata cache.", false),
        ],
    },
    Module {
        name: "service",
        summary: "Manage services",
        description: "Starts, stops and enables services.",
        params: &[
            ("name", "Service name.", true),
            (
                "state",
                "`started`, `stopped`, `restarted`, `reloaded`.",
                false,
            ),
            ("enabled", "Enable at boot.", false),
            (
                "pattern",
                "Status pattern when the init script is broken.",
                false,
            ),
            ("arguments", "Extra arguments.", false),
            ("daemon_reload", "Reload systemd before acting.", false),
        ],
    },
    Module {
        name: "systemd",
        summary: "Manage systemd units",
        description: "Manages systemd services, timers and other units.",
        params: &[
            ("name", "Unit name.", true),
            (
                "state",
                "`started`, `stopped`, `restarted`, `reloaded`.",
                false,
            ),
            ("enabled", "Enable at boot.", false),
            ("daemon_reload", "Run `systemctl daemon-reload`.", false),
            ("masked", "Mask or unmask the unit.", false),
        ],
    },
    Module {
        name: "user",
        summary: "Manage user accounts",
        description: "Creates, modifies and removes user accounts.",
        params: &[
            ("name", "User name.", true),
            ("state", "`present` or `absent`.", false),
            ("groups", "Supplementary groups.", false),
            ("append", "Append groups instead of replacing.", false),
            ("shell", "Login shell.", false),
            ("home", "Home directory.", false),
            ("uid", "User id.", false),
            ("gid", "Primary group.", false),
            ("password", "Hashed password.", false),
            ("generate_ssh_key", "Create an SSH key.", false),
        ],
    },
    Module {
        name: "group",
        summary: "Manage groups",
        description: "Creates, modifies and removes groups.",
        params: &[
            ("name", "Group name.", true),
            ("state", "`present` or `absent`.", false),
            ("gid", "Group id.", false),
            ("system", "Create a system group.", false),
        ],
    },
    Module {
        name: "lineinfile",
        summary: "Manage lines in text files",
        description: "Ensures a line is present in or absent from a file.",
        params: &[
            ("path", "File to edit.", true),
            ("line", "Line to ensure.", false),
            ("regexp", "Regexp to replace.", false),
            ("state", "`present` or `absent`.", false),
            ("insertafter", "Insert after this regexp/EOF.", false),
            ("insertbefore", "Insert before this regexp/BOF.", false),
            ("create", "Create the file when missing.", false),
            ("backup", "Back up the file.", false),
            ("mode", "Permissions of a created file.", false),
        ],
    },
    Module {
        name: "blockinfile",
        summary: "Insert/update/remove a block of lines",
        description: "Manages a marked block of text in a file.",
        params: &[
            ("path", "File to edit.", true),
            ("block", "Block content.", false),
            ("marker", "Marker line template.", false),
            ("state", "`present` or `absent`.", false),
            ("insertafter", "Where to insert the block.", false),
            ("create", "Create the file when missing.", false),
            ("backup", "Back up the file.", false),
        ],
    },
    Module {
        name: "git",
        summary: "Deploy software (or files) from git",
        description: "Checks out a git repository.",
        params: &[
            ("repo", "Repository URL.", true),
            ("dest", "Checkout path.", true),
            ("version", "Branch, tag or commit.", false),
            ("update", "Update an existing checkout.", false),
            ("force", "Discard local changes.", false),
            ("depth", "Shallow clone depth.", false),
            ("clone", "Clone when absent.", false),
        ],
    },
    Module {
        name: "uri",
        summary: "Interacts with web services",
        description: "Sends HTTP requests.",
        params: &[
            ("url", "Request URL.", true),
            ("method", "HTTP method.", false),
            ("body", "Request body.", false),
            ("body_format", "`json`, `form-urlencoded`, `raw`.", false),
            ("headers", "Request headers (mapping).", false),
            ("status_code", "Accepted status codes.", false),
            ("return_content", "Return the body.", false),
            ("validate_certs", "Validate TLS certificates.", false),
        ],
    },
    Module {
        name: "get_url",
        summary: "Download files from HTTP/FTP",
        description: "Downloads a file from the network.",
        params: &[
            ("url", "Source URL.", true),
            ("dest", "Destination path.", true),
            ("mode", "Permissions.", false),
            ("checksum", "Checksum, e.g. `sha256:...`.", false),
            ("force", "Download even when present.", false),
            ("timeout", "Timeout in seconds.", false),
            ("headers", "Request headers.", false),
        ],
    },
    Module {
        name: "unarchive",
        summary: "Unpack an archive",
        description: "Extracts an archive on the managed host.",
        params: &[
            ("src", "Archive path.", true),
            ("dest", "Destination directory.", true),
            ("remote_src", "Archive is on the managed host.", false),
            ("creates", "Skip when this path exists.", false),
            ("mode", "Permissions.", false),
            ("owner", "Owner.", false),
        ],
    },
    Module {
        name: "archive",
        summary: "Create an archive",
        description: "Compresses files into an archive.",
        params: &[
            ("path", "Files/directories to archive.", true),
            ("dest", "Archive path.", true),
            ("format", "`gz`, `bz2`, `xz`, `zip`, `tar`.", false),
            ("exclude_path", "Paths to exclude.", false),
        ],
    },
    Module {
        name: "synchronize",
        summary: "A wrapper around rsync",
        description: "Synchronizes files with rsync.",
        params: &[
            ("src", "Source path.", true),
            ("dest", "Destination path.", true),
            ("mode", "`push` or `pull`.", false),
            ("delete", "Delete extraneous files.", false),
            ("rsync_opts", "Extra rsync options.", false),
        ],
    },
    Module {
        name: "debug",
        summary: "Print statements during execution",
        description: "Shows a message or a variable value.",
        params: &[
            ("msg", "Message to print.", false),
            ("var", "Variable to print.", false),
            ("verbosity", "Only print at this verbosity.", false),
        ],
    },
    Module {
        name: "set_fact",
        summary: "Set host facts from a task",
        description: "Defines variables for the current host. Keys below the module are the variable names.",
        params: &[
            ("key_value", "Any key: value pairs become variables.", false),
            ("cacheable", "Store in the fact cache.", false),
        ],
    },
    Module {
        name: "include_tasks",
        summary: "Dynamically include a task list",
        description: "Includes a task file at runtime.",
        params: &[
            ("file", "Task file to include.", false),
            ("apply", "Keywords applied to included tasks.", false),
        ],
    },
    Module {
        name: "import_tasks",
        summary: "Statically import a task list",
        description: "Imports a task file at parse time.",
        params: &[
            ("file", "Task file to import.", false),
            ("apply", "Keywords applied to imported tasks.", false),
        ],
    },
    Module {
        name: "include_role",
        summary: "Load and execute a role",
        description: "Includes a role at runtime.",
        params: &[
            ("name", "Role name.", true),
            ("tasks_from", "Task file to run.", false),
            ("vars_from", "Vars file to load.", false),
            ("defaults_from", "Defaults file to load.", false),
            ("apply", "Keywords applied to the role.", false),
        ],
    },
    Module {
        name: "import_role",
        summary: "Import a role statically",
        description: "Imports a role at parse time.",
        params: &[
            ("name", "Role name.", true),
            ("tasks_from", "Task file.", false),
            ("vars_from", "Vars file.", false),
            ("defaults_from", "Defaults file.", false),
        ],
    },
    Module {
        name: "include_vars",
        summary: "Load variables from files",
        description: "Loads variables from YAML/JSON files at runtime.",
        params: &[
            ("file", "File to load.", false),
            ("dir", "Directory to load.", false),
            ("name", "Name under which to store a mapping.", false),
            ("depth", "Recursion depth.", false),
            ("extensions", "File extensions to load.", false),
        ],
    },
    Module {
        name: "assert",
        summary: "Assert given expressions are true",
        description: "Fails when a condition is false.",
        params: &[
            ("that", "Conditions (list or string).", true),
            ("msg", "Message on failure.", false),
            ("fail_msg", "Failure message.", false),
            ("success_msg", "Success message.", false),
            ("quiet", "No success message.", false),
        ],
    },
    Module {
        name: "fail",
        summary: "Fail with a custom message",
        description: "Aborts the play with a message.",
        params: &[("msg", "Failure message.", false)],
    },
    Module {
        name: "wait_for",
        summary: "Wait for a condition",
        description: "Waits for a port, file or connection.",
        params: &[
            ("path", "Wait for this file.", false),
            ("port", "Wait for this port.", false),
            ("host", "Host to check.", false),
            ("timeout", "Timeout in seconds.", false),
            (
                "state",
                "`started`, `stopped`, `present`, `absent`, `drained`.",
                false,
            ),
            ("delay", "Initial delay.", false),
        ],
    },
    Module {
        name: "stat",
        summary: "Retrieve file or filesystem status",
        description: "Returns information about a path.",
        params: &[
            ("path", "Path to inspect.", true),
            ("get_checksum", "Compute a checksum.", false),
            ("follow", "Follow symlinks.", false),
        ],
    },
    Module {
        name: "slurp",
        summary: "Slurps a file from remote nodes",
        description: "Reads a remote file as base64.",
        params: &[("src", "Remote file.", true)],
    },
    Module {
        name: "find",
        summary: "Return a list of files based on criteria",
        description: "Finds files under paths.",
        params: &[
            ("paths", "Paths to search.", true),
            ("patterns", "Filename patterns.", false),
            ("recurse", "Recurse.", false),
            ("file_type", "`file`, `directory`, `link`.", false),
            ("age", "Age filter.", false),
            ("size", "Size filter.", false),
        ],
    },
    Module {
        name: "fetch",
        summary: "Fetch files from remote nodes",
        description: "Copies a remote file to the controller.",
        params: &[
            ("src", "Remote file.", true),
            ("dest", "Local destination.", true),
            ("flat", "Store without host directories.", false),
        ],
    },
    Module {
        name: "mount",
        summary: "Control active and configured mounts",
        description: "Manages mount points and `/etc/fstab`.",
        params: &[
            ("path", "Mount point.", true),
            ("src", "Device.", false),
            ("fstype", "Filesystem type.", false),
            (
                "state",
                "`mounted`, `unmounted`, `present`, `absent`, `ephemeral`.",
                false,
            ),
            ("opts", "Mount options.", false),
            ("dump", "Dump value.", false),
            ("passno", "fsck order.", false),
        ],
    },
    Module {
        name: "cron",
        summary: "Manage cron.d and crontab entries",
        description: "Creates or removes cron jobs.",
        params: &[
            ("name", "Job name.", true),
            ("job", "Command.", false),
            ("minute", "Minute.", false),
            ("hour", "Hour.", false),
            ("day", "Day.", false),
            ("month", "Month.", false),
            ("weekday", "Weekday.", false),
            ("state", "`present` or `absent`.", false),
            ("user", "Crontab owner.", false),
        ],
    },
    Module {
        name: "hostname",
        summary: "Manage hostname",
        description: "Sets the system hostname.",
        params: &[("name", "Hostname.", true), ("use", "Strategy.", false)],
    },
    Module {
        name: "reboot",
        summary: "Reboot a machine",
        description: "Reboots and waits for it to come back.",
        params: &[
            ("reboot_timeout", "How long to wait.", false),
            ("connect_timeout", "Connection timeout.", false),
            ("test_command", "Command to test readiness.", false),
        ],
    },
    Module {
        name: "ping",
        summary: "Try to connect to host",
        description: "Checks connectivity and returns `pong`.",
        params: &[("data", "Returned data.", false)],
    },
    Module {
        name: "setup",
        summary: "Gathers facts about remote hosts",
        description: "Collects facts.",
        params: &[
            ("gather_subset", "Fact subsets.", false),
            ("filter", "Fact filter.", false),
        ],
    },
    Module {
        name: "meta",
        summary: "Execute Ansible actions",
        description: "Special actions such as flushing handlers.",
        params: &[
            ("flush_handlers", "Run pending handlers.", false),
            ("refresh_inventory", "Reload inventory.", false),
            ("clear_facts", "Clear gathered facts.", false),
            ("end_play", "End the play.", false),
        ],
    },
    Module {
        name: "pause",
        summary: "Pause a playbook",
        description: "Waits for a timeout or user input.",
        params: &[
            ("seconds", "Wait time.", false),
            ("prompt", "Prompt text.", false),
        ],
    },
    Module {
        name: "add_host",
        summary: "Add a host (and group) to inventory",
        description: "Adds hosts during a play.",
        params: &[
            ("name", "Hostname/address.", true),
            ("groups", "Groups.", false),
            ("ansible_host", "Connection address.", false),
            ("ansible_user", "Connection user.", false),
        ],
    },
    Module {
        name: "group_by",
        summary: "Create Ansible groups based on facts",
        description: "Creates groups from a key.",
        params: &[
            ("key", "Group key expression.", true),
            ("parents", "Parent groups.", false),
        ],
    },
    Module {
        name: "wait_for_connection",
        summary: "Wait until the remote system is reachable",
        description: "Waits for a connection after reboot.",
        params: &[
            ("timeout", "Timeout.", false),
            ("delay", "Initial delay.", false),
            ("sleep", "Delay between attempts.", false),
        ],
    },
    Module {
        name: "gather_facts",
        summary: "Gathers facts about remote hosts",
        description: "Runs the setup module for a host.",
        params: &[
            ("gather_subset", "Fact subsets.", false),
            ("parallel", "Gather in parallel.", false),
        ],
    },
    Module {
        name: "mysql_db",
        summary: "Add or remove MySQL databases",
        description: "Manages MySQL databases.",
        params: &[
            ("name", "Database name.", true),
            ("state", "`present`, `absent`, `dump`, `import`.", false),
            ("login_user", "User.", false),
            ("login_password", "Password.", false),
            ("login_host", "Host.", false),
        ],
    },
    Module {
        name: "mysql_user",
        summary: "Adds or removes a user from a MySQL database",
        description: "Manages MySQL users and grants.",
        params: &[
            ("name", "User name.", true),
            ("password", "Password.", false),
            ("priv", "Privileges.", false),
            ("state", "`present` or `absent`.", false),
            ("login_user", "Login user.", false),
            ("login_password", "Login password.", false),
        ],
    },
    Module {
        name: "postgresql_db",
        summary: "Add or remove PostgreSQL databases",
        description: "Manages PostgreSQL databases.",
        params: &[
            ("name", "Database name.", true),
            ("state", "`present`, `absent`, `dump`, `restore`.", false),
            ("login_user", "User.", false),
            ("login_password", "Password.", false),
            ("login_host", "Host.", false),
        ],
    },
    Module {
        name: "docker_container",
        summary: "Manage Docker containers",
        description: "Runs and configures containers.",
        params: &[
            ("name", "Container name.", true),
            ("image", "Image.", false),
            ("state", "`started`, `stopped`, `absent`, `present`.", false),
            ("ports", "Port mappings.", false),
            ("env", "Environment.", false),
            ("volumes", "Volumes.", false),
        ],
    },
    Module {
        name: "k8s",
        summary: "Manage Kubernetes objects",
        description: "Creates, patches or deletes Kubernetes resources.",
        params: &[
            ("api_version", "API version.", false),
            ("kind", "Object kind.", false),
            ("name", "Object name.", false),
            ("namespace", "Namespace.", false),
            ("state", "`present` or `absent`.", false),
            ("definition", "Inline object.", false),
            ("src", "Object file.", false),
        ],
    },
];

/// The canonical FQCN of a catalogue module.
pub fn fqcn_of(name: &str) -> String {
    match name {
        "docker_container" => "community.docker.docker_container".into(),
        "k8s" | "kubernetes" => "kubernetes.core.k8s".into(),
        "mysql_db" | "mysql_user" => format!("community.mysql.{name}"),
        "postgresql_db" => format!("community.postgresql.{name}"),
        _ => format!("ansible.builtin.{name}"),
    }
}

impl ModuleDoc {
    fn from_builtin(module: &Module) -> Self {
        ModuleDoc {
            name: module.name.to_string(),
            fqcn: fqcn_of(module.name),
            summary: module.summary.to_string(),
            description: module.description.to_string(),
            params: module
                .params
                .iter()
                .map(|(name, description, required)| ParamDoc {
                    name: (*name).to_string(),
                    description: (*description).to_string(),
                    required: *required,
                    ..ParamDoc::default()
                })
                .collect(),
            source: None,
        }
    }

    pub fn param(&self, name: &str) -> Option<&ParamDoc> {
        self.params
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
    }

    pub fn param_alias(&self, name: &str) -> Option<&ParamDoc> {
        self.params.iter().find(|p| {
            p.aliases
                .iter()
                .any(|alias| alias.eq_ignore_ascii_case(name))
        })
    }

    /// Markdown documentation for hover and commands.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("### {}\n\n", inline_code(&self.fqcn)));
        if !self.summary.is_empty() {
            out.push_str(&format!("{}\n\n", self.summary));
        }
        if !self.description.is_empty() && self.description != self.summary {
            out.push_str(&format!("{}\n\n", self.description));
        }
        if let Some(source) = &self.source {
            out.push_str(&format!("_Defined in {}._\n\n", inline_code(source)));
        }
        if self.params.is_empty() {
            out.push_str("_No parameters._\n");
        } else {
            out.push_str("**Parameters**\n\n");
            for p in &self.params {
                out.push_str(&format!("- **{}**", inline_code(&p.name)));
                let mut meta = Vec::new();
                if !p.ty.is_empty() {
                    meta.push(inline_code(&p.ty));
                }
                if p.required {
                    meta.push("required".to_string());
                }
                if !meta.is_empty() {
                    out.push_str(&format!(" ({})", meta.join(", ")));
                }
                if !p.description.is_empty() {
                    out.push_str(": ");
                    out.push_str(&p.description.replace('\n', "\n  "));
                }
                out.push('\n');
                if let Some(default) = &p.default {
                    out.push_str(&format!("  - Default: {}\n", inline_code(default)));
                }
                if !p.choices.is_empty() {
                    out.push_str(&format!(
                        "  - Choices: {}\n",
                        p.choices
                            .iter()
                            .map(|choice| inline_code(choice))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
            }
        }
        out
    }

    pub fn render_param(&self, name: &str) -> Option<String> {
        self.param(name).map(|p| {
            let mut out = format!(
                "### {}\n\n{}\n\n{}",
                inline_code(&format!("{}.{}", self.fqcn, p.name)),
                if p.required { "Required." } else { "Optional." },
                p.description
            );
            if !p.ty.is_empty() {
                out.push_str(&format!("\n\nType: {}", inline_code(&p.ty)));
            }
            if let Some(default) = &p.default {
                out.push_str(&format!("\n\nDefault: {}", inline_code(default)));
            }
            if !p.choices.is_empty() {
                out.push_str(&format!(
                    "\n\nChoices: {}",
                    p.choices
                        .iter()
                        .map(|c| inline_code(c))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            out
        })
    }
}

fn json_text(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => clean_ansible_text(text),
        serde_json::Value::Array(items) => items
            .iter()
            .map(json_text)
            .filter(|text| !text.is_empty())
            .collect::<Vec<_>>()
            .join("\n\n"),
        serde_json::Value::Null => String::new(),
        other => clean_ansible_text(&other.to_string()),
    }
}

fn json_plain_text(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Array(items) => items
            .iter()
            .map(json_plain_text)
            .filter(|text| !text.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn push_escaped_markdown(out: &mut String, ch: char) {
    match ch {
        '\\' => out.push_str("\\\\"),
        '`' => out.push_str("\\`"),
        '*' => out.push_str("\\*"),
        '_' => out.push_str("\\_"),
        '[' => out.push_str("\\["),
        ']' => out.push_str("\\]"),
        '<' => out.push_str("&lt;"),
        '>' => out.push_str("&gt;"),
        '#' => out.push_str("\\#"),
        '~' => out.push_str("\\~"),
        _ => out.push(ch),
    }
}

fn escape_markdown_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        push_escaped_markdown(&mut out, ch);
    }
    out
}

fn safe_doc_url(url: &str) -> Option<String> {
    let url = url.trim();
    if url.is_empty()
        || url
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return None;
    }
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return None;
    }
    let mut out = String::with_capacity(url.len());
    for ch in url.chars() {
        match ch {
            '(' => out.push_str("%28"),
            ')' => out.push_str("%29"),
            '\\' => out.push_str("%5C"),
            '<' => out.push_str("%3C"),
            '>' => out.push_str("%3E"),
            '"' => out.push_str("%22"),
            _ => out.push(ch),
        }
    }
    Some(out)
}

fn inline_code(text: &str) -> String {
    let max_run = text
        .split(|ch| ch != '`')
        .map(str::len)
        .max()
        .unwrap_or(0);
    let fence = "`".repeat(max_run + 1);
    if text.starts_with('`')
        || text.ends_with('`')
        || text.starts_with(' ')
        || text.ends_with(' ')
    {
        format!("{fence} {text} {fence}")
    } else {
        format!("{fence}{text}{fence}")
    }
}

fn find_markup_close(text: &str, from: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut i = from.min(bytes.len());
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b')' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn unescape_markup(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some(next @ (')' | '\\')) => out.push(next),
                Some(next) => {
                    out.push('\\');
                    out.push(next);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn clean_ansible_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut prev: Option<char> = None;
    let mut next_close: Option<usize> = None;
    let mut no_more_closers = false;
    while i < text.len() {
        let rest = &text[i..];
        let marker = if rest.starts_with("RV(") {
            Some("RV")
        } else {
            rest.chars()
                .next()
                .filter(|ch| {
                    matches!(
                        ch,
                        'M' | 'C' | 'I' | 'B' | 'V' | 'U' | 'L' | 'P' | 'R' | 'O' | 'E'
                    )
                })
                .filter(|_| rest.chars().nth(1) == Some('('))
                .map(|ch| &rest[..ch.len_utf8()])
        };
        let at_boundary = prev.is_none_or(|ch| !ch.is_alphanumeric() && ch != '_');
        if let Some(marker) = marker
            && at_boundary
        {
            let inner_start = i + marker.len() + 1;
            if !no_more_closers && next_close.is_none_or(|pos| pos < inner_start) {
                next_close = find_markup_close(text, inner_start);
                if next_close.is_none() {
                    no_more_closers = true;
                }
            }
            if let Some(close) = next_close.filter(|&pos| pos >= inner_start) {
                let inner = unescape_markup(&text[inner_start..close]);
                match marker {
                    "M" | "C" | "O" | "E" | "RV" => out.push_str(&inline_code(&inner)),
                    "I" => out.push_str(&format!("*{}*", escape_markdown_text(&inner))),
                    "B" => out.push_str(&format!("**{}**", escape_markdown_text(&inner))),
                    "V" | "U" => out.push_str(&escape_markdown_text(&inner)),
                    "L" => {
                        if let Some((label, url)) = inner.split_once(',') {
                            let label = escape_markdown_text(label.trim());
                            if let Some(url) = safe_doc_url(url) {
                                out.push_str(&format!("[{label}]({url})"));
                            } else {
                                out.push_str(&label);
                                if !url.trim().is_empty() {
                                    out.push_str(&format!(
                                        " ({})",
                                        escape_markdown_text(url.trim())
                                    ));
                                }
                            }
                        } else {
                            out.push_str(&escape_markdown_text(&inner));
                        }
                    }
                    "P" => {
                        let word = inner.split('#').next().unwrap_or(&inner).trim();
                        out.push_str(&inline_code(word));
                    }
                    "R" => {
                        let word = inner.split(',').next().unwrap_or(&inner).trim();
                        out.push_str(&inline_code(word));
                    }
                    _ => out.push_str(&escape_markdown_text(&inner)),
                }
                i = close + 1;
                prev = Some(')');
                continue;
            }
        }
        let ch = rest.chars().next().unwrap();
        push_escaped_markdown(&mut out, ch);
        i += ch.len_utf8();
        prev = Some(ch);
    }
    out
}

impl ModuleDoc {
    pub fn from_ansible_doc_json(requested: &str, output: &str) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_str(output).ok()?;
        let object = value.as_object()?;
        let (key, entry) = object
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(requested))
            .or_else(|| object.iter().next())?;
        let doc = entry.get("doc")?;
        let fqcn = doc
            .get("module")
            .and_then(|value| value.as_str())
            .filter(|name| name.contains('.'))
            .map(str::to_string)
            .unwrap_or_else(|| {
                if requested.contains('.') {
                    requested.to_string()
                } else {
                    key.clone()
                }
            });
        let name = fqcn.rsplit('.').next().unwrap_or(requested).to_string();
        let summary = doc
            .get("short_description")
            .map(json_text)
            .unwrap_or_default();
        let description = doc.get("description").map(json_text).unwrap_or_default();
        let mut params = Vec::new();
        if let Some(options) = doc.get("options").and_then(|value| value.as_object()) {
            for (param_name, info) in options {
                let Some(info) = info.as_object() else {
                    continue;
                };
                let description = info.get("description").map(json_text).unwrap_or_default();
                let required = info
                    .get("required")
                    .and_then(|value| value.as_bool())
                    .unwrap_or(false);
                let ty = info
                    .get("type")
                    .and_then(|value| value.as_str())
                    .unwrap_or("")
                    .to_string();
                let default = info
                    .get("default")
                    .filter(|value| !value.is_null())
                    .map(json_plain_text)
                    .filter(|value| !value.is_empty());
                let choices = info
                    .get("choices")
                    .and_then(|value| value.as_array())
                    .map(|items| items.iter().map(json_plain_text).collect())
                    .unwrap_or_default();
                let aliases = info
                    .get("aliases")
                    .and_then(|value| value.as_array())
                    .map(|items| items.iter().map(json_plain_text).collect())
                    .unwrap_or_default();
                params.push(ParamDoc {
                    name: param_name.clone(),
                    description,
                    required,
                    ty,
                    default,
                    choices,
                    aliases,
                });
            }
        }
        Some(ModuleDoc {
            name,
            fqcn,
            summary,
            description,
            params,
            source: Some("ansible-doc".into()),
        })
    }

    pub fn from_online_html(requested: &str, html: &str) -> Option<Self> {
        let title = extract_between(html, "<title>", "</title>")
            .map(html_text)
            .unwrap_or_default();
        let mut fqcn = if requested.contains('.') {
            requested.to_string()
        } else {
            format!("ansible.builtin.{requested}")
        };
        let mut summary = String::new();
        if let Some((left, right)) = title.split_once(" module") {
            if left.contains('.') {
                fqcn = left.trim().to_string();
            }
            let summary_text = right.trim_start_matches([' ', '–', '-', '—', ':']);
            summary = summary_text
                .split_once(" — ")
                .or_else(|| summary_text.split_once(" – "))
                .map(|(summary, _)| summary)
                .unwrap_or(summary_text)
                .trim()
                .to_string();
        }
        let description = extract_between(html, "<section id=\"synopsis\">", "</section>")
            .map(|section| {
                let mut paragraphs = Vec::new();
                let mut rest = section;
                while let Some(start) = rest.find("<p>") {
                    rest = &rest[start + 3..];
                    let Some(end) = rest.find("</p>") else { break };
                    let text = html_text(&rest[..end]);
                    if !text.is_empty() {
                        paragraphs.push(text);
                    }
                    rest = &rest[end + 4..];
                }
                paragraphs.join("\n\n")
            })
            .unwrap_or_default();
        summary = escape_markdown_text(&summary);
        let description = escape_markdown_text(&description);
        if summary.is_empty() {
            summary = description
                .lines()
                .next()
                .unwrap_or("")
                .chars()
                .take(120)
                .collect();
        }
        let mut params = Vec::new();
        if let Some(section) = extract_between(html, "<section id=\"parameters\">", "</section>") {
            let mut rest = section;
            while let Some(row_start) = rest.find("<tr class=\"row-") {
                rest = &rest[row_start..];
                let row_end = rest.find("</tr>").unwrap_or(rest.len());
                let row = &rest[..row_end];
                rest = &rest[row_end..];
                let cells: Vec<&str> = row.split("<td").skip(1).collect();
                if cells.len() < 2 {
                    continue;
                }
                let first = cells[0];
                let second = cells[1];
                let name = extract_between(first, "ansible-option-title", "</p>")
                    .and_then(|chunk| extract_between(chunk, "<strong>", "</strong>"))
                    .map(html_text)
                    .unwrap_or_default();
                if name.is_empty() {
                    continue;
                }
                let required = first.contains("ansible-option-required");
                let ty = extract_between(first, "ansible-option-type\">", "</span>")
                    .map(html_text)
                    .unwrap_or_default();
                let description_cut = ["ansible-option-choices", "ansible-option-default"]
                    .iter()
                    .filter_map(|marker| find_option_marker(second, marker))
                    .min()
                    .unwrap_or(second.len());
                let description = html_text(
                    second[..description_cut]
                        .split_once('>')
                        .map(|(_, content)| content)
                        .unwrap_or(&second[..description_cut]),
                );
                let description = escape_markdown_text(
                    description
                        .replace("Permalink to this option", "")
                        .trim(),
                );
                let choices = find_option_marker(second, "ansible-option-choices")
                    .map(|start| {
                        let rest = &second[start..];
                        let rest = rest.find('>').map(|p| &rest[p + 1..]).unwrap_or(rest);
                        let end = [
                            rest.find("</ul>").map(|pos| pos + 5),
                            find_option_marker(rest, "ansible-option-default"),
                        ]
                        .into_iter()
                        .flatten()
                        .min()
                        .unwrap_or(rest.len());
                        extract_html_list_items(&rest[..end])
                    })
                    .unwrap_or_default();
                let default = find_option_marker(second, "ansible-option-default")
                    .map(|start| {
                        let rest = &second[start..];
                        let rest = rest.find('>').map(|p| &rest[p + 1..]).unwrap_or(rest);
                        let end = [
                            rest.find("</p>"),
                            rest.find("</td>"),
                            find_option_marker(rest, "ansible-option-choices"),
                        ]
                        .into_iter()
                        .flatten()
                        .min()
                        .unwrap_or(rest.len());
                        let text = html_text(&rest[..end]);
                        text.strip_prefix("Default:")
                            .unwrap_or(&text)
                            .trim()
                            .to_string()
                    })
                    .filter(|value| !value.is_empty());
                params.push(ParamDoc {
                    name,
                    description,
                    required,
                    ty,
                    default,
                    choices,
                    aliases: Vec::new(),
                });
            }
        }
        if summary.is_empty() && description.is_empty() && params.is_empty() {
            return None;
        }
        let name = fqcn.rsplit('.').next().unwrap_or(&fqcn).to_string();
        Some(ModuleDoc {
            name,
            fqcn,
            summary,
            description,
            params,
            source: Some("docs.ansible.com".into()),
        })
    }
}

fn find_option_marker(text: &str, marker: &str) -> Option<usize> {
    let mut search = 0;
    while let Some(offset) = text[search..].find(marker) {
        let pos = search + offset;
        let after = text.as_bytes().get(pos + marker.len()).copied();
        if !matches!(after, Some(b) if b == b'-' || b == b'_' || b.is_ascii_alphanumeric()) {
            return Some(pos);
        }
        search = pos + marker.len();
    }
    None
}

fn extract_html_list_items(fragment: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = fragment;
    while let Some(start) = rest.find("<li") {
        let after = &rest[start..];
        let Some(open_end) = after.find('>') else {
            break;
        };
        let content = &after[open_end + 1..];
        let Some(close) = content.find("</li>") else {
            break;
        };
        let text = html_text(&content[..close]).replace("← (default)", "");
        let text = text.trim().to_string();
        if !text.is_empty() {
            out.push(text);
        }
        rest = &content[close + 5..];
    }
    out
}

fn extract_between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let start = text.find(start)? + start.len();
    let rest = &text[start..];
    let end = rest.find(end)?;
    Some(&rest[..end])
}

fn decode_html_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" | "#39" => Some('\''),
        "nbsp" => Some(' '),
        "mdash" => Some('—'),
        "ndash" => Some('–'),
        "hellip" => Some('…'),
        "ldquo" => Some('“'),
        "rdquo" => Some('”'),
        _ if entity.starts_with("#x") || entity.starts_with("#X") => {
            u32::from_str_radix(&entity[2..], 16)
                .ok()
                .and_then(char::from_u32)
        }
        _ if entity.starts_with('#') => entity[1..]
            .parse::<u32>()
            .ok()
            .and_then(char::from_u32),
        _ => None,
    }
}

fn decode_html_entities(input: &str) -> String {
    const MAX_ENTITY_BYTES: usize = 32;
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if bytes[i] == b'&' {
            let mut semi = None;
            for offset in 0..MAX_ENTITY_BYTES {
                let index = i + 1 + offset;
                if index >= bytes.len() {
                    break;
                }
                if bytes[index] == b';' {
                    semi = Some(offset);
                    break;
                }
            }
            if let Some(offset) = semi {
                let entity = &input[i + 1..i + 1 + offset];
                if let Some(ch) = decode_html_entity(entity) {
                    out.push(ch);
                    i += offset + 2;
                    continue;
                }
            }
            out.push('&');
            i += 1;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn html_text(fragment: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for ch in fragment.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    let out = decode_html_entities(&out);
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl ModuleRegistry {
    /// Built-in and popular collection modules, without project discovery.
    pub fn new() -> Self {
        Self {
            docs: MODULES.iter().map(ModuleDoc::from_builtin).collect(),
        }
    }

    pub fn all(&self) -> &[ModuleDoc] {
        &self.docs
    }

    pub fn contains(&self, fqcn: &str) -> bool {
        self.docs.iter().any(|d| d.fqcn.eq_ignore_ascii_case(fqcn))
    }

    /// Adds one module unless its FQCN is already known.
    pub fn add(&mut self, doc: ModuleDoc) {
        if doc.name.is_empty() || self.contains(&doc.fqcn) {
            return;
        }
        self.docs.push(doc);
    }

    /// Resolves a module name: an exact FQCN, or a short name (`ansible.builtin`
    /// first, then a unique collection module).
    pub fn find(&self, name: &str) -> Option<&ModuleDoc> {
        let name = name.trim();
        if name.is_empty() {
            return None;
        }
        if name.contains('.') {
            if let Some(doc) = self.docs.iter().find(|d| d.fqcn.eq_ignore_ascii_case(name)) {
                return Some(doc);
            }
            // `ansible.legacy.x` is the short-name namespace.
            if let Some(short) = name.strip_prefix("ansible.legacy.")
                && let Some(doc) = self.docs.iter().find(|d| {
                    d.fqcn
                        .eq_ignore_ascii_case(&format!("ansible.builtin.{short}"))
                })
            {
                return Some(doc);
            }
            return None;
        }
        if let Some(doc) = self
            .docs
            .iter()
            .find(|d| d.fqcn.starts_with("ansible.builtin.") && d.name.eq_ignore_ascii_case(name))
        {
            return Some(doc);
        }
        let mut matches = self
            .docs
            .iter()
            .filter(|d| d.name.eq_ignore_ascii_case(name));
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    }

    /// Reads a collection or role module from its Python source.
    pub fn add_python_module(&mut self, path: &str, text: &str, fqcn_base: Option<&str>) {
        if let Some(doc) = parse_python_module(path, text, fqcn_base) {
            self.add(doc);
        }
    }
}

/// Extracts the first `DOCUMENTATION = ...` string of an Ansible module.
pub fn python_documentation(text: &str) -> Option<String> {
    let lines: Vec<&str> = text.lines().collect();
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if !trimmed.starts_with("DOCUMENTATION") {
            continue;
        }
        let after = trimmed["DOCUMENTATION".len()..].trim_start();
        if !after.starts_with('=') {
            continue;
        }
        let mut line_index = index;
        let mut rest = after[1..].trim_start();
        if rest.is_empty() {
            line_index += 1;
            while line_index < lines.len() && lines[line_index].trim().is_empty() {
                line_index += 1;
            }
            if line_index >= lines.len() {
                return None;
            }
            rest = lines[line_index].trim_start();
        }
        rest = rest
            .strip_prefix('r')
            .or_else(|| rest.strip_prefix('R'))
            .unwrap_or(rest)
            .trim_start();
        let quote = if rest.starts_with("'''") {
            "'''"
        } else if rest.starts_with("\"\"\"") {
            "\"\"\""
        } else {
            continue;
        };
        let mut content = rest[3..].to_string();
        if let Some(end) = content.find(quote) {
            content.truncate(end);
            return Some(content);
        }
        for line in lines.iter().skip(line_index + 1) {
            if let Some(end) = line.find(quote) {
                content.push('\n');
                content.push_str(&line[..end]);
                return Some(content);
            }
            content.push('\n');
            content.push_str(line);
        }
        return Some(content);
    }
    None
}

fn unquote_yaml_scalar(value: &str) -> String {
    let value = value.trim();
    let bytes = value.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'' {
        return value[1..value.len() - 1].replace("''", "'");
    }
    if bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"' {
        let inner = &value[1..value.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    match next {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        'r' => out.push('\r'),
                        other => out.push(other),
                    }
                }
            } else {
                out.push(ch);
            }
        }
        return out;
    }
    value.to_string()
}

fn yaml_field_text(text: &str, key: &yaml_scan::KeyLine) -> String {
    if key.value.starts_with('|') || key.value.starts_with('>') {
        let lines: Vec<&str> = text.lines().collect();
        let mut parts = Vec::new();
        for line in lines.iter().skip(key.line + 1) {
            if line.trim().is_empty() {
                continue;
            }
            let indent = line.len() - line.trim_start().len();
            if indent <= key.indent {
                break;
            }
            parts.push(line.trim().to_string());
        }
        return parts.join(if key.value.starts_with('>') { " " } else { "\n" });
    }
    if !key.value.is_empty() {
        return unquote_yaml_scalar(&key.value);
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut items: Vec<String> = Vec::new();
    let mut current: Option<(String, usize)> = None;
    for line in lines.iter().skip(key.line + 1) {
        let code = crate::util::strip_comment(line);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let leading = code.trim_start();
        let is_item = leading.starts_with("- ");
        if is_item {
            if indent < key.indent {
                break;
            }
            if let Some((item, _)) = current.take() {
                items.push(item);
            }
            let item = leading.strip_prefix("- ").unwrap_or("").trim();
            current = (!item.is_empty()).then(|| (unquote_yaml_scalar(item), indent));
            continue;
        }
        if let Some((item, item_indent)) = current.as_mut() {
            if indent > *item_indent {
                item.push(' ');
                item.push_str(trimmed);
                continue;
            }
            let (item, _) = current.take().unwrap();
            items.push(item);
        }
        if indent <= key.indent {
            break;
        }
    }
    if let Some((item, _)) = current {
        items.push(item);
    }
    items.join("\n\n")
}

fn split_flow_list(value: &str) -> Vec<String> {
    let inner = value
        .trim()
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(value);
    let bytes = inner.as_bytes();
    let mut out = Vec::new();
    let mut start = 0;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    quote = None;
                }
            } else if b == b'\'' {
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
            b'\'' | b'"' => quote = Some(b),
            b',' => {
                let item = unquote_yaml_scalar(inner[start..i].trim());
                if !item.is_empty() {
                    out.push(item);
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let item = unquote_yaml_scalar(inner[start..].trim());
    if !item.is_empty() {
        out.push(item);
    }
    out
}

fn yaml_field_list(text: &str, key: &yaml_scan::KeyLine) -> Vec<String> {
    if key.value.starts_with('[') {
        return split_flow_list(&key.value);
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut items = Vec::new();
    for line in lines.iter().skip(key.line + 1) {
        let code = crate::util::strip_comment(line);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let leading = code.trim_start();
        let is_item = leading.starts_with("- ");
        if is_item {
            if indent < key.indent {
                break;
            }
            let item = unquote_yaml_scalar(leading.strip_prefix("- ").unwrap_or("").trim());
            if !item.is_empty() {
                items.push(item);
            }
            continue;
        }
        if indent <= key.indent {
            break;
        }
    }
    items
}

fn parse_python_module(path: &str, text: &str, fqcn_base: Option<&str>) -> Option<ModuleDoc> {
    let doc = python_documentation(text)?;
    let stem = path
        .rsplit('/')
        .next()?
        .strip_suffix(".py")
        .unwrap_or("module");
    let keys = yaml_scan::scan_keys(&doc);
    let top = keys.iter().map(|k| k.indent).min().unwrap_or(0);
    let name = keys
        .iter()
        .find(|k| k.indent == top && k.key == "module")
        .map(|k| yaml_field_text(&doc, k).trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| stem.to_string());
    let summary = keys
        .iter()
        .find(|k| k.indent == top && k.key == "short_description")
        .map(|k| clean_ansible_text(&yaml_field_text(&doc, k)))
        .unwrap_or_default();
    let description = keys
        .iter()
        .find(|k| k.indent == top && k.key == "description")
        .map(|k| clean_ansible_text(&yaml_field_text(&doc, k)))
        .unwrap_or_default();
    let fqcn = match fqcn_base {
        Some(base) => format!("{base}.{name}"),
        None => name.clone(),
    };
    let mut params: Vec<ParamDoc> = Vec::new();
    if let Some(options) = keys.iter().find(|k| k.indent == top && k.key == "options") {
        let options_end = keys
            .iter()
            .find(|k| k.line > options.line && k.indent <= options.indent)
            .map(|k| k.line)
            .unwrap_or(usize::MAX);
        let option_indent = keys
            .iter()
            .filter(|k| {
                k.indent > options.indent && k.line > options.line && k.line < options_end
            })
            .map(|k| k.indent)
            .min()
            .unwrap_or(options.indent + 2);
        for (i, key) in keys.iter().enumerate() {
            if key.line <= options.line
                || key.line >= options_end
                || key.indent != option_indent
            {
                continue;
            }
            if params.iter().any(|p| &p.name == &key.key) {
                continue;
            }
            let mut param = ParamDoc {
                name: key.key.clone(),
                ..ParamDoc::default()
            };
            let field_indent = keys
                .iter()
                .skip(i + 1)
                .take_while(|k| k.line < options_end && k.indent > option_indent)
                .map(|k| k.indent)
                .min();
            for field in keys.iter().skip(i + 1) {
                if field.line >= options_end || field.indent <= option_indent {
                    break;
                }
                if Some(field.indent) != field_indent {
                    continue;
                }
                match field.key.as_str() {
                    "description" => {
                        param.description =
                            clean_ansible_text(&yaml_field_text(&doc, field))
                    }
                    "required" => {
                        let value = yaml_field_text(&doc, field);
                        param.required = value.eq_ignore_ascii_case("true")
                            || value.eq_ignore_ascii_case("yes")
                    }
                    "type" => param.ty = yaml_field_text(&doc, field).trim().to_string(),
                    "default" => {
                        let value = yaml_field_text(&doc, field);
                        if !value.is_empty() {
                            param.default = Some(value);
                        }
                    }
                    "choices" => param.choices = yaml_field_list(&doc, field),
                    "aliases" => param.aliases = yaml_field_list(&doc, field),
                    _ => {}
                }
            }
            params.push(param);
        }
    }
    Some(ModuleDoc {
        name,
        fqcn,
        summary,
        description,
        params,
        source: Some(path.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_modules_by_short_name_and_fqdn() {
        let registry = ModuleRegistry::new();
        assert_eq!(registry.find("copy").unwrap().name, "copy");
        assert_eq!(registry.find("ansible.builtin.copy").unwrap().name, "copy");
        assert!(registry.find("does.not.exist").is_none());
        assert!(
            registry.find("community.general.copy").is_none(),
            "an FQDN never falls back to the built-in short name"
        );
    }

    #[test]
    fn catalogue_metadata_matches_ansible_defaults() {
        let registry = ModuleRegistry::new();
        assert!(!registry.find("fail").unwrap().param("msg").unwrap().required);
        assert!(
            !registry
                .find("include_tasks")
                .unwrap()
                .param("file")
                .unwrap()
                .required
        );
        assert!(
            !registry
                .find("import_tasks")
                .unwrap()
                .param("file")
                .unwrap()
                .required
        );
        let k8s = registry.find("k8s").unwrap();
        assert_eq!(k8s.fqcn, "kubernetes.core.k8s");
    }

    #[test]
    fn renders_parameters() {
        let registry = ModuleRegistry::new();
        let module = registry.find("copy").unwrap();
        let rendered = module.render();
        assert!(rendered.contains("- **`dest`** (required):"));
        assert!(!rendered.contains("| Parameter |"));
        assert!(module.render_param("mode").unwrap().contains("Optional"));
    }

    #[test]
    fn parses_current_ansible_doc_json() {
        let json = r#"{"ansible.builtin.copy":{"doc":{"module":"ansible.builtin.copy","short_description":"Copy files","description":["Copies M(ansible.builtin.copy) with C(content)."],"options":{"dest":{"description":["Destination path."],"required":true,"type":"path"},"state":{"description":"State.","choices":["present","absent"],"default":"present","type":"str"}}}}}"#;
        let doc = ModuleDoc::from_ansible_doc_json("copy", json).unwrap();
        assert_eq!(doc.name, "copy");
        assert_eq!(doc.fqcn, "ansible.builtin.copy");
        assert!(doc.summary.contains("Copy files"));
        assert!(doc.description.contains("`ansible.builtin.copy`"));
        let dest = doc.param("dest").unwrap();
        assert!(dest.required);
        assert_eq!(dest.ty, "path");
        let state = doc.param("state").unwrap();
        assert_eq!(state.choices, vec!["present", "absent"]);
        assert_eq!(state.default.as_deref(), Some("present"));
    }

    #[test]
    fn ansible_doc_json_choices_and_defaults_keep_literal_text() {
        let json = r#"{"ansible.builtin.copy":{"doc":{"module":"ansible.builtin.copy","short_description":"Copy","options":{"state":{"description":"State.","choices":["read_write","a*b"],"default":"read_write","type":"str"}}}}}"#;
        let doc = ModuleDoc::from_ansible_doc_json("copy", json).unwrap();
        let state = doc.param("state").unwrap();
        assert_eq!(state.choices, vec!["read_write", "a*b"]);
        assert_eq!(state.default.as_deref(), Some("read_write"));
        let rendered = doc.render_param("state").unwrap();
        assert!(rendered.contains("`read_write`"));
        assert!(!rendered.contains("read\\_write"));
    }

    #[test]
    fn parses_online_module_documentation_html() {
        let html = r#"<html><head><title>ansible.builtin.copy module – Copy files to remote locations — Ansible Community Documentation</title></head><body><section id="synopsis"><ul><li><p>Copies files to the target.</p></li></ul></section><section id="parameters"><table><tr class="row-odd"><td><div><p class="ansible-option-title" id="x"><strong>dest</strong></p><p class="ansible-option-type-line"><span class="ansible-option-type">path</span> / <span class="ansible-option-required">required</span></p></div></td><td><div><p>Destination path.</p></div></td></tr></table></section></body></html>"#;
        let doc = ModuleDoc::from_online_html("ansible.builtin.copy", html).unwrap();
        assert_eq!(doc.fqcn, "ansible.builtin.copy");
        assert!(doc.summary.contains("Copy files"));
        assert!(doc.description.contains("Copies files"));
        let dest = doc.param("dest").unwrap();
        assert!(dest.required);
        assert_eq!(dest.ty, "path");
        assert!(dest.description.contains("Destination path"));
    }

    #[test]
    fn python_module_options_stop_at_next_section() {
        let source = r#"
DOCUMENTATION = r'''
module: widget
short_description: Manage widgets
options:
  name:
    description: Widget name.
    type: str
attributes:
  action:
    description: Not a parameter.
  async:
    description: Also not a parameter.
'''
"#;
        let mut registry = ModuleRegistry::new();
        registry.add_python_module(
            "/p/ansible_collections/acme/tools/plugins/modules/widget.py",
            source,
            Some("acme.tools"),
        );
        let doc = registry.find("acme.tools.widget").unwrap();
        assert!(doc.param("name").is_some());
        assert!(doc.param("action").is_none());
        assert!(doc.param("async").is_none());
    }

    #[test]
    fn python_module_suboptions_do_not_overwrite_parent() {
        let source = r#"
DOCUMENTATION = r'''
module: widget
short_description: Manage widgets
options:
  config:
    description: Parent config.
    type: dict
    suboptions:
      enabled:
        description: Child flag.
        type: bool
        required: true
        default: false
'''
"#;
        let mut registry = ModuleRegistry::new();
        registry.add_python_module(
            "/p/ansible_collections/acme/tools/plugins/modules/widget.py",
            source,
            Some("acme.tools"),
        );
        let doc = registry.find("acme.tools.widget").unwrap();
        let config = doc.param("config").unwrap();
        assert_eq!(config.description, "Parent config.");
        assert_eq!(config.ty, "dict");
        assert!(!config.required);
        assert!(config.default.is_none());
    }

    #[test]
    fn python_module_unquotes_scalar_fields_and_strips_list_comments() {
        let source = r#"
DOCUMENTATION = r'''
module: "widget"
short_description: "Manage widgets"
description: 'Creates widgets.'
options:
  state:
    description: "Desired state." # trailing comment
    required: "true"
    type: "str"
    default: "present"
    choices:
      - "present" # first
      - 'absent'
'''
"#;
        let mut registry = ModuleRegistry::new();
        registry.add_python_module(
            "/p/ansible_collections/acme/tools/plugins/modules/widget.py",
            source,
            Some("acme.tools"),
        );
        let doc = registry.find("acme.tools.widget").unwrap();
        assert_eq!(doc.name, "widget");
        assert_eq!(doc.fqcn, "acme.tools.widget");
        assert_eq!(doc.summary, "Manage widgets");
        assert_eq!(doc.description, "Creates widgets.");
        let state = doc.param("state").unwrap();
        assert_eq!(state.description, "Desired state.");
        assert!(state.required);
        assert_eq!(state.ty, "str");
        assert_eq!(state.default.as_deref(), Some("present"));
        assert_eq!(state.choices, vec!["present", "absent"]);
    }

    #[test]
    fn python_module_reads_block_list_and_scalar_descriptions() {
        let source = r#"
DOCUMENTATION = r'''
module: widget
short_description: Manage widgets
description:
  - Creates widgets.
  - Removes widgets.
options:
  state:
    description:
      - Desired state.
    choices:
      - present
      - absent
    type: str
  note:
    description: |
      First line.
      Second line.
'''
"#;
        let mut registry = ModuleRegistry::new();
        registry.add_python_module(
            "/p/ansible_collections/acme/tools/plugins/modules/widget.py",
            source,
            Some("acme.tools"),
        );
        let doc = registry.find("acme.tools.widget").unwrap();
        assert!(doc.description.contains("Creates widgets."));
        assert!(doc.description.contains("Removes widgets."));
        let state = doc.param("state").unwrap();
        assert_eq!(state.description, "Desired state.");
        assert_eq!(state.choices, vec!["present", "absent"]);
        let note = doc.param("note").unwrap();
        assert!(note.description.contains("First line."));
        assert!(note.description.contains("Second line."));
    }

    #[test]
    fn module_doc_links_only_allow_http_and_https() {
        let cleaned = clean_ansible_text(
            "L(local,file:///etc/passwd) L(web,https://example.com/a-b) L(js,javascript:alert(1))",
        );
        assert!(!cleaned.contains("](file:"));
        assert!(!cleaned.contains("](javascript:"));
        assert!(cleaned.contains("local (file:///etc/passwd)"));
        assert!(cleaned.contains("[web](https://example.com/a-b)"));
    }

    #[test]
    fn unmatched_ansible_markup_is_scanned_linearly() {
        let input = "M(".repeat(50_000);
        assert_eq!(clean_ansible_text(&input), input);
        let text = "M(copy) then M(unclosed";
        assert_eq!(clean_ansible_text(text), "`copy` then M(unclosed");
    }

    #[test]
    fn untrusted_module_docs_are_escaped_before_markdown() {
        let source = r#"
DOCUMENTATION = r'''
module: widget
short_description: Manage <script>alert(1)</script> widgets
description:
  - "See [click](file:///etc/passwd) and <img src=x>."
options:
  name:
    description: "Bad [link](file:///tmp/x) <b>bold</b>"
'''
"#;
        let mut registry = ModuleRegistry::new();
        registry.add_python_module(
            "/p/ansible_collections/acme/tools/plugins/modules/widget.py",
            source,
            Some("acme.tools"),
        );
        let doc = registry.find("acme.tools.widget").unwrap();
        assert!(doc.summary.contains("&lt;script&gt;"));
        assert!(!doc.summary.contains("<script>"));
        assert!(doc.description.contains("\\[click\\](file:///etc/passwd)"));
        assert!(doc.description.contains("&lt;img"));
        let param = doc.param("name").unwrap();
        assert!(param.description.contains("\\[link\\]"));
        assert!(param.description.contains("&lt;b&gt;"));
        let rendered = doc.render();
        assert!(!rendered.contains("<script>"));
        assert!(!rendered.contains("<img"));
        assert!(!rendered.contains("<b>"));
    }

    #[test]
    fn html_entity_decoder_handles_long_and_unterminated_input() {
        let input = "&".repeat(10_000);
        assert_eq!(decode_html_entities(&input), input);
        let long = format!("&{};", "a".repeat(64));
        assert_eq!(decode_html_entities(&long), long);
        assert_eq!(decode_html_entities("&amp;lt;"), "&lt;");
    }

    #[test]
    fn online_html_decodes_entities_in_title_and_text() {
        let html = r#"<html><head><title>ansible.builtin.copy module – Copy files &mdash; Ansible Community Documentation</title></head><body><section id="synopsis"><p>Use &#64; and &amp;lt; safely.</p></section></body></html>"#;
        let doc = ModuleDoc::from_online_html("ansible.builtin.copy", html).unwrap();
        assert_eq!(doc.summary, "Copy files");
        assert!(doc.description.contains("@ and &lt; safely"));
    }

    #[test]
    fn online_html_parses_default_and_choices() {
        let html = r#"<html><head><title>ansible.builtin.copy module – Copy files — Ansible Community Documentation</title></head><body><section id="parameters"><table><tr class="row-odd"><td><div><p class="ansible-option-title"><strong>state</strong></p><p class="ansible-option-type-line"><span class="ansible-option-type">str</span></p></div></td><td><p>Desired state.</p><p class="ansible-option-choices">Choices:</p><ul class="simple"><li><p>present</p></li><li><p>absent</p></li></ul><p class="ansible-option-default">Default: present</p></td></tr></table></section></body></html>"#;
        let doc = ModuleDoc::from_online_html("ansible.builtin.copy", html).unwrap();
        let state = doc.param("state").unwrap();
        assert_eq!(state.description, "Desired state.");
        assert_eq!(state.choices, vec!["present", "absent"]);
        assert_eq!(state.default.as_deref(), Some("present"));
    }

    #[test]
    fn ansible_markup_requires_word_boundary_and_handles_p_r() {
        let text = "CPU(s) and M(copy) and P(plugin#lookup) and R(module, ref).";
        let cleaned = clean_ansible_text(text);
        assert!(cleaned.contains("CPU(s)"));
        assert!(cleaned.contains("`copy`"));
        assert!(cleaned.contains("`plugin`"));
        assert!(cleaned.contains("`module`"));
        assert!(!cleaned.contains("P("));
        assert!(!cleaned.contains("R("));
    }

    #[test]
    fn parameter_lists_keep_multiline_descriptions_readable() {
        let json = r#"{"ansible.builtin.copy":{"doc":{"module":"ansible.builtin.copy","short_description":"Copy","options":{"dest":{"description":["First line.","Second | line."],"type":"path"}}}}}"#;
        let doc = ModuleDoc::from_ansible_doc_json("copy", json).unwrap();
        let rendered = doc.render();
        assert!(
            rendered
                .contains("- **`dest`** (`path`): First line.\n  \n  Second | line.")
        );
        assert!(!rendered.contains("| Parameter |"));
        assert!(!rendered.contains("|---|"));
    }

    #[test]
    fn python_documentation_ignores_unrelated_later_strings() {
        let source = "DOCUMENTATION = None\nEXAMPLES = r'''\nunrelated\n'''\n";
        assert!(python_documentation(source).is_none());
        let source = "DOCUMENTATION = r'''\nmodule: widget\n'''\n";
        assert_eq!(
            python_documentation(source).as_deref(),
            Some("\nmodule: widget\n")
        );
    }

    #[test]
    fn reads_collection_module_documentation() {
        let source = r#"
DOCUMENTATION = r'''
---
module: widget
short_description: Manage widgets
description:
  - Creates and removes widgets.
options:
  name:
    description: Widget name.
    required: true
    type: str
  state:
    description: Desired state.
    choices: [present, absent]
    default: present
    type: str
'''

EXAMPLES = r'''
- name: Make a widget
  widget:
    name: demo
'''
"#;
        let mut registry = ModuleRegistry::new();
        registry.add_python_module(
            "/p/ansible_collections/acme/tools/plugins/modules/widget.py",
            source,
            Some("acme.tools"),
        );
        let doc = registry.find("acme.tools.widget").unwrap();
        assert_eq!(doc.summary, "Manage widgets");
        assert!(doc.param("name").unwrap().required);
        assert_eq!(
            doc.param("state").unwrap().choices,
            vec!["present", "absent"]
        );
        assert_eq!(
            doc.param("state").unwrap().default.as_deref(),
            Some("present")
        );
        assert!(registry.find("widget").is_some());
        assert!(
            registry
                .find("acme.tools.widget")
                .unwrap()
                .render()
                .contains("acme.tools.widget")
        );
    }

    #[test]
    fn python_docs_support_indentless_lists_and_continuations() {
        let source = r#"
DOCUMENTATION = r'''
module: widget
short_description: Manage widgets
options:
  src:
    description:
    - Local path.
      Continued line.
    choices:
    - "a,b"
    - c
    type: path
'''
"#;
        let mut registry = ModuleRegistry::new();
        registry.add_python_module(
            "/p/ansible_collections/acme/tools/plugins/modules/widget.py",
            source,
            Some("acme.tools"),
        );
        let doc = registry.find("acme.tools.widget").unwrap();
        let src = doc.param("src").unwrap();
        assert_eq!(src.description, "Local path. Continued line.");
        assert_eq!(src.choices, vec!["a,b", "c"]);
    }

    #[test]
    fn ansible_markup_handles_options_env_return_values_and_escaped_parens() {
        let cleaned = clean_ansible_text(
            "Use O(src), E(HOME), RV(result), and V(a\\)b).",
        );
        assert!(cleaned.contains("`src`"));
        assert!(cleaned.contains("`HOME`"));
        assert!(cleaned.contains("`result`"));
        assert!(cleaned.contains("a)b"));
        assert!(!cleaned.contains("O("));
        assert!(!cleaned.contains("RV("));
    }

    #[test]
    fn online_html_choices_keep_default_marked_item() {
        let html = r#"<html><head><title>ansible.builtin.copy module – Copy files — Ansible Community Documentation</title></head><body><section id="parameters"><table><tr class="row-odd"><td><div><p class="ansible-option-title"><strong>state</strong></p><p class="ansible-option-type-line"><span class="ansible-option-type">str</span></p></div></td><td><p>Desired state.</p><p class="ansible-option-choices">Choices:</p><ul class="simple"><li><p><code class="ansible-option-default-bold"><span class="pre">present</span></code> <span class="ansible-option-choices-default-mark">← (default)</span></p></li><li><p>absent</p></li></ul><p class="ansible-option-default">Default: present</p></td></tr></table></section></body></html>"#;
        let doc = ModuleDoc::from_online_html("ansible.builtin.copy", html).unwrap();
        let state = doc.param("state").unwrap();
        assert_eq!(state.choices, vec!["present", "absent"]);
        assert_eq!(state.default.as_deref(), Some("present"));
    }
}

//! Documentation for Ansible playbook and task keywords.
//!
//! These are the keys that surround module invocations (for example `when`,
//! `register`, `become` and `loop`) or describe plays and blocks. Modules
//! themselves live in [`crate::modules`].

#[derive(Clone, Copy, Debug)]
pub struct Keyword {
    pub name: &'static str,
    pub summary: &'static str,
    pub description: &'static str,
}

impl Keyword {
    pub fn render(&self) -> String {
        let mut out = format!("### `{}`\n\n", self.name);
        if !self.summary.is_empty() {
            out.push_str(&format!("{}\n\n", self.summary));
        }
        if !self.description.is_empty() && self.description != self.summary {
            out.push_str(&format!("{}\n\n", self.description));
        }
        out.push_str("_Ansible task/play keyword._\n");
        out
    }
}

pub static KEYWORDS: &[Keyword] = &[
    Keyword {
        name: "name",
        summary: "Human-readable name of the play, block or task.",
        description: "Shown in output and used by tools such as ansible-lint to identify the task.",
    },
    Keyword {
        name: "hosts",
        summary: "Host pattern the play applies to.",
        description: "An inventory group, host, wildcard or pattern such as `webservers:&production`.",
    },
    Keyword {
        name: "remote_user",
        summary: "User account used for the connection.",
        description: "Overrides the inventory or connection default for this play or task.",
    },
    Keyword {
        name: "connection",
        summary: "Connection plugin used to reach the target.",
        description: "Common values are `ssh`, `local`, `docker` and `winrm`.",
    },
    Keyword {
        name: "port",
        summary: "Port used by the connection plugin.",
        description: "For example the SSH port on the target host.",
    },
    Keyword {
        name: "gather_facts",
        summary: "Whether to gather facts before running the play.",
        description: "When true, Ansible runs the setup module for the matched hosts.",
    },
    Keyword {
        name: "gather_subset",
        summary: "Fact subsets to gather.",
        description: "A list such as `[all]`, `[network]` or `[!hardware]`.",
    },
    Keyword {
        name: "gather_timeout",
        summary: "Timeout in seconds for fact gathering.",
        description: "Applies to the setup module run by `gather_facts`.",
    },
    Keyword {
        name: "fact_path",
        summary: "Directory containing local fact files.",
        description: "`.fact` files there are read by the setup module.",
    },
    Keyword {
        name: "vars",
        summary: "Mapping of variables for the play, block or task.",
        description: "Variables defined here are visible to the enclosed tasks.",
    },
    Keyword {
        name: "vars_files",
        summary: "List of variable files to load.",
        description: "Each file is loaded in order before the play's tasks run.",
    },
    Keyword {
        name: "vars_prompt",
        summary: "Prompt for variables before the play starts.",
        description: "A list of prompts with `name`, `prompt`, `default` and `private` options.",
    },
    Keyword {
        name: "tasks",
        summary: "Ordered list of tasks to run.",
        description: "The main body of a play.",
    },
    Keyword {
        name: "pre_tasks",
        summary: "Tasks that run before roles and tasks.",
        description: "Useful for setup or notifications that must happen first.",
    },
    Keyword {
        name: "post_tasks",
        summary: "Tasks that run after roles and tasks.",
        description: "Runs after the main task list and handlers.",
    },
    Keyword {
        name: "handlers",
        summary: "List of handler tasks.",
        description: "Handlers run once when notified by a changed task.",
    },
    Keyword {
        name: "roles",
        summary: "Roles applied by the play.",
        description: "Entries may be a role name or a mapping with role variables and tags.",
    },
    Keyword {
        name: "collections",
        summary: "Collections searched for module and action names.",
        description: "Lets short module names resolve against the listed collections.",
    },
    Keyword {
        name: "module_defaults",
        summary: "Default arguments for modules.",
        description: "A mapping from module name or group to default parameters.",
    },
    Keyword {
        name: "any_errors_fatal",
        summary: "Stop the play when any host fails.",
        description: "Aborts the play for all hosts after the first fatal error.",
    },
    Keyword {
        name: "max_fail_percentage",
        summary: "Abort the play after this failure percentage.",
        description: "Compared against the number of hosts in the current batch.",
    },
    Keyword {
        name: "serial",
        summary: "Batch size for rolling execution.",
        description: "A number or percentage of hosts to run the play against at a time.",
    },
    Keyword {
        name: "strategy",
        summary: "Execution strategy for the play.",
        description: "Common values are `linear`, `free` and `host_pinned`.",
    },
    Keyword {
        name: "order",
        summary: "Order in which hosts are processed.",
        description: "One of `inventory`, `sorted`, `reverse_sorted` or `reverse_inventory`.",
    },
    Keyword {
        name: "force_handlers",
        summary: "Run notified handlers even after host failures.",
        description: "By default handlers do not run for a failed host.",
    },
    Keyword {
        name: "import_playbook",
        summary: "Import another playbook at parse time.",
        description: "Imports the plays of the referenced playbook into the current playbook.",
    },
    Keyword {
        name: "when",
        summary: "Conditional expression for running the task.",
        description: "The task runs only when the expression evaluates to true; a list is ANDed together.",
    },
    Keyword {
        name: "register",
        summary: "Store the task result in a variable.",
        description: "The registered variable contains keys such as `changed`, `failed`, `stdout` and `stderr`.",
    },
    Keyword {
        name: "notify",
        summary: "Handlers to notify when the task changes.",
        description: "Handlers run once at the end of the play when their name or listen topic is notified.",
    },
    Keyword {
        name: "listen",
        summary: "Topic a handler listens for.",
        description: "Allows `notify` to trigger a handler by topic rather than by task name.",
    },
    Keyword {
        name: "tags",
        summary: "Tags used to select tasks.",
        description: "Run or skip tagged work with `--tags` and `--skip-tags`.",
    },
    Keyword {
        name: "become",
        summary: "Run the task with privilege escalation.",
        description: "Typically enables sudo or another configured become method.",
    },
    Keyword {
        name: "become_user",
        summary: "User to become when privilege escalation is enabled.",
        description: "Defaults to `root` for most become plugins.",
    },
    Keyword {
        name: "become_method",
        summary: "Privilege escalation method.",
        description: "For example `sudo`, `su`, `doas` or `runas`.",
    },
    Keyword {
        name: "become_flags",
        summary: "Extra flags passed to the become method.",
        description: "For example `-H -S` for sudo.",
    },
    Keyword {
        name: "become_exe",
        summary: "Executable used for privilege escalation.",
        description: "Overrides the path of the become program.",
    },
    Keyword {
        name: "loop",
        summary: "Repeat the task for each item.",
        description: "The current item is available as `item` unless renamed with `loop_control.loop_var`.",
    },
    Keyword {
        name: "loop_control",
        summary: "Options controlling loop execution.",
        description: "Supports keys such as `loop_var`, `label`, `pause`, `index_var` and `extended`.",
    },
    Keyword {
        name: "with_items",
        summary: "Loop over a list of items (legacy syntax).",
        description: "Equivalent to `loop` with a flattened list; `with_*` forms are older loop syntax.",
    },
    Keyword {
        name: "with_list",
        summary: "Loop over a list of items (legacy syntax).",
        description: "Unlike `with_items`, nested lists are not flattened.",
    },
    Keyword {
        name: "with_dict",
        summary: "Loop over a mapping (legacy syntax).",
        description: "Each iteration exposes `key` and `value`.",
    },
    Keyword {
        name: "with_fileglob",
        summary: "Loop over files matching a glob (legacy syntax).",
        description: "Paths are matched on the controller.",
    },
    Keyword {
        name: "with_file",
        summary: "Loop over the contents of files (legacy syntax).",
        description: "Each iteration receives the contents of one file.",
    },
    Keyword {
        name: "with_sequence",
        summary: "Loop over a numeric sequence (legacy syntax).",
        description: "Generates numbers or formatted strings between start and end.",
    },
    Keyword {
        name: "with_subelements",
        summary: "Loop over a list and a nested subkey (legacy syntax).",
        description: "Each iteration exposes the parent item and the selected subelement.",
    },
    Keyword {
        name: "with_nested",
        summary: "Loop over the Cartesian product of lists (legacy syntax).",
        description: "Each iteration receives one item from every list.",
    },
    Keyword {
        name: "with_together",
        summary: "Loop over lists in parallel (legacy syntax).",
        description: "Zips the lists and stops at the longest one.",
    },
    Keyword {
        name: "with_first_found",
        summary: "Use the first matching file (legacy syntax).",
        description: "Loops over the first path that exists.",
    },
    Keyword {
        name: "with_indexed_items",
        summary: "Loop over items with their index (legacy syntax).",
        description: "Each iteration receives an `[index, item]` pair.",
    },
    Keyword {
        name: "with_lines",
        summary: "Loop over the lines of a command's output (legacy syntax).",
        description: "The command runs on the controller.",
    },
    Keyword {
        name: "delegate_to",
        summary: "Run the task on another host.",
        description: "The task executes on the delegated host while variables stay those of the original host.",
    },
    Keyword {
        name: "delegate_facts",
        summary: "Assign gathered facts to the delegated host.",
        description: "When true, facts are stored for the delegated host instead of the original host.",
    },
    Keyword {
        name: "run_once",
        summary: "Run the task once for the first host in the batch.",
        description: "The result is available to all hosts in the play.",
    },
    Keyword {
        name: "ignore_errors",
        summary: "Continue after the task fails.",
        description: "The task still reports failure but does not stop the play.",
    },
    Keyword {
        name: "ignore_unreachable",
        summary: "Continue after a host is unreachable.",
        description: "Prevents an unreachable result from failing the host.",
    },
    Keyword {
        name: "changed_when",
        summary: "Expression that overrides the changed status.",
        description: "A list of conditions is ORed; set to `false` to mark the task unchanged.",
    },
    Keyword {
        name: "failed_when",
        summary: "Expression that overrides the failure status.",
        description: "A list of conditions is ORed; set to `false` to prevent failure.",
    },
    Keyword {
        name: "until",
        summary: "Retry condition for the task.",
        description: "The task is retried until the expression is true or retries are exhausted.",
    },
    Keyword {
        name: "retries",
        summary: "Number of retries for an `until` loop.",
        description: "Defaults to three attempts when `until` is used.",
    },
    Keyword {
        name: "delay",
        summary: "Seconds to wait between retries.",
        description: "Used together with `until` and `retries`.",
    },
    Keyword {
        name: "check_mode",
        summary: "Force or prevent check mode for the task.",
        description: "`true` always simulates, `false` always applies changes.",
    },
    Keyword {
        name: "diff",
        summary: "Show differences when the task changes a file.",
        description: "Requests diff output from modules that support it.",
    },
    Keyword {
        name: "no_log",
        summary: "Hide task arguments and results from output.",
        description: "Useful for secrets; also suppresses logging of the task result.",
    },
    Keyword {
        name: "environment",
        summary: "Environment variables for the task.",
        description: "A mapping of variable names to values, optionally templated.",
    },
    Keyword {
        name: "args",
        summary: "Arguments passed to the module.",
        description: "An alternative to placing module parameters directly under the module key.",
    },
    Keyword {
        name: "action",
        summary: "Run a module with explicit arguments.",
        description: "Legacy form that is equivalent to invoking the module directly.",
    },
    Keyword {
        name: "async",
        summary: "Run the task asynchronously.",
        description: "The value is the maximum runtime in seconds before the task is killed.",
    },
    Keyword {
        name: "poll",
        summary: "Poll interval for asynchronous tasks.",
        description: "Set to 0 to start the task without waiting for its result.",
    },
    Keyword {
        name: "throttle",
        summary: "Limit concurrent hosts for the task.",
        description: "Caps how many hosts may execute this task at the same time.",
    },
    Keyword {
        name: "timeout",
        summary: "Timeout in seconds for the task.",
        description: "Aborts the task when it exceeds the given duration.",
    },
    Keyword {
        name: "block",
        summary: "Group tasks that share keywords and error handling.",
        description: "A block may have `rescue` and `always` sections.",
    },
    Keyword {
        name: "rescue",
        summary: "Tasks to run when the block fails.",
        description: "Runs after a failure in the corresponding `block`.",
    },
    Keyword {
        name: "always",
        summary: "Tasks that always run after block or rescue.",
        description: "Runs whether the block succeeded, failed or was rescued.",
    },
    Keyword {
        name: "debugger",
        summary: "Enable the task debugger when the task fails.",
        description: "One of `always`, `never` or `on_failed`.",
    },
];

pub fn find(name: &str) -> Option<&'static Keyword> {
    KEYWORDS.iter().find(|k| k.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_keywords_and_renders_help() {
        let keyword = find("when").unwrap();
        assert!(keyword.render().contains("Conditional expression"));
        assert!(find("not-a-keyword").is_none());
    }
}

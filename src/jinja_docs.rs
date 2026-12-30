//! Documentation for Jinja2 and Ansible Jinja filters, tests and functions.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallableKind {
    Filter,
    Test,
    Function,
}

impl CallableKind {
    pub fn noun(self) -> &'static str {
        match self {
            Self::Filter => "filter",
            Self::Test => "test",
            Self::Function => "function",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Doc {
    pub name: &'static str,
    pub summary: &'static str,
    pub details: &'static str,
    pub source: &'static str,
}

impl Doc {
    pub fn render(&self) -> String {
        let mut out = format!("### `{}`\n\n", self.name);
        if !self.summary.is_empty() {
            out.push_str(self.summary);
            out.push_str("\n\n");
        }
        if !self.details.is_empty() && self.details != self.summary {
            out.push_str(self.details);
            out.push_str("\n\n");
        }
        out.push_str(&format!("_{}._\n", self.source));
        out
    }
}

fn lookup_in(entries: &'static [Doc], name: &str) -> Option<&'static Doc> {
    let name = name
        .strip_prefix("ansible.builtin.")
        .or_else(|| name.strip_prefix("ansible.legacy."))
        .unwrap_or(name);
    entries
        .iter()
        .find(|entry| entry.name.eq_ignore_ascii_case(name))
}

pub fn find(kind: CallableKind, name: &str) -> Option<&'static Doc> {
    match kind {
        CallableKind::Filter => lookup_in(FILTERS, name),
        CallableKind::Test => lookup_in(TESTS, name),
        CallableKind::Function => lookup_in(FUNCTIONS, name),
    }
}

pub fn hover(kind: CallableKind, name: &str) -> String {
    if let Some(doc) = find(kind, name) {
        return doc.render();
    }
    let hint = if kind == CallableKind::Filter && name.eq_ignore_ascii_case("strip") {
        " Did you mean `trim`?"
    } else {
        ""
    };
    format!(
        "### Unknown Jinja {} `{}`\n\nNot a built-in Jinja or Ansible {}; it may be provided by a collection, plugin or template macro.{}",
        kind.noun(),
        name,
        kind.noun(),
        hint
    )
}

pub static FILTERS: &[Doc] = &[
    Doc {
        name: "abs",
        summary: "Return the absolute value of the argument.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "attr",
        summary: "Get an attribute of an object. `foo|attr(\"bar\")` works like `foo.bar`, but returns undefined instead of falling back to `foo[\"bar\"]` if the attribute doesn't exist.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "b64decode",
        summary: "Decode a Base64-encoded string.",
        details: "Decodes a base64 string into bytes; `encoding` selects the text encoding used for the result.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "b64encode",
        summary: "Encode a string as Base64.",
        details: "Encodes a string into base64; `encoding` selects the input text encoding.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "basename",
        summary: "Return the base name of a filesystem path.",
        details: "Uses the controller path rules; `win_basename` is the Windows variant.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "batch",
        summary: "A filter that batches items. It works pretty much like `slice` just the other way round. It returns a list of lists with the given number of items. If you provide a second parameter this is used to fill up missing items. See this example:",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "bool",
        summary: "Convert a value to a boolean.",
        details: "Recognises common true/false strings such as `yes`, `no`, `on`, `off`, `1` and `0`.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "capitalize",
        summary: "Capitalize a value. The first character will be uppercase, all others lowercase.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "center",
        summary: "Centers the value in a field of a given width.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "checksum",
        summary: "Return a hash digest of data.",
        details: "Computes a hex digest; the default algorithm is SHA-1 unless another is selected.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "combine",
        summary: "Combine dictionaries.",
        details: "Merges two or more dictionaries recursively; later dictionaries override earlier keys.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "comment",
        summary: "Comment out lines of text.",
        details: "Adds a comment prefix and suffix around each line; useful for configuration files.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "commonpath",
        summary: "Return the common path prefix of a list of paths.",
        details: "Works like `os.path.commonpath` on the controller.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "count",
        summary: "Return the number of items in a container.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "d",
        summary: "If the value is undefined it will return the passed default value, otherwise the value of the variable:",
        details: "",
        source: "Jinja built-in / Ansible built-in filter",
    },
    Doc {
        name: "default",
        summary: "If the value is undefined it will return the passed default value, otherwise the value of the variable:",
        details: "",
        source: "Jinja built-in / Ansible built-in filter",
    },
    Doc {
        name: "dict2items",
        summary: "Convert a dictionary to a list of key/value items.",
        details: "Each result has `key` and `value` fields; the field names can be customised.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "dictsort",
        summary: "Sort a dict and yield (key, value) pairs. Python dicts may not be in the order you want to display them in, so sort them first.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "dirname",
        summary: "Return the directory name of a filesystem path.",
        details: "Uses the controller path rules; `win_dirname` is the Windows variant.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "e",
        summary: "Replace the characters `&`, `<`, `>`, `'`, and `\"` in the string with HTML-safe sequences. Use this if you need to display text that might contain such characters in HTML.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "escape",
        summary: "Replace the characters `&`, `<`, `>`, `'`, and `\"` in the string with HTML-safe sequences. Use this if you need to display text that might contain such characters in HTML.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "expanduser",
        summary: "Expand `~` in a filesystem path.",
        details: "Expands the user home directory using the controller environment.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "expandvars",
        summary: "Expand environment variables in a path or string.",
        details: "Uses the controller environment variables.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "extract",
        summary: "Extract values by key or index from a container.",
        details: "Applies the given indices or keys to a list or mapping.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "fileglob",
        summary: "List files matching a glob pattern.",
        details: "Returns matching files on the controller, sorted by name.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "filesizeformat",
        summary: "Format the value like a 'human-readable' file size (i.e. 13 kB, 4.1 MB, 102 Bytes, etc).  Per default decimal prefixes are used (Mega, Giga, etc.), if the second parameter is set to `True` the binary prefixes are used (Mebi, Gibi).",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "first",
        summary: "Return the first item of a sequence.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "flatten",
        summary: "Flatten nested lists.",
        details: "Flattens a list to the requested depth; by default all levels are flattened.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "float",
        summary: "Convert the value into a floating point number. If the conversion doesn't work it will return `0.0`. You can override this default using the first parameter.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "forceescape",
        summary: "Enforce HTML escaping.  This will probably double escape variables.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "format",
        summary: "Apply the given values to a `printf-style` format string, like `string % values`.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "from_json",
        summary: "Deserialize a JSON string.",
        details: "Parses JSON text into Ansible values.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "from_yaml",
        summary: "Deserialize a YAML string.",
        details: "Parses a single YAML document into Ansible values.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "from_yaml_all",
        summary: "Deserialize multiple YAML documents.",
        details: "Parses every YAML document in a string and returns them as a list.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "groupby",
        summary: "Group a sequence of objects by an attribute using Python's",
        details: "",
        source: "Jinja built-in / Ansible built-in filter",
    },
    Doc {
        name: "hash",
        summary: "Hash a value with a named algorithm.",
        details: "Returns a hex digest for the given hash algorithm.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "indent",
        summary: "Return a copy of the string with each line indented by 4 spaces. The first line and blank lines are not indented by default.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "int",
        summary: "Convert the value into an integer. If the conversion doesn't work it will return `0`. You can override this default using the first parameter. You can also override the default base (10) in the second parameter, which handles input with prefixes such as 0b, 0o and 0x for bases 2, 8 and 16 respectively. The base is ignored for decimal numbers and non-string values.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "items",
        summary: "Return an iterator over the `(key, value)` items of a mapping.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "items2dict",
        summary: "Convert a list of key/value items to a dictionary.",
        details: "Reverse of `dict2items`; the key and value field names can be customised.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "join",
        summary: "Return a string which is the concatenation of the strings in the sequence. The separator between elements is an empty string per default, you can define it with the optional parameter:",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "last",
        summary: "Return the last item of a sequence.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "length",
        summary: "Return the number of items in a container.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "list",
        summary: "Convert the value into a list.  If it was a string the returned list will be a list of characters.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "lower",
        summary: "Convert a value to lowercase.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "mandatory",
        summary: "Fail when a value is undefined.",
        details: "Raises an error instead of returning an undefined value.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "map",
        summary: "Applies a filter on a sequence of objects or looks up an attribute. This is useful when dealing with lists of objects but you are really only interested in a certain value of it.",
        details: "",
        source: "Jinja built-in / Ansible built-in filter",
    },
    Doc {
        name: "mask_secrets",
        summary: "Mask sensitive values in a structure.",
        details: "Replaces secret values with a placeholder for logging or display.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "max",
        summary: "Return the largest item from the sequence.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "md5",
        summary: "Return the MD5 hex digest of a string.",
        details: "Computes an MD5 checksum of the input.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "min",
        summary: "Return the smallest item from the sequence.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "normpath",
        summary: "Normalise a filesystem path.",
        details: "Uses the controller path rules.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "password_hash",
        summary: "Generate a password hash.",
        details: "Creates a hash using a named algorithm and optional salt.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "path_join",
        summary: "Join path components.",
        details: "Joins a list or sequence of path components into one path.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "pprint",
        summary: "Pretty print a variable. Useful for debugging.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "quote",
        summary: "Quote a value for shell usage.",
        details: "Escapes a string so it can be passed safely to a shell command.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "random",
        summary: "Return a random item from the sequence.",
        details: "",
        source: "Jinja built-in / Ansible built-in filter",
    },
    Doc {
        name: "realpath",
        summary: "Resolve a path to its canonical absolute path.",
        details: "Resolves symlinks and relative components on the controller.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "regex_escape",
        summary: "Escape regular-expression special characters.",
        details: "Escapes a string for literal use in a regular expression.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "regex_findall",
        summary: "Return all regular-expression matches.",
        details: "Wraps `re.findall` and returns the list of matches.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "regex_replace",
        summary: "Replace regular-expression matches.",
        details: "Wraps `re.sub` and returns the resulting string.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "regex_search",
        summary: "Search for a regular-expression match.",
        details: "Wraps `re.search` and returns matches or a selected backreference.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "register_secret",
        summary: "Register a value as a secret.",
        details: "Marks a value as secret so Ansible can mask it in output.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "reject",
        summary: "Filters a sequence of objects by applying a test to each object, and rejecting the objects with the test succeeding.",
        details: "",
        source: "Jinja built-in / Ansible built-in filter",
    },
    Doc {
        name: "rejectattr",
        summary: "Filters a sequence of objects by applying a test to the specified attribute of each object, and rejecting the objects with the test succeeding.",
        details: "",
        source: "Jinja built-in / Ansible built-in filter",
    },
    Doc {
        name: "relpath",
        summary: "Return a relative path.",
        details: "Computes a path relative to the given start directory.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "replace",
        summary: "Return a copy of the value with all occurrences of a substring replaced with a new one. The first argument is the substring that should be replaced, the second is the replacement string. If the optional third argument `count` is given, only the first `count` occurrences are replaced:",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "reverse",
        summary: "Reverse the object or return an iterator that iterates over it the other way round.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "round",
        summary: "Round the number to a given precision. The first parameter specifies the precision (default is `0`), the second the rounding method:",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "safe",
        summary: "Mark the value as safe which means that in an environment with automatic escaping enabled this variable will not be escaped.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "select",
        summary: "Filters a sequence of objects by applying a test to each object, and only selecting the objects with the test succeeding.",
        details: "",
        source: "Jinja built-in / Ansible built-in filter",
    },
    Doc {
        name: "selectattr",
        summary: "Filters a sequence of objects by applying a test to the specified attribute of each object, and only selecting the objects with the test succeeding.",
        details: "",
        source: "Jinja built-in / Ansible built-in filter",
    },
    Doc {
        name: "sha1",
        summary: "Return the SHA-1 hex digest of a string.",
        details: "Computes a SHA-1 checksum of the input.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "shuffle",
        summary: "Randomly shuffle a list.",
        details: "Returns a new list in random order.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "slice",
        summary: "Slice an iterator and return a list of lists containing those items. Useful if you want to create a div containing three ul tags that represent columns:",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "sort",
        summary: "Sort an iterable using Python's `sorted`.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "split",
        summary: "Split a string into a list.",
        details: "Splits a string on a separator, similar to `str.split`.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "splitext",
        summary: "Split a path into root and extension.",
        details: "Returns a two-item list with the path without suffix and the suffix.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "strftime",
        summary: "Format a date/time value with `strftime`.",
        details: "Formats a datetime using a Python `strftime` format string.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "string",
        summary: "Convert an object to a string if it isn't already. This preserves a `Markup` string rather than converting it back to a basic string, so it will still be marked as safe and won't be escaped again.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "striptags",
        summary: "Strip SGML/XML tags and replace adjacent whitespace by one space.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "subelements",
        summary: "Expand a list and a nested subelement.",
        details: "Produces `[item, subelement]` pairs for use with `loop`.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "sum",
        summary: "Returns the sum of a sequence of numbers plus the value of parameter 'start' (which defaults to 0).  When the sequence is empty it returns start.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "ternary",
        summary: "Choose between two values.",
        details: "`value ? true_val : false_val` returns `true_val` when the condition is true, otherwise `false_val`.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "title",
        summary: "Return a titlecased version of the value. I.e. words will start with uppercase letters, all remaining characters are lowercase.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "to_datetime",
        summary: "Convert a value to a datetime object.",
        details: "Parses a date/time string using a specified format.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "to_json",
        summary: "Serialize a value as JSON.",
        details: "Serializes input as compact JSON; an encoder profile can be supplied.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "to_nice_json",
        summary: "Serialize a value as readable JSON.",
        details: "Serializes input as indented, human-readable JSON.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "to_nice_yaml",
        summary: "Serialize a value as readable YAML.",
        details: "Serializes input as verbose multi-line YAML.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "to_uuid",
        summary: "Generate a UUID from a value.",
        details: "Returns a deterministic UUID for the input string.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "to_yaml",
        summary: "Serialize a value as YAML.",
        details: "Serializes input as terse flow-style YAML.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "tojson",
        summary: "Serialize an object to a string of JSON, and mark it safe to render in HTML. This filter is only for use in HTML documents.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "trim",
        summary: "Strip leading and trailing characters, by default whitespace.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "truncate",
        summary: "Return a truncated copy of the string. The length is specified with the first parameter which defaults to `255`. If the second parameter is `true` the filter will cut the text at length. Otherwise it will discard the last word. If the text was in fact truncated it will append an ellipsis sign (`\"...\"`). If you want a different ellipsis sign than `\"...\"` you can specify it using the third parameter. Strings that only exceed the length by the tolerance margin given in the fourth parameter will not be truncated.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "type_debug",
        summary: "Return the Python type name of a value.",
        details: "Useful for debugging Ansible value types.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "unique",
        summary: "Returns a list of unique items from the given iterable.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "upper",
        summary: "Convert a value to uppercase.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "urlencode",
        summary: "Quote data for use in a URL path or query using UTF-8.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "urlize",
        summary: "Convert URLs in text into clickable links.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "win_basename",
        summary: "Return the base name of a Windows path.",
        details: "Uses Windows path rules regardless of the controller OS.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "win_dirname",
        summary: "Return the directory name of a Windows path.",
        details: "Uses Windows path rules regardless of the controller OS.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "win_splitdrive",
        summary: "Split a Windows path into drive and rest.",
        details: "Uses Windows path rules regardless of the controller OS.",
        source: "Ansible built-in filter",
    },
    Doc {
        name: "wordcount",
        summary: "Count the words in that string.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "wordwrap",
        summary: "Wrap a string to the given width. Existing newlines are treated as paragraphs to be wrapped separately.",
        details: "",
        source: "Jinja built-in filter",
    },
    Doc {
        name: "xmlattr",
        summary: "Create an SGML/XML attribute string based on the items in a dict.",
        details: "",
        source: "Jinja built-in filter",
    },
];

pub static TESTS: &[Doc] = &[
    Doc {
        name: "!=",
        summary: "Same as a != b.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "<",
        summary: "Same as a < b.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "<=",
        summary: "Same as a <= b.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "==",
        summary: "Same as a == b.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: ">",
        summary: "Same as a > b.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: ">=",
        summary: "Same as a >= b.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "all",
        summary: "Return true when every item is true.",
        details: "Tests whether all values in an iterable are truthy.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "any",
        summary: "Return true when at least one item is true.",
        details: "Tests whether any value in an iterable is truthy.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "boolean",
        summary: "Return true if the object is a boolean value.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "callable",
        summary: "Return whether the object is callable (i.e., some kind of function).",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "change",
        summary: "Test whether a task result changed.",
        details: "Checks the `changed` field of a registered task result.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "changed",
        summary: "Test whether a task result changed.",
        details: "Checks the `changed` field of a registered task result.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "defined",
        summary: "Return true if the variable is defined:",
        details: "",
        source: "Jinja built-in / Ansible built-in test",
    },
    Doc {
        name: "divisibleby",
        summary: "Check if a variable is divisible by a number.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "eq",
        summary: "Same as a == b.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "equalto",
        summary: "Same as a == b.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "escaped",
        summary: "Check if the value is escaped.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "even",
        summary: "Return true if the variable is even.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "failed",
        summary: "Test whether a task result failed.",
        details: "Checks the `failed` field of a registered task result.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "failure",
        summary: "Test whether a task result failed.",
        details: "Checks the `failed` field of a registered task result.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "false",
        summary: "Return true if the object is False.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "falsy",
        summary: "Test whether a value is falsy.",
        details: "Evaluates the value using Python truthiness.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "filter",
        summary: "Check if a filter exists by name. Useful if a filter may be optionally available.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "finished",
        summary: "Test whether an asynchronous task has finished.",
        details: "Checks the `finished` field of a registered async task result.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "float",
        summary: "Return true if the object is a float.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "ge",
        summary: "Same as a >= b.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "greaterthan",
        summary: "Same as a > b.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "gt",
        summary: "Same as a > b.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "in",
        summary: "Check if value is in seq.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "integer",
        summary: "Return true if the object is an integer.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "iterable",
        summary: "Check if it's possible to iterate over an object.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "le",
        summary: "Same as a <= b.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "lessthan",
        summary: "Same as a < b.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "lower",
        summary: "Return true if the variable is lowercased.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "lt",
        summary: "Same as a < b.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "mapping",
        summary: "Return true if the object is a mapping (dict etc.).",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "match",
        summary: "Test whether a string matches a regular expression.",
        details: "Uses `re.match`, which anchors the pattern at the start of the string.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "ne",
        summary: "Same as a != b.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "none",
        summary: "Return true if the variable is none.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "number",
        summary: "Return true if the variable is a number.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "odd",
        summary: "Return true if the variable is odd.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "reachable",
        summary: "Test whether a host was reachable.",
        details: "Checks the `unreachable` field of a registered task result.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "regex",
        summary: "Test a string against a regular expression.",
        details: "Uses `re.search` by default; useful with `match` and `search` variants.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "sameas",
        summary: "Check if an object points to the same memory address than another object:",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "search",
        summary: "Test whether a string contains a regular-expression match.",
        details: "Uses `re.search` and returns a boolean.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "sequence",
        summary: "Return true if the variable is a sequence. Sequences are variables that are iterable.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "skip",
        summary: "Test whether a task was skipped.",
        details: "Checks the `skipped` field of a registered task result.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "skipped",
        summary: "Test whether a task was skipped.",
        details: "Checks the `skipped` field of a registered task result.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "started",
        summary: "Test whether an asynchronous task has started.",
        details: "Checks the `started` field of a registered async task result.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "string",
        summary: "Return true if the object is a string.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "succeeded",
        summary: "Test whether a task succeeded.",
        details: "Checks the `failed` field of a registered task result.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "success",
        summary: "Test whether a task succeeded.",
        details: "Checks the `failed` field of a registered task result.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "successful",
        summary: "Test whether a task succeeded.",
        details: "Checks the `failed` field of a registered task result.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "test",
        summary: "Check if a test exists by name. Useful if a test may be optionally available.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "timedout",
        summary: "Test whether a task timed out.",
        details: "Checks the `timed_out` field of a registered task result.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "true",
        summary: "Return true if the object is True.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "truthy",
        summary: "Test whether a value is truthy.",
        details: "Evaluates the value using Python truthiness.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "undefined",
        summary: "Like `defined` but the other way round.",
        details: "",
        source: "Jinja built-in / Ansible built-in test",
    },
    Doc {
        name: "unreachable",
        summary: "Test whether a host was unreachable.",
        details: "Checks the `unreachable` field of a registered task result.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "upper",
        summary: "Return true if the variable is uppercased.",
        details: "",
        source: "Jinja built-in test",
    },
    Doc {
        name: "vault_encrypted",
        summary: "Test whether a value is Ansible Vault encrypted.",
        details: "Returns true for a single vault-encrypted value.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "vaulted_file",
        summary: "Test whether a file is Ansible Vault encrypted.",
        details: "Returns true when the file starts with a vault header.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "version",
        summary: "Compare a version string.",
        details: "Compares a value against a version using Ansible version comparison rules.",
        source: "Ansible built-in test",
    },
    Doc {
        name: "version_compare",
        summary: "Compare a version string.",
        details: "Compares a value against a version using Ansible version comparison rules.",
        source: "Ansible built-in test",
    },
];

pub static FUNCTIONS: &[Doc] = &[
    Doc {
        name: "cycler",
        summary: "Cycle through values by yield them one at a time, then restarting once the end is reached. Available as `cycler` in templates.",
        details: "Creates a helper that yields the given values in order and restarts at the end.",
        source: "Jinja built-in function",
    },
    Doc {
        name: "dict",
        summary: "dict() -> new empty dictionary dict(mapping) -> new dictionary initialized from a mapping object's (key, value) pairs dict(iterable) -> new dictionary initialized as if via: d = {} for k, v in iterable: d[k] = v dict(**kwargs) -> new dictionary initialized with the name=value pairs in the keyword argument list.  For example:  dict(one=1, two=2)",
        details: "Creates a dictionary from a mapping, an iterable of pairs or keyword arguments.",
        source: "Jinja built-in function",
    },
    Doc {
        name: "finalize",
        summary: "Finalize a value.",
        details: "Ansible helper that applies templating finalization to a value.",
        source: "Ansible built-in function",
    },
    Doc {
        name: "joiner",
        summary: "A joining helper for templates.",
        details: "Creates a helper that emits a separator between successive calls.",
        source: "Jinja built-in function",
    },
    Doc {
        name: "lipsum",
        summary: "Generate some lorem ipsum for the template.",
        details: "Returns lorem ipsum paragraphs for testing templates.",
        source: "Jinja built-in function",
    },
    Doc {
        name: "lookup",
        summary: "Run an Ansible lookup plugin.",
        details: "Calls a lookup plugin on the controller and returns its result; use `query`/`q` for a list result.",
        source: "Ansible built-in function",
    },
    Doc {
        name: "namespace",
        summary: "A namespace object that can hold arbitrary attributes.  It may be initialized from a dictionary or with keyword arguments.",
        details: "Allows templates to store attributes across loop iterations.",
        source: "Jinja built-in function",
    },
    Doc {
        name: "now",
        summary: "Return the current date and time.",
        details: "Ansible helper for the current datetime; optional `utc` and `fmt` arguments control the result.",
        source: "Ansible built-in function",
    },
    Doc {
        name: "q",
        summary: "Run an Ansible lookup plugin and return a list.",
        details: "Short alias for `query`.",
        source: "Ansible built-in function",
    },
    Doc {
        name: "query",
        summary: "Run an Ansible lookup plugin and return a list.",
        details: "Like `lookup`, but always returns a list of results.",
        source: "Ansible built-in function",
    },
    Doc {
        name: "range",
        summary: "range(stop) -> range object range(start, stop[, step]) -> range object",
        details: "`range(stop)` or `range(start, stop[, step])` produces a range of integers.",
        source: "Jinja built-in function",
    },
    Doc {
        name: "undef",
        summary: "Create an undefined value.",
        details: "Returns an undefined marker; useful with tests such as `is defined`.",
        source: "Ansible built-in function",
    },
];

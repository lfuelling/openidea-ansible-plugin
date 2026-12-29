//! Deterministic fuzz-style regression tests for scanners and providers.

use super::*;
use openidea_plugin::indexing::Document as IndexDocument;
use openidea_plugin::mock::MockHost;
use openidea_plugin::syntax::SyntaxProvider;
use openidea_plugin::syntax_decorations::{SyntaxDecorationRequest, SyntaxDecorations};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[(self.next() as usize) % items.len()]
    }
}

const TOKENS: &[&str] = &[
    "a",
    "copy",
    "foo_bar",
    "ansible.builtin.copy",
    "alpha.bravo.charlie",
    ":",
    ": ",
    "- ",
    "\n",
    "  ",
    "    ",
    "#",
    " # ",
    "{{",
    "}}",
    "{%",
    "%}",
    "{#",
    "#}",
    "|",
    "| ",
    "~",
    "'",
    "\"",
    "\\",
    "≤",
    "é",
    "😀",
    "中",
    "(",
    ")",
    "[",
    "]",
    "{",
    "}",
    ",",
    "=",
    "is",
    "not",
    "defined",
    "strip",
    "trim",
    "range",
    "when",
    "vars",
    "tasks",
    "loop",
    "db_password",
    "msg",
    "dest",
    "hosts",
    "all",
    "set_fact",
    "register",
    "notify",
    "\t",
    "\r",
    "\u{0301}",
    "\u{200d}",
    "\u{00a0}",
    "\u{2028}",
    "\\n",
    "\\'",
    "\\\"",
    "!",
    "?",
];

fn random_text(rng: &mut Rng) -> String {
    let count = 1 + (rng.next() as usize % 28);
    let mut out = String::new();
    for _ in 0..count {
        if rng.next() % 5 == 0 {
            let code = (rng.next() % 0x11_0000) as u32;
            if let Some(ch) = char::from_u32(code) {
                out.push(ch);
            }
        } else {
            out.push_str(rng.pick(TOKENS));
        }
    }
    out
}

fn document(path: &str, language: &str, text: &str) -> Document {
    Document {
        path: path.into(),
        language: language.into(),
        version: 1,
        text: text.into(),
    }
}

fn random_position(rng: &mut Rng, text: &str) -> Position {
    let starts = line_starts(text);
    if rng.next() % 3 == 0 {
        let offset = (rng.next() as usize) % (text.len() + 1);
        util::position(text, &starts, offset)
    } else {
        Position::new(
            (rng.next() as usize % (starts.len() + 2)) as u32,
            (rng.next() as usize % 80) as u32,
        )
    }
}

#[test]
fn fuzz_scanners_and_providers_do_not_panic() {
    let mock = MockHost::install();
    mock.add_project("/p");
    mock.set_project_root(Some("/p"));
    let mut rng = Rng::new(0x5eed_1234_abcd_9876);
    let iterations = std::env::var("OPENIDEA_FUZZ_ITERS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(250);

    for _ in 0..iterations {
        let text = random_text(&mut rng);
        let starts = line_starts(&text);
        for offset in 0..=text.len() {
            let _ = util::position(&text, &starts, offset);
            let _ = util::range_from_offsets(&text, offset, text.len());
        }
        let _ = util::word_at(&text, random_position(&mut rng, &text));
        let _ = util::dotted_word_at(&text, random_position(&mut rng, &text));

        let spans = jinja::spans(&text);
        let _ = jinja::outside(&text, &spans);
        let _ = jinja::analyze(&text);
        for span in &spans {
            let _ = jinja::block_tokens(&text, *span);
        }
        for (start, end) in yaml_scan::jinja_expression_ranges(&text) {
            let _ = jinja::expression_tokens(&text, start, end);
        }
        let _ = yaml_scan::scan_keys(&text);
        let _ = yaml_scan::definitions(&text, "/p/site.yml");
        let _ = yaml_scan::definitions(&text, "/p/group_vars/all.yml");
        let _ = yaml_scan::references(&text);
        let _ = yaml_scan::inventory_definitions(&text);
        let registry = modules::ModuleRegistry::new();
        let _ = nav::module_call_keys(&text, &registry);
        let _ = nav::file_refs(&text, &registry);
        let _ = nav::handler_refs(&text);
        let _ = nav::parse_handlers(&text, "/p/site.yml", false);
        let _ = nav::parse_handlers(&text, "/p/handlers/main.yml", true);
        let _ = nav::host_refs(&text);
        let _ = nav::plugin_value_refs(&text);
        let _ = modules::python_documentation(&text);
        let _ = modules::ModuleDoc::from_ansible_doc_json("copy", &text);
        let _ = modules::ModuleDoc::from_online_html("ansible.builtin.copy", &text);
        let _ = lint::parse(&text);

        mock.add_file("/p/site.yml", &text);
        mock.add_file("/p/group_vars/all.yml", &text);
        mock.add_file("/p/templates/site.yml.j2", &text);

        let yaml = document("/p/site.yml", "yaml", &text);
        let vars = document("/p/group_vars/all.yml", "yaml", &text);
        let jinja = document("/p/templates/site.yml.j2", "jinja", &text);
        let inventory = document("/p/inventory.ini", "ansible-inventory", &text);
        let mut plugin = AnsiblePlugin::default();

        for doc in [&yaml, &vars, &jinja, &inventory] {
            let pos = random_position(&mut rng, &text);
            let _ = Providers::completion(&mut plugin, doc, pos, None);
            let _ = Providers::definition(&mut plugin, doc, pos);
            let _ = HoverProvider::hover(&mut plugin, doc, pos);
            let _ = LanguageFeatures::document_links(&mut plugin, doc);
            let _ = LanguageFeatures::folding(&mut plugin, doc);
            let _ = LanguageFeatures::document_symbols(&mut plugin, doc);
            let _ = Injections::injections(&mut plugin, doc);
            let _ = DiagnosticsProvider::diagnostics(&mut plugin, doc);
            let _ = SemanticTokens::semantic_tokens(&mut plugin, doc);
        }
        let _ = DocumentIndexer::index(
            &mut plugin,
            &IndexDocument {
                path: "/p/site.yml".into(),
                text: text.clone(),
                symbols: Vec::new(),
            },
        );
        let _ = SyntaxProvider::highlights(&mut plugin, "ansible-inventory", &text);
        let _ = SyntaxProvider::highlights(&mut plugin, "ansible-vault", &text);
        let _ = SyntaxProvider::outline(&mut plugin, "ansible-inventory", &text);
        let _ = SyntaxProvider::folding(&mut plugin, "yaml", &text);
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
}

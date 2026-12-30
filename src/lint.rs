//! Parsing of `ansible-lint` output.

use openidea_plugin::Severity;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LintIssue {
    pub file: Option<String>,
    pub line: u32,
    pub column: u32,
    pub rule: String,
    pub message: String,
    pub severity: Severity,
}

fn severity_of(value: Option<&str>) -> Severity {
    match value.unwrap_or("").to_ascii_lowercase().as_str() {
        "critical" | "blocker" | "major" | "error" | "fatal" => Severity::Error,
        "minor" | "warning" | "warn" => Severity::Warning,
        "info" | "informational" => Severity::Info,
        _ => Severity::Warning,
    }
}

/// Parses `ansible-lint -f json` (a list of issue objects, or an object with `matches`).
pub fn parse_json(output: &str) -> Option<Vec<LintIssue>> {
    let value: serde_json::Value = serde_json::from_str(output.trim()).ok()?;
    let items: Vec<&serde_json::Value> = match &value {
        serde_json::Value::Array(items) => items.iter().collect(),
        serde_json::Value::Object(map) => {
            if let Some(items) = map.get("matches").and_then(|v| v.as_array()) {
                items.iter().collect()
            } else if map.contains_key("type") {
                vec![&value]
            } else {
                return None;
            }
        }
        _ => return None,
    };
    let mut out = Vec::new();
    for item in items {
        if item.get("type").and_then(|v| v.as_str()) == Some("summary") {
            continue;
        }
        let location = item.get("location");
        let position = location
            .and_then(|location| location.get("positions"))
            .and_then(|positions| positions.get("begin"));
        let file = item
            .get("filename")
            .and_then(|v| v.as_str())
            .filter(|value| !value.is_empty())
            .or_else(|| {
                item.get("path")
                    .and_then(|v| v.as_str())
                    .filter(|value| !value.is_empty())
            })
            .or_else(|| {
                location
                    .and_then(|location| location.get("path"))
                    .and_then(|v| v.as_str())
                    .filter(|value| !value.is_empty())
            })
            .map(|s| s.to_string());
        let line = item
            .get("lineno")
            .or_else(|| item.get("line"))
            .and_then(|v| v.as_u64())
            .or_else(|| {
                position
                    .and_then(|position| position.get("line"))
                    .and_then(|v| v.as_u64())
            })
            .or_else(|| {
                location
                    .and_then(|location| location.get("lines"))
                    .and_then(|lines| lines.get("begin"))
                    .and_then(|v| v.as_u64())
            })
            .unwrap_or(1)
            .min(u32::MAX as u64) as u32;
        let column = item
            .get("column")
            .and_then(|v| v.as_u64())
            .or_else(|| {
                position
                    .and_then(|position| position.get("column"))
                    .and_then(|v| v.as_u64())
            })
            .unwrap_or(1)
            .min(u32::MAX as u64) as u32;
        let rule = item
            .get("check_name")
            .or_else(|| item.get("rule"))
            .or_else(|| item.get("id"))
            .and_then(|v| v.as_str())
            .unwrap_or("ansible-lint")
            .to_string();
        let message = item
            .get("message")
            .and_then(|v| v.as_str())
            .or_else(|| item.get("description").and_then(|v| v.as_str()))
            .unwrap_or("ansible-lint issue")
            .to_string();
        let severity = severity_of(item.get("severity").and_then(|v| v.as_str()));
        out.push(LintIssue {
            file,
            line: line.max(1),
            column: column.max(1),
            rule,
            message,
            severity,
        });
    }
    Some(out)
}

fn parse_location(line: &str) -> Option<(String, u32, u32, Option<String>)> {
    let bytes = line.as_bytes();
    let drive = if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        &line[..2]
    } else {
        ""
    };
    let body = &line[drive.len()..];
    let mut parts = body.splitn(4, ':');
    let file = parts.next()?;
    let line_no = parts.next()?.trim().parse::<u32>().ok()?;
    let Some(third) = parts.next() else {
        let file = format!("{drive}{}", file.trim());
        if !file.contains('.') && !file.contains('/') && !file.contains('\\') {
            return None;
        }
        return Some((file, line_no.max(1), 1, None));
    };
    let third = third.trim();
    let (column, rest) = match parts.next() {
        Some(tail) => (
            third.parse::<u32>().unwrap_or(1),
            Some(tail.trim().to_string()),
        ),
        None => {
            if let Ok(column) = third.parse::<u32>() {
                (column, None)
            } else if let Some((column, rest)) = third.split_once(':') {
                (
                    column.trim().parse::<u32>().unwrap_or(1),
                    Some(rest.trim().to_string()),
                )
            } else {
                (1, Some(third.to_string()))
            }
        }
    };
    let file = format!("{drive}{}", file.trim());
    if !file.contains('.') && !file.contains('/') && !file.contains('\\') {
        return None;
    }
    Some((
        file,
        line_no.max(1),
        column.max(1),
        rest.filter(|rest| !rest.is_empty()),
    ))
}

fn split_rule_message(rest: &str) -> (String, String) {
    let (rule, message) = rest.split_once(' ').unwrap_or(("ansible-lint", rest));
    let rule = rule.trim().trim_end_matches(':').trim();
    (
        if rule.is_empty() {
            "ansible-lint".into()
        } else {
            rule.to_string()
        },
        message.trim().to_string(),
    )
}

/// Parses the default textual output as a fallback.
pub fn parse_text(output: &str) -> Vec<LintIssue> {
    let mut out = Vec::new();
    let mut pending: Option<(String, String)> = None;
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty()
            || line.starts_with("WARNING")
            || line.starts_with("ERROR")
            || line.starts_with("Passed")
        {
            continue;
        }
        if let Some((file, line_no, column, rest)) = parse_location(line) {
            let (rule, message) = match rest {
                Some(rest) => split_rule_message(&rest),
                None => match pending.take() {
                    Some(rule_message) => rule_message,
                    None => continue,
                },
            };
            out.push(LintIssue {
                file: Some(file),
                line: line_no,
                column,
                rule,
                message,
                severity: Severity::Warning,
            });
            continue;
        }
        if let Some((rule, message)) = line.split_once(':') {
            let rule = rule.trim();
            if !rule.is_empty() && !rule.chars().any(char::is_whitespace) {
                pending = Some((rule.to_string(), message.trim().to_string()));
            }
        }
    }
    out
}

pub fn parse(output: &str) -> Vec<LintIssue> {
    parse_json(output).unwrap_or_else(|| parse_text(output))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_json_issues() {
        let json = r#"[
          {"type":"issue","check_name":"name[play]","message":"All plays should be named.","filename":"site.yml","lineno":2,"column":3,"severity":"major"},
          {"type":"summary","message":"1 issue"}
        ]"#;
        let issues = parse_json(json).unwrap();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].rule, "name[play]");
        assert_eq!(issues[0].line, 2);
        assert_eq!(issues[0].severity, Severity::Error);
    }

    #[test]
    fn parses_text_issues() {
        let out =
            "site.yml:3:5: name[play] All plays should be named.\nWARNING Listing 1 violation(s).";
        let issues = parse(out);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].file.as_deref(), Some("site.yml"));
        assert_eq!(issues[0].line, 3);
        assert_eq!(issues[0].column, 5);
        assert_eq!(issues[0].rule, "name[play]");
        let out = r"C:\project\site.yml:4:2: yaml[syntax] Bad YAML";
        let issues = parse(out);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].file.as_deref(), Some(r"C:\project\site.yml"));
        assert_eq!(issues[0].line, 4);
        assert_eq!(issues[0].column, 2);
    }

    #[test]
    fn parses_modern_json_and_text_outputs() {
        let json = r#"{"type":"issue","check_name":"name[play]","severity":"major","description":"All plays should be named.","location":{"path":"site.yml","positions":{"begin":{"line":1,"column":3}}}}"#;
        let issues = parse_json(json).unwrap();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].file.as_deref(), Some("site.yml"));
        assert_eq!(issues[0].line, 1);
        assert_eq!(issues[0].column, 3);
        assert_eq!(issues[0].message, "All plays should be named.");

        let out = "name[play]: All plays should be named.\nsite.yml:1:3\n";
        let issues = parse(out);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].file.as_deref(), Some("site.yml"));
        assert_eq!(issues[0].rule, "name[play]");
        assert_eq!(issues[0].column, 3);

        let out = "site.yml:1:3: name[play]: All plays should be named.\n";
        let issues = parse(out);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].rule, "name[play]");
    }
}

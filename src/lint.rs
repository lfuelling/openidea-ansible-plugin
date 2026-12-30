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
    let items = match &value {
        serde_json::Value::Array(items) => items.as_slice(),
        serde_json::Value::Object(map) => map.get("matches")?.as_array()?.as_slice(),
        _ => return None,
    };
    let mut out = Vec::new();
    for item in items {
        if item.get("type").and_then(|v| v.as_str()) == Some("summary") {
            continue;
        }
        let file = item
            .get("filename")
            .or_else(|| item.get("path"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let line = item
            .get("lineno")
            .or_else(|| item.get("line"))
            .and_then(|v| v.as_u64())
            .unwrap_or(1)
            .min(u32::MAX as u64) as u32;
        let column = item
            .get("column")
            .and_then(|v| v.as_u64())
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

/// Parses the default textual output as a fallback.
pub fn parse_text(output: &str) -> Vec<LintIssue> {
    let mut out = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty()
            || line.starts_with("WARNING")
            || line.starts_with("ERROR")
            || line.starts_with("Passed")
        {
            continue;
        }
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
        let (Some(file), Some(line_no), Some(third)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if file.is_empty() || line_no.parse::<u32>().is_err() {
            continue;
        }
        let (column, rest) = match parts.next() {
            Some(tail) => (third.trim().parse::<u32>().unwrap_or(1), tail.trim()),
            None => (1, third.trim()),
        };
        let (rule, message) = rest.split_once(' ').unwrap_or(("ansible-lint", rest));
        let file = format!("{drive}{}", file.trim());
        if !file.contains('.') && !file.contains('/') && !file.contains('\\') {
            continue;
        }
        out.push(LintIssue {
            file: Some(file),
            line: line_no.parse().unwrap_or(1),
            column,
            rule: rule.trim().to_string(),
            message: message.trim().to_string(),
            severity: Severity::Warning,
        });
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
}

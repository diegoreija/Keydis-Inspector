//! YARA rule scanning with yara-x (pure Rust, no libyara install needed).
//! Rules are supplied by the analyst. A match shows that a rule's condition held on these bytes;
//! it does not prove behaviour, and rule quality decides the false-positive rate.
use serde_json::{json, Value};
use std::path::PathBuf;
use yara_x::{Compiler, Scanner, SourceCode};

const MAX_MATCHED_RULES: usize = 500;
const MAX_STRING_HITS_PER_RULE: usize = 20;
const SAMPLE_BYTES: usize = 32;

pub fn scan(bytes: &[u8], rule_files: &[PathBuf]) -> Result<Value, String> {
    if rule_files.is_empty() {
        return Err("At least one --rules file is required".into());
    }
    let mut sources = Vec::with_capacity(rule_files.len());
    for path in rule_files {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        sources.push((path.display().to_string(), text));
    }
    let mut compiler = Compiler::new();
    for (origin, text) in &sources {
        compiler
            .add_source(SourceCode::from(text.as_str()).with_origin(origin.clone()))
            .map_err(|e| format!("{origin}: {e}"))?;
    }
    if !compiler.errors().is_empty() {
        let errors: Vec<String> = compiler.errors().iter().map(|e| e.to_string()).collect();
        return Err(format!("YARA rules do not compile: {}", errors.join(" | ")));
    }
    let warnings: Vec<String> = compiler.warnings().iter().map(|w| w.to_string()).collect();
    let rules = compiler.build();
    let mut scanner = Scanner::new(&rules);
    let results = scanner
        .scan(bytes)
        .map_err(|e| format!("YARA scan failed: {e}"))?;

    let mut matches = Vec::new();
    for rule in results.matching_rules() {
        if matches.len() >= MAX_MATCHED_RULES {
            break;
        }
        let mut hits = Vec::new();
        for pattern in rule.patterns() {
            for m in pattern.matches() {
                if hits.len() >= MAX_STRING_HITS_PER_RULE {
                    break;
                }
                let range = m.range();
                let data = m.data();
                hits.push(json!({
                    "identifier": pattern.identifier(),
                    "file_offset": format!("0x{:X}", range.start),
                    "length": range.len(),
                    "sample_hex": hex::encode(&data[..data.len().min(SAMPLE_BYTES)]),
                }));
            }
        }
        let tags: Vec<&str> = rule.tags().map(|t| t.identifier()).collect();
        matches.push(json!({
            "rule": rule.identifier(),
            "namespace": rule.namespace(),
            "tags": tags,
            "metadata": rule.metadata().into_json(),
            "string_hits": hits,
        }));
    }

    Ok(json!({
        "engine": "yara-x",
        "rules_files": sources.iter().map(|(o, _)| o.clone()).collect::<Vec<_>>(),
        "warnings": warnings,
        "scanned_bytes": bytes.len(),
        "matched_rules": matches.len(),
        "matches": matches,
        "limitations": [
            "A match means the rule condition held on these bytes, not that the sample behaves a certain way",
            "Rule quality determines false positives and negatives; review the rule source before relying on it",
            "Scanning is in memory and unbounded by --max-scan-size; very large inputs take proportionally longer",
        ],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_temp(name: &str, content: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("keydis-yara-{}-{name}", std::process::id()));
        std::fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn matches_string_with_file_offset() {
        let rule = write_temp(
            "marker.yar",
            r#"rule demo_marker : test { meta: author = "unit" strings: $a = "KEYDIS_MARKER" condition: $a }"#,
        );
        let data = b"xxxx KEYDIS_MARKER yyyy";
        let v = scan(data, std::slice::from_ref(&rule)).unwrap();
        std::fs::remove_file(&rule).ok();
        assert_eq!(v["matched_rules"], 1);
        assert_eq!(v["matches"][0]["rule"], "demo_marker");
        assert_eq!(v["matches"][0]["tags"][0], "test");
        assert_eq!(v["matches"][0]["string_hits"][0]["file_offset"], "0x5");
    }

    #[test]
    fn no_match_is_empty_not_an_error() {
        let rule = write_temp(
            "nomatch.yar",
            r#"rule never { strings: $a = "NOPE_NOPE" condition: $a }"#,
        );
        let v = scan(b"nothing here", std::slice::from_ref(&rule)).unwrap();
        std::fs::remove_file(&rule).ok();
        assert_eq!(v["matched_rules"], 0);
    }

    #[test]
    fn broken_rules_are_reported() {
        let rule = write_temp("broken.yar", "rule broken { condition: nonexistent_thing }");
        let r = scan(b"data", std::slice::from_ref(&rule));
        std::fs::remove_file(&rule).ok();
        assert!(r.is_err());
    }
}

use crate::model::{Finding, ScanReport};
use crate::rules::all_rules;
use serde_json::{json, Value};

pub fn to_sarif(report: &ScanReport) -> Value {
    let rules_json: Vec<Value> = all_rules()
        .iter()
        .map(|rule| {
            json!({
                "id": rule.id,
                "name": rule.slug,
                "shortDescription": {
                    "text": rule.title
                },
                "fullDescription": {
                    "text": rule.description
                },
                "help": {
                    "text": rule.remediation,
                    "markdown": format!(
                        "### {} ({})\n\n{}\n\n**Remediation:** {}\n\n```rust\n// Safe pattern\n{}\n```",
                        rule.id, rule.cwe, rule.description, rule.remediation, rule.safe_example
                    )
                },
                "defaultConfiguration": {
                    "level": rule.severity.sarif_level()
                },
                "properties": {
                    "tags": ["security", "solana", "anchor", rule.cwe, rule.anchor_class],
                    "precision": "high",
                    "security-severity": rule.severity.sarif_security_score()
                }
            })
        })
        .collect();

    let results_json: Vec<Value> = report
        .findings
        .iter()
        .map(finding_to_sarif_result)
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report.tool,
                        "version": report.version,
                        "informationUri": "https://github.com/chuyyakamil/anchorguard",
                        "rules": rules_json
                    }
                },
                "results": results_json
            }
        ]
    })
}

fn finding_to_sarif_result(f: &Finding) -> Value {
    let fingerprint = format!("{}:{}:{}:{}", f.rule_id, f.file, f.line, f.column);
    json!({
        "ruleId": f.rule_id,
        "level": f.severity.sarif_level(),
        "message": {
            "text": format!("{} Remediation: {}", f.message, f.remediation)
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": f.file
                    },
                    "region": {
                        "startLine": f.line,
                        "startColumn": f.column,
                        "endLine": f.end_line,
                        "endColumn": f.end_column,
                        "snippet": {
                            "text": f.snippet
                        }
                    }
                }
            }
        ],
        "partialFingerprints": {
            "primaryLocationLineHash": fingerprint
        },
        "properties": {
            "severity": f.severity.as_str(),
            "cwe": f.cwe,
            "anchorClass": f.anchor_class,
            "patchHint": f.patch_hint
        }
    })
}

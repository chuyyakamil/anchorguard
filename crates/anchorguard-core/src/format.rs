use crate::model::{ScanReport, Severity};
use std::fmt::Write;

pub fn format_text_report(report: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "AnchorGuard v{} - scanned {} file(s) across {} rules",
        report.version, report.files_scanned, report.rules_evaluated
    );

    if !report.parse_errors.is_empty() {
        let _ = writeln!(out, "\nParse errors ({}):", report.parse_errors.len());
        for err in &report.parse_errors {
            let _ = writeln!(out, "  [parse-error] {}: {}", err.file, err.message);
        }
    }

    if report.suppressed > 0 {
        let _ = writeln!(
            out,
            "\nSuppressed by anchorguard:allow comments: {}",
            report.suppressed
        );
    }

    if report.findings.is_empty() {
        let _ = writeln!(out, "\nNo vulnerabilities detected.");
        return out;
    }

    let _ = writeln!(
        out,
        "\nFindings: {} total ({} critical, {} high, {} medium, {} low)\n",
        report.summary.total,
        report.summary.critical,
        report.summary.high,
        report.summary.medium,
        report.summary.low
    );

    for (idx, f) in report.findings.iter().enumerate() {
        let badge = match f.severity {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
        };
        let _ = writeln!(
            out,
            "{}. [{}] {} ({}) - {}:{}:{}",
            idx + 1,
            badge,
            f.rule_id,
            f.cwe,
            f.file,
            f.line,
            f.column
        );
        let _ = writeln!(out, "   Title:       {}", f.title);
        let _ = writeln!(out, "   Message:     {}", f.message);
        if !f.snippet.is_empty() {
            let _ = writeln!(out, "   Code:        {}", f.snippet.trim());
        }
        let _ = writeln!(out, "   Remediation: {}", f.remediation);
        if !f.patch_hint.is_empty() {
            let _ = writeln!(
                out,
                "   Patch hint:  {}",
                f.patch_hint.replace('\n', "\n                ")
            );
        }
        let _ = writeln!(out);
    }

    out
}

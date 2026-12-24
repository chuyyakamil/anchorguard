pub mod ast_utils;
pub mod detectors;
pub mod format;
pub mod model;
pub mod rules;
pub mod samples;
pub mod sarif;

use detectors::{run_all_detectors, AnalysisContext};
use model::{Finding, ParseError, ScanReport, ScanSummary};
use std::fs;
use std::path::Path;
use thiserror::Error;
use walkdir::WalkDir;

pub use format::format_text_report;
pub use model::{RuleMeta, SampleProgram, Severity};
pub use rules::{all_rules, find_rule};
pub use samples::{all_samples, find_sample};
pub use sarif::to_sarif;

pub const TOOL_NAME: &str = "AnchorGuard";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("path does not exist: {0}")]
    NotFound(String),
    #[error("I/O error reading {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// Scans an in-memory Rust source string using AnchorGuard's `syn` AST detectors.
pub fn scan_source(source: &str, file_path: &str) -> ScanReport {
    let mut findings = Vec::new();
    let mut parse_errors = Vec::new();

    match syn::parse_file(source) {
        Ok(ast) => {
            let mut ctx = AnalysisContext::new(file_path, source, &ast);
            run_all_detectors(&mut ctx);
            findings.extend(ctx.findings);
        }
        Err(err) => {
            parse_errors.push(ParseError {
                file: file_path.to_string(),
                message: err.to_string(),
            });
        }
    }

    sort_findings(&mut findings);
    let summary = ScanSummary::from_findings(&findings);
    ScanReport {
        tool: TOOL_NAME.to_string(),
        version: TOOL_VERSION.to_string(),
        files_scanned: 1,
        rules_evaluated: all_rules().len(),
        summary,
        findings,
        parse_errors,
    }
}

/// Scans a single `.rs` file or recursively scans all `.rs` files under a directory
/// (skipping `target/`, `.git/`, and `node_modules/`).
pub fn scan_path(path: &Path) -> Result<ScanReport, ScanError> {
    if !path.exists() {
        return Err(ScanError::NotFound(path.display().to_string()));
    }

    let mut files = Vec::new();
    if path.is_file() {
        files.push(path.to_path_buf());
    } else {
        for entry in WalkDir::new(path)
            .into_iter()
            .filter_entry(|e| {
                let name = e.file_name().to_string_lossy();
                !(e.file_type().is_dir()
                    && matches!(
                        name.as_ref(),
                        "target" | ".git" | "node_modules" | ".anchor"
                    ))
            })
            .flatten()
        {
            if entry.file_type().is_file()
                && entry
                    .path()
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
            {
                files.push(entry.into_path());
            }
        }
        files.sort();
    }

    let mut all_findings = Vec::new();
    let mut all_parse_errors = Vec::new();
    let mut files_scanned = 0;

    for file in &files {
        let source = fs::read_to_string(file).map_err(|source| ScanError::Io {
            path: file.display().to_string(),
            source,
        })?;
        let rel = file
            .strip_prefix(path)
            .ok()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(file.as_path());
        let display_path = rel.to_string_lossy().replace('\\', "/");

        let single = scan_source(&source, &display_path);
        files_scanned += 1;
        all_findings.extend(single.findings);
        all_parse_errors.extend(single.parse_errors);
    }

    sort_findings(&mut all_findings);
    let summary = ScanSummary::from_findings(&all_findings);
    Ok(ScanReport {
        tool: TOOL_NAME.to_string(),
        version: TOOL_VERSION.to_string(),
        files_scanned,
        rules_evaluated: all_rules().len(),
        summary,
        findings: all_findings,
        parse_errors: all_parse_errors,
    })
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
}

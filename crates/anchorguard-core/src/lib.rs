pub mod ast_utils;
mod cargo;
pub mod detectors;
pub mod format;
pub mod index;
pub mod model;
pub mod rules;
pub mod samples;
pub mod sarif;

use detectors::{run_all_detectors, AnalysisContext};
use index::CrateIndex;
use model::{Finding, ParseError, ScanReport, ScanSummary};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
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

struct SourceFile {
    display: String,
    crate_root: PathBuf,
    source: String,
    ast: syn::File,
}

/// Scans an in-memory Rust source string using AnchorGuard's `syn` AST detectors.
pub fn scan_source(source: &str, file_path: &str) -> ScanReport {
    let mut parse_errors = Vec::new();
    let mut files = Vec::new();
    match syn::parse_file(source) {
        Ok(ast) => files.push(SourceFile {
            display: file_path.to_string(),
            crate_root: PathBuf::new(),
            source: source.to_string(),
            ast,
        }),
        Err(err) => parse_errors.push(ParseError {
            file: file_path.to_string(),
            message: err.to_string(),
        }),
    }
    analyze(&files, parse_errors, 1)
}

/// Scans a single `.rs` file or recursively scans all `.rs` files under a directory
/// (skipping `target/`, `.git/`, and `node_modules/`). Files that are not UTF-8 or do not
/// parse are listed in `parse_errors` and the scan goes on.
pub fn scan_path(path: &Path) -> Result<ScanReport, ScanError> {
    if !path.exists() {
        return Err(ScanError::NotFound(path.display().to_string()));
    }

    let mut paths = Vec::new();
    if path.is_file() {
        paths.push(path.to_path_buf());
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
                paths.push(entry.into_path());
            }
        }
        paths.sort();
    }

    let mut files = Vec::new();
    let mut parse_errors = Vec::new();
    for file in &paths {
        let bytes = fs::read(file).map_err(|source| ScanError::Io {
            path: file.display().to_string(),
            source,
        })?;
        let rel = file
            .strip_prefix(path)
            .ok()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(file.as_path());
        let display = rel.to_string_lossy().replace('\\', "/");
        let parsed = String::from_utf8(bytes)
            .map_err(|_| "file is not valid UTF-8".to_string())
            .and_then(|source| match syn::parse_file(&source) {
                Ok(ast) => Ok((source, ast)),
                Err(err) => Err(err.to_string()),
            });
        match parsed {
            Ok((source, ast)) => files.push(SourceFile {
                display,
                crate_root: cargo::crate_root(file),
                source,
                ast,
            }),
            Err(message) => parse_errors.push(ParseError {
                file: display,
                message,
            }),
        }
    }

    Ok(analyze(&files, parse_errors, paths.len()))
}

fn analyze(
    files: &[SourceFile],
    parse_errors: Vec<ParseError>,
    files_scanned: usize,
) -> ScanReport {
    let mut crates: BTreeMap<&Path, Vec<&SourceFile>> = BTreeMap::new();
    for f in files {
        crates.entry(&f.crate_root).or_default().push(f);
    }

    let mut findings = Vec::new();
    let mut suppressed = 0;
    for (root, members) in crates {
        let index = CrateIndex::build(members.iter().map(|f| &f.ast));
        let overflow_checks = cargo::overflow_checks(root);
        for f in members {
            let mut ctx =
                AnalysisContext::new(&f.display, &f.source, &f.ast, &index, overflow_checks);
            run_all_detectors(&mut ctx);
            let lines: Vec<&str> = f.source.lines().collect();
            let before = ctx.findings.len();
            ctx.findings.retain(|x| !is_allowed(&lines, x));
            suppressed += before - ctx.findings.len();
            findings.extend(ctx.findings);
        }
    }

    sort_findings(&mut findings);
    ScanReport {
        tool: TOOL_NAME.to_string(),
        version: TOOL_VERSION.to_string(),
        files_scanned,
        rules_evaluated: all_rules().len(),
        summary: ScanSummary::from_findings(&findings),
        findings,
        parse_errors,
        suppressed,
    }
}

/// `// anchorguard:allow(AG007)` on the reported line or in the comments directly above it.
fn is_allowed(lines: &[&str], finding: &Finding) -> bool {
    let allows = |line: &str| {
        line.split_once("//")
            .and_then(|(_, c)| c.split_once("anchorguard:allow("))
            .and_then(|(_, c)| c.split_once(')'))
            .is_some_and(|(ids, _)| ids.split(',').any(|id| id.trim() == finding.rule_id))
    };
    let at = finding.line.saturating_sub(1).min(lines.len());
    lines.get(at).is_some_and(|l| allows(l))
        || lines[..at]
            .iter()
            .rev()
            .take_while(|l| {
                let l = l.trim_start();
                l.starts_with("//") || l.starts_with("#[")
            })
            .any(|l| allows(l))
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

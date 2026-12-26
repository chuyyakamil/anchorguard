pub mod accounts;
pub mod arithmetic;
pub mod cpi;
pub mod token2022;

use crate::ast_utils::{
    collect_accounts_structs, collect_handlers, extract_snippet, span_range, AccountsStructInfo,
    HandlerInfo,
};
use crate::index::CrateIndex;
use crate::model::Finding;
use crate::rules::find_rule;
use proc_macro2::Span;
use syn::File;

pub struct AnalysisContext<'a> {
    pub file_path: &'a str,
    pub source: &'a str,
    pub ast: &'a File,
    pub accounts_structs: Vec<AccountsStructInfo>,
    pub handlers: Vec<HandlerInfo<'a>>,
    pub findings: Vec<Finding>,
    pub index: &'a CrateIndex<'a>,
    /// `overflow-checks = true` in the release profile: `+ - *` abort on overflow
    pub overflow_checks: bool,
}

impl<'a> AnalysisContext<'a> {
    pub fn new(
        file_path: &'a str,
        source: &'a str,
        ast: &'a File,
        index: &'a CrateIndex<'a>,
        overflow_checks: bool,
    ) -> Self {
        let accounts_structs = collect_accounts_structs(ast);
        let handlers = collect_handlers(ast);
        Self {
            file_path,
            source,
            ast,
            accounts_structs,
            handlers,
            findings: Vec::new(),
            index,
            overflow_checks,
        }
    }

    pub fn handlers_for_struct(&self, struct_name: &str) -> Vec<HandlerInfo<'a>> {
        self.index.handlers_for(struct_name).to_vec()
    }

    /// Skips CPI account lists and IDL-only stubs, which hold no program logic of their own.
    pub fn program_structs(&self) -> Vec<AccountsStructInfo> {
        if self.index.is_stub_crate() {
            return Vec::new();
        }
        self.accounts_structs
            .iter()
            .filter(|s| !self.index.is_cpi_struct(&s.name))
            .cloned()
            .collect()
    }

    pub fn find_struct(&self, name: &str) -> Option<&AccountsStructInfo> {
        self.accounts_structs.iter().find(|s| s.name == name)
    }

    pub fn push_finding(
        &mut self,
        rule_id: &str,
        span: Span,
        message: impl Into<String>,
        patch_hint: impl Into<String>,
    ) {
        let Some(meta) = find_rule(rule_id) else {
            return;
        };
        let (line, column, end_line, end_column) = span_range(span);
        let snippet = extract_snippet(self.source, line);
        let finding = Finding {
            rule_id: meta.id.to_string(),
            slug: meta.slug.to_string(),
            title: meta.title.to_string(),
            severity: meta.severity,
            cwe: meta.cwe.to_string(),
            anchor_class: meta.anchor_class.to_string(),
            file: self.file_path.to_string(),
            line,
            column,
            end_line,
            end_column,
            message: message.into(),
            snippet,
            remediation: meta.remediation.to_string(),
            patch_hint: patch_hint.into(),
        };

        // Deduplicate exact same rule at the same file/line/column
        if !self.findings.iter().any(|existing| {
            existing.rule_id == finding.rule_id
                && existing.file == finding.file
                && existing.line == finding.line
                && existing.column == finding.column
        }) {
            self.findings.push(finding);
        }
    }
}

pub fn run_all_detectors(ctx: &mut AnalysisContext<'_>) {
    accounts::detect_missing_signer(ctx); // AG001
    cpi::detect_arbitrary_cpi_program(ctx); // AG008 (run before AG002 so program targets aren't double-reported)
    accounts::detect_unchecked_account_owner(ctx); // AG002
    arithmetic::detect_unchecked_arithmetic_and_casts(ctx); // AG003
    cpi::detect_missing_reload_after_cpi(ctx); // AG004
    accounts::detect_unvalidated_remaining_accounts(ctx); // AG005
    accounts::detect_pda_and_init_if_needed(ctx); // AG006
    accounts::detect_missing_has_one(ctx); // AG007
    accounts::detect_insecure_account_close(ctx); // AG009
    token2022::detect_token2022_hazards(ctx); // AG010
    accounts::detect_unsafe_account_realloc(ctx); // AG011
    accounts::detect_duplicate_mutable_accounts(ctx); // AG012
}

use crate::ast_utils::{
    collect_idents_from_tokens, expr_mentions_ident, extract_account_name,
    is_privileged_authority_name, span_range, AccountWrapperKind, AccountsStructInfo,
};
use crate::detectors::AnalysisContext;
use quote::ToTokens;
use std::collections::{HashMap, HashSet};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, ExprCall, ExprField, ExprMethodCall, Pat, Stmt};

/// AG008: Arbitrary CPI target program via unvalidated AccountInfo / UncheckedAccount.
pub fn detect_arbitrary_cpi_program(ctx: &mut AnalysisContext<'_>) {
    let handlers = ctx.handlers.clone();
    for handler in &handlers {
        let acc_struct = handler
            .context_struct
            .as_deref()
            .and_then(|name| ctx.find_struct(name))
            .cloned();

        // Collect names of raw unchecked accounts that lack address constraint & runtime key check
        let mut raw_unvalidated: HashMap<String, proc_macro2::Span> = HashMap::new();
        if let Some(st) = &acc_struct {
            for f in &st.fields {
                if f.wrapper.is_raw_unchecked()
                    && f.constraints.address.is_none()
                    && !handler_verifies_program_key(handler.block, &f.name)
                {
                    raw_unvalidated.insert(f.name.clone(), f.span);
                }
            }
        }

        // Track Instruction { program_id: <acc>.key(), ... } bindings
        let mut ix_program_sources: HashMap<String, String> = HashMap::new();
        struct IxTracker<'a> {
            raw_unvalidated: &'a HashMap<String, proc_macro2::Span>,
            ix_program_sources: &'a mut HashMap<String, String>,
            findings: Vec<(proc_macro2::Span, String, String)>,
        }

        impl<'ast, 'a> Visit<'ast> for IxTracker<'a> {
            fn visit_local(&mut self, local: &'ast syn::Local) {
                if let Pat::Ident(pi) = &local.pat {
                    if let Some(init) = &local.init {
                        if let Some(prog_acc) =
                            extract_instruction_program_account(&init.expr, self.raw_unvalidated)
                        {
                            self.ix_program_sources
                                .insert(pi.ident.to_string(), prog_acc);
                        }
                    }
                }
                visit::visit_local(self, local);
            }

            fn visit_expr_call(&mut self, node: &'ast ExprCall) {
                if let Expr::Path(ep) = &*node.func {
                    let full = path_tail_two(&ep.path);
                    let last = ep
                        .path
                        .segments
                        .last()
                        .map(|s| s.ident.to_string())
                        .unwrap_or_default();

                    if full == "CpiContext::new" || full == "CpiContext::new_with_signer" {
                        if let Some(first_arg) = node.args.first() {
                            if let Some(acc_name) = extract_account_name(first_arg) {
                                if self.raw_unvalidated.contains_key(&acc_name) {
                                    self.findings.push((
                                        first_arg.span(),
                                        format!(
                                            "Unvalidated raw account `{acc_name}` is passed as the CPI target program in `{full}`, allowing arbitrary program invocation."
                                        ),
                                        format!(
                                            "pub {acc_name}: Program<'info, Token>, // or Interface<'info, TokenInterface>"
                                        ),
                                    ));
                                }
                            }
                        }
                    } else if last == "invoke" || last == "invoke_signed" {
                        if let Some(first_arg) = node.args.first() {
                            // Direct inline Instruction { program_id: ... } or variable holding it
                            if let Some(acc) =
                                extract_instruction_program_account(first_arg, self.raw_unvalidated)
                            {
                                self.findings.push((
                                    first_arg.span(),
                                    format!(
                                        "`{last}` invokes an `Instruction` targeting unvalidated account `{acc}`."
                                    ),
                                    format!(
                                        "pub {acc}: Program<'info, TargetProgram>, // or require_keys_eq!({acc}.key(), EXPECTED_PROGRAM_ID)"
                                    ),
                                ));
                            } else if let Some(var_name) = extract_account_name(first_arg) {
                                if let Some(acc) = self.ix_program_sources.get(&var_name) {
                                    self.findings.push((
                                        first_arg.span(),
                                        format!(
                                            "`{last}` executes `{var_name}` whose `program_id` comes from unvalidated account `{acc}`."
                                        ),
                                        format!(
                                            "pub {acc}: Program<'info, TargetProgram>, // or #[account(address = EXPECTED_PROGRAM_ID)]"
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                }
                visit::visit_expr_call(self, node);
            }
        }

        let mut tracker = IxTracker {
            raw_unvalidated: &raw_unvalidated,
            ix_program_sources: &mut ix_program_sources,
            findings: Vec::new(),
        };
        tracker.visit_block(handler.block);

        for (span, msg, hint) in tracker.findings {
            ctx.push_finding("AG008", span, msg, hint);
        }
    }
}

fn handler_verifies_program_key(block: &Block, field_name: &str) -> bool {
    struct ProgKeyCheck<'a> {
        field: &'a str,
        verified: bool,
    }

    impl<'ast, 'a> Visit<'ast> for ProgKeyCheck<'a> {
        fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
            if matches!(node.op, syn::BinOp::Eq(_) | syn::BinOp::Ne(_))
                && (expr_mentions_ident(&node.left, self.field)
                    || expr_mentions_ident(&node.right, self.field))
            {
                self.verified = true;
            }
            visit::visit_expr_binary(self, node);
        }

        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            let name = mac
                .path
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .unwrap_or_default();
            if matches!(
                name.as_str(),
                "require_keys_eq" | "require_eq" | "require" | "assert_eq"
            ) {
                let mut found = false;
                collect_idents_from_tokens(mac.tokens.clone(), &mut |id| {
                    if id == self.field {
                        found = true;
                    }
                });
                if found {
                    self.verified = true;
                }
            }
            visit::visit_macro(self, mac);
        }
    }

    let mut check = ProgKeyCheck {
        field: field_name,
        verified: false,
    };
    check.visit_block(block);
    check.verified
}

fn extract_instruction_program_account(
    expr: &Expr,
    raw_unvalidated: &HashMap<String, proc_macro2::Span>,
) -> Option<String> {
    let mut found = None;
    match expr {
        Expr::Struct(es) => {
            if es
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "Instruction")
            {
                for f in &es.fields {
                    if let syn::Member::Named(id) = &f.member {
                        if id == "program_id" {
                            collect_idents_from_tokens(f.expr.to_token_stream(), &mut |tok| {
                                if raw_unvalidated.contains_key(tok) {
                                    found = Some(tok.to_string());
                                }
                            });
                        }
                    }
                }
            }
        }
        Expr::Call(ec) => {
            if let Expr::Path(ep) = &*ec.func {
                let joined = path_tail_two(&ep.path);
                // `spl_token::instruction::transfer(program_id, ...)` takes the program first
                if joined.starts_with("Instruction::") || joined.starts_with("instruction::") {
                    if let Some(first) = ec.args.first() {
                        collect_idents_from_tokens(first.to_token_stream(), &mut |tok| {
                            if raw_unvalidated.contains_key(tok) {
                                found = Some(tok.to_string());
                            }
                        });
                    }
                }
            }
        }
        Expr::Reference(r) => {
            return extract_instruction_program_account(&r.expr, raw_unvalidated);
        }
        Expr::Try(t) => {
            return extract_instruction_program_account(&t.expr, raw_unvalidated);
        }
        _ => {}
    }
    found
}

fn path_tail_two(path: &syn::Path) -> String {
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    if segs.len() >= 2 {
        format!("{}::{}", segs[segs.len() - 2], segs[segs.len() - 1])
    } else {
        segs.into_iter().next().unwrap_or_default()
    }
}

/// AG004: Missing `.reload()?` after CPI when the account's deserialized fields are read again.
pub fn detect_missing_reload_after_cpi(ctx: &mut AnalysisContext<'_>) {
    let handlers = ctx.handlers.clone();
    for handler in &handlers {
        let acc_struct = handler
            .context_struct
            .as_deref()
            .and_then(|name| ctx.find_struct(name))
            .cloned();

        let mut state = ReloadFlowState::new(acc_struct.as_ref(), &handler.param_names);
        analyze_block_for_stale_reads(handler.block, &mut state);
        for (span, msg, hint) in state.findings {
            ctx.push_finding("AG004", span, msg, hint);
        }
    }
}

#[derive(Clone)]
struct ReloadFlowState {
    /// Local variable alias -> canonical account field name
    aliases: HashMap<String, String>,
    /// Local variable holding CPI accounts struct or CpiContext -> touched canonical account names
    cpi_bindings: HashMap<String, HashSet<String>>,
    /// Known non-data fields (Signers / Programs) that shouldn't be tracked as deserialized mutable data
    non_data_fields: HashSet<String>,
    /// Currently stale accounts after a CPI -> (cpi_line, cpi_call_name)
    stale: HashMap<String, (usize, String)>,
    /// Locals known to hold a `CpiContext`
    cpi_contexts: HashSet<String>,
    findings: Vec<(proc_macro2::Span, String, String)>,
}

impl ReloadFlowState {
    fn new(acc_struct: Option<&AccountsStructInfo>, params: &HashSet<String>) -> Self {
        // `Schedule { rate: args.rate }` reads an instruction argument
        let mut non_data_fields = params.clone();
        if let Some(st) = acc_struct {
            for f in &st.fields {
                // `Account` and `InterfaceAccount` hold a copy made before the handler ran
                if matches!(
                    f.wrapper,
                    AccountWrapperKind::Account | AccountWrapperKind::InterfaceAccount
                ) {
                    non_data_fields.remove(&f.name);
                } else {
                    non_data_fields.insert(f.name.clone());
                }
            }
        }
        Self {
            aliases: HashMap::new(),
            cpi_bindings: HashMap::new(),
            non_data_fields,
            stale: HashMap::new(),
            cpi_contexts: HashSet::new(),
            findings: Vec::new(),
        }
    }

    fn resolve_alias(&self, name: &str) -> String {
        self.aliases
            .get(name)
            .cloned()
            .unwrap_or_else(|| name.to_string())
    }
}

const IMMUTABLE_OR_RAW_FIELDS: &[&str] = &[
    "key",
    "owner",
    "lamports",
    "data",
    "is_signer",
    "is_writable",
    "executable",
    "rent_epoch",
    "decimals",
    "bump",
];

fn analyze_block_for_stale_reads(block: &Block, state: &mut ReloadFlowState) {
    for stmt in &block.stmts {
        analyze_stmt(stmt, state);
    }
}

fn analyze_stmt(stmt: &Stmt, state: &mut ReloadFlowState) {
    match stmt {
        Stmt::Local(local) => {
            if let Some(init) = &local.init {
                // 1. Check stale reads in initializer BEFORE updating bindings
                check_expr_for_stale_reads(&init.expr, state);
                // 2. Process reloads & CPIs inside initializer
                process_expr_effects(&init.expr, state);

                // 3. Track aliases or CPI struct/context bindings
                if let Pat::Ident(pi) = &local.pat {
                    let var = pi.ident.to_string();
                    if let Some(accounts_set) = extract_cpi_accounts_from_expr(&init.expr, state) {
                        if expr_mentions_ident(&init.expr, "CpiContext") {
                            state.cpi_contexts.insert(var.clone());
                        }
                        state.cpi_bindings.insert(var.clone(), accounts_set);
                    } else if let Some(acc) = extract_ctx_account_alias(&init.expr) {
                        state.aliases.insert(var, acc);
                    }
                }
            }
        }
        Stmt::Expr(expr, _) => {
            analyze_expr_stmt(expr, state);
        }
        Stmt::Macro(sm) => {
            // Check macros like `require!(ctx.accounts.vault.amount >= x, ...)`
            check_macro_for_stale_reads(&sm.mac, state);
        }
        Stmt::Item(_) => {}
    }
}

fn analyze_expr_stmt(expr: &Expr, state: &mut ReloadFlowState) {
    match expr {
        Expr::Assign(assign) => {
            // Only RHS is read; LHS is written to!
            check_expr_for_stale_reads(&assign.right, state);
            process_expr_effects(&assign.right, state);
        }
        Expr::If(expr_if) => {
            check_expr_for_stale_reads(&expr_if.cond, state);
            process_expr_effects(&expr_if.cond, state);
            let mut then_state = state.clone();
            analyze_block_for_stale_reads(&expr_if.then_branch, &mut then_state);
            state
                .findings
                .extend(then_state.findings.drain(state.findings.len()..));
            if let Some((_, else_expr)) = &expr_if.else_branch {
                let mut else_state = state.clone();
                analyze_expr_stmt(else_expr, &mut else_state);
                state
                    .findings
                    .extend(else_state.findings.drain(state.findings.len()..));
            }
        }
        Expr::Block(b) => analyze_block_for_stale_reads(&b.block, state),
        Expr::ForLoop(fl) => {
            check_expr_for_stale_reads(&fl.expr, state);
            analyze_block_for_stale_reads(&fl.body, state);
        }
        Expr::While(wl) => {
            check_expr_for_stale_reads(&wl.cond, state);
            analyze_block_for_stale_reads(&wl.body, state);
        }
        Expr::Loop(lp) => analyze_block_for_stale_reads(&lp.body, state),
        _ => {
            check_expr_for_stale_reads(expr, state);
            process_expr_effects(expr, state);
        }
    }
}

fn extract_ctx_account_alias(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Reference(r) => extract_ctx_account_alias(&r.expr),
        Expr::Field(f) => {
            if let syn::Member::Named(member) = &f.member {
                if let Expr::Field(parent) = &*f.base {
                    if let syn::Member::Named(pm) = &parent.member {
                        if pm == "accounts" {
                            return Some(member.to_string());
                        }
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn extract_cpi_accounts_from_expr(expr: &Expr, state: &ReloadFlowState) -> Option<HashSet<String>> {
    match expr {
        Expr::Struct(es) => {
            // Transfer { from: ..., to: ..., authority: ... } or MintTo / Burn / TransferChecked
            let mut touched = HashSet::new();
            for field in &es.fields {
                // A CPI signs with its authority and leaves that account's data alone
                if let syn::Member::Named(id) = &field.member {
                    if is_privileged_authority_name(&id.to_string()) {
                        continue;
                    }
                }
                if let Some(name) = extract_account_name(&field.expr) {
                    let canonical = state.resolve_alias(&name);
                    if !state.non_data_fields.contains(&canonical) {
                        touched.insert(canonical);
                    }
                }
            }
            if !touched.is_empty() {
                return Some(touched);
            }
            None
        }
        Expr::Call(ec) => {
            if let Expr::Path(ep) = &*ec.func {
                let tail = path_tail_two(&ep.path);
                if tail == "CpiContext::new" || tail == "CpiContext::new_with_signer" {
                    if let Some(accounts_arg) = ec.args.iter().nth(1) {
                        if let Some(set) = extract_cpi_accounts_from_expr(accounts_arg, state) {
                            return Some(set);
                        }
                        if let Some(var) = extract_account_name(accounts_arg) {
                            if let Some(bound) = state.cpi_bindings.get(&var) {
                                return Some(bound.clone());
                            }
                        }
                    }
                }
            }
            None
        }
        Expr::MethodCall(mc) => {
            // CpiContext::new(...).with_remaining_accounts(...)
            extract_cpi_accounts_from_expr(&mc.receiver, state)
        }
        Expr::Try(t) => extract_cpi_accounts_from_expr(&t.expr, state),
        Expr::Paren(p) => extract_cpi_accounts_from_expr(&p.expr, state),
        _ => None,
    }
}

fn process_expr_effects(expr: &Expr, state: &mut ReloadFlowState) {
    struct EffectVisitor<'a> {
        state: &'a mut ReloadFlowState,
    }

    impl<'ast, 'a> Visit<'ast> for EffectVisitor<'a> {
        fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
            if node.method == "reload" {
                if let Some(acc) = extract_account_name(&node.receiver) {
                    let canonical = self.state.resolve_alias(&acc);
                    self.state.stale.remove(&canonical);
                }
            }
            visit::visit_expr_method_call(self, node);
        }

        fn visit_expr_call(&mut self, node: &'ast ExprCall) {
            if let Some((cpi_name, touched)) = detect_cpi_invocation(node, self.state) {
                let (cpi_line, _, _, _) = span_range(node.func.span());
                for acc in touched {
                    if !self.state.non_data_fields.contains(&acc) {
                        self.state.stale.insert(acc, (cpi_line, cpi_name.clone()));
                    }
                }
            }
            visit::visit_expr_call(self, node);
        }
    }

    let mut v = EffectVisitor { state };
    v.visit_expr(expr);
}

fn detect_cpi_invocation(
    call: &ExprCall,
    state: &ReloadFlowState,
) -> Option<(String, HashSet<String>)> {
    let Expr::Path(ep) = &*call.func else {
        return None;
    };
    let tail_two = path_tail_two(&ep.path);
    let last = ep
        .path
        .segments
        .last()
        .map(|s| s.ident.to_string())
        .unwrap_or_default();

    let is_known_cpi = matches!(last.as_str(), "invoke" | "invoke_signed")
        || tail_two.starts_with("token::")
        || tail_two.starts_with("token_2022::")
        || tail_two.starts_with("token_interface::")
        || tail_two.starts_with("system_program::")
        || tail_two.starts_with("associated_token::");

    let mut touched = HashSet::new();
    let mut has_cpi_ctx_arg = false;

    for arg in &call.args {
        if let Some(inline_set) = extract_cpi_accounts_from_expr(arg, state) {
            has_cpi_ctx_arg |= expr_mentions_ident(arg, "CpiContext");
            touched.extend(inline_set);
        } else if let Some(var) = extract_account_name(arg) {
            if let Some(bound) = state.cpi_bindings.get(&var) {
                has_cpi_ctx_arg |= state.cpi_contexts.contains(&var);
                touched.extend(bound.iter().cloned());
            } else if matches!(last.as_str(), "invoke" | "invoke_signed") {
                let canonical = state.resolve_alias(&var);
                touched.insert(canonical);
            }
        } else if matches!(last.as_str(), "invoke" | "invoke_signed") {
            // Inspect slice &[acc1.to_account_info(), acc2.to_account_info()]
            collect_slice_accounts(arg, state, &mut touched);
        }
    }

    if (is_known_cpi || has_cpi_ctx_arg) && !touched.is_empty() {
        Some((tail_two, touched))
    } else {
        None
    }
}

fn collect_slice_accounts(expr: &Expr, state: &ReloadFlowState, out: &mut HashSet<String>) {
    match expr {
        Expr::Reference(r) => collect_slice_accounts(&r.expr, state, out),
        Expr::Array(arr) => {
            for elem in &arr.elems {
                if let Some(name) = extract_account_name(elem) {
                    out.insert(state.resolve_alias(&name));
                }
            }
        }
        _ => {}
    }
}

fn check_expr_for_stale_reads(expr: &Expr, state: &mut ReloadFlowState) {
    if state.stale.is_empty() {
        return;
    }

    struct StaleReadChecker<'a> {
        state: &'a ReloadFlowState,
        hits: Vec<(proc_macro2::Span, String, String)>,
    }

    impl<'ast, 'a> Visit<'ast> for StaleReadChecker<'a> {
        fn visit_expr_field(&mut self, node: &'ast ExprField) {
            if let syn::Member::Named(field_ident) = &node.member {
                let field_name = field_ident.to_string();
                if !IMMUTABLE_OR_RAW_FIELDS.contains(&field_name.as_str()) {
                    if let Some(acc) = extract_direct_account_receiver(&node.base) {
                        let canonical = self.state.resolve_alias(&acc);
                        if let Some((cpi_line, cpi_name)) = self.state.stale.get(&canonical) {
                            self.hits.push((
                                field_ident.span(),
                                format!(
                                    "Deserialized field `{canonical}.{field_name}` is read after CPI `{cpi_name}` (line {cpi_line}) without calling `{canonical}.reload()?` first."
                                ),
                                format!(
                                    "ctx.accounts.{canonical}.reload()?;\nlet value = ctx.accounts.{canonical}.{field_name};"
                                ),
                            ));
                        }
                    }
                }
            }
            visit::visit_expr_field(self, node);
        }

        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            check_macro_tokens_for_stale_reads(mac, self.state, &mut self.hits);
            visit::visit_macro(self, mac);
        }
    }

    let mut checker = StaleReadChecker {
        state,
        hits: Vec::new(),
    };
    checker.visit_expr(expr);
    state.findings.extend(checker.hits);
}

fn check_macro_for_stale_reads(mac: &syn::Macro, state: &mut ReloadFlowState) {
    if state.stale.is_empty() {
        return;
    }
    let mut hits = Vec::new();
    check_macro_tokens_for_stale_reads(mac, state, &mut hits);
    state.findings.extend(hits);
}

fn check_macro_tokens_for_stale_reads(
    mac: &syn::Macro,
    state: &ReloadFlowState,
    hits: &mut Vec<(proc_macro2::Span, String, String)>,
) {
    // Parse comma-separated expressions inside require!/assert! macros when possible
    let parsed: syn::Result<syn::punctuated::Punctuated<Expr, syn::Token![,]>> =
        mac.parse_body_with(syn::punctuated::Punctuated::parse_terminated);
    if let Ok(exprs) = parsed {
        let mut temp_state = state.clone();
        let before = temp_state.findings.len();
        for e in &exprs {
            check_expr_for_stale_reads(e, &mut temp_state);
        }
        hits.extend(temp_state.findings.drain(before..));
    }
}

/// Extracts `acc` ONLY when `expr` is `ctx.accounts.acc` or a bare local alias `acc`
/// (avoiding matching `ctx.accounts` itself).
fn extract_direct_account_receiver(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(p) => p.path.get_ident().map(|i| i.to_string()),
        Expr::Field(f) => {
            if let syn::Member::Named(member) = &f.member {
                if let Expr::Field(parent) = &*f.base {
                    if let syn::Member::Named(pm) = &parent.member {
                        if pm == "accounts" {
                            return Some(member.to_string());
                        }
                    }
                }
                if matches!(&*f.base, Expr::Path(p) if p.path.is_ident("self")) {
                    return Some(member.to_string());
                }
            }
            None
        }
        Expr::Paren(p) => extract_direct_account_receiver(&p.expr),
        _ => None,
    }
}

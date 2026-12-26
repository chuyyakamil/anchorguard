use crate::ast_utils::{
    block_checks_account_key, block_checks_account_property, block_compares_keys,
    block_decodes_untagged, block_forwards_to_cpi, block_mentions_any_ident,
    collect_idents_from_tokens, expr_mentions_ident, is_privileged_authority_name,
    is_program_field_name, is_token_or_mint_type, span_range, AccountWrapperKind,
};
use crate::detectors::AnalysisContext;
use crate::index::{block_validates_accounts, callee_name};
use quote::ToTokens;
use std::collections::HashSet;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, ExprAssign, ExprCall, ExprField, ExprForLoop, ExprMethodCall};

/// AG001: Missing Signer constraint / raw AccountInfo authority without signer check.
pub fn detect_missing_signer(ctx: &mut AnalysisContext<'_>) {
    let structs = ctx.program_structs();
    for acc_struct in &structs {
        // An unverified target program can skip the signature check
        let trusts_cpi_target = !acc_struct.fields.iter().any(|f| {
            is_program_field_name(&f.name)
                && f.wrapper.is_raw_unchecked()
                && f.constraints.address.is_none()
                && !ctx
                    .index
                    .struct_checked(&acc_struct.name, |b| block_checks_account_key(b, &f.name))
        });
        for field in &acc_struct.fields {
            // An incoming authority is only recorded, it approves nothing
            if !is_privileged_authority_name(&field.name) || field.name.starts_with("new_") {
                continue;
            }
            if matches!(field.wrapper, AccountWrapperKind::Signer) {
                continue;
            }
            if field.constraints.is_signer || field.constraints.has_seeds {
                continue;
            }
            if !matches!(
                field.wrapper,
                AccountWrapperKind::AccountInfo
                    | AccountWrapperKind::UncheckedAccount
                    | AccountWrapperKind::SystemAccount
            ) {
                continue;
            }

            let checked_in_handler = ctx.index.struct_checked(&acc_struct.name, |b| {
                block_checks_account_property(b, &field.name, "is_signer")
                    || (trusts_cpi_target && block_forwards_to_cpi(b, &field.name))
            });
            if checked_in_handler {
                continue;
            }

            ctx.push_finding(
                "AG001",
                field.span,
                format!(
                    "Privileged account `{}` in `{}` is typed as `{:?}` without `Signer<'info>`, `#[account(signer)]`, PDA `seeds`, or an explicit `.is_signer` verification.",
                    field.name, acc_struct.name, field.wrapper
                ),
                format!("pub {}: Signer<'info>,", field.name),
            );
        }
    }

    // Native / standalone Solana instruction handlers taking AccountInfo slices/args directly
    let native_handlers: Vec<_> = ctx
        .handlers
        .iter()
        .filter(|h| !h.in_program_mod && h.context_struct.is_none())
        .cloned()
        .collect();
    for handler in &native_handlers {
        let mut raw_auths: Vec<(String, proc_macro2::Span)> = Vec::new();
        for input in &handler.sig.inputs {
            if let syn::FnArg::Typed(pt) = input {
                if let syn::Pat::Ident(pi) = &*pt.pat {
                    let name = pi.ident.to_string();
                    let ty_str = pt.ty.to_token_stream().to_string();
                    // A helper's caller owns the check, and callers are scanned themselves
                    if is_privileged_authority_name(&name)
                        && ty_str.contains("AccountInfo")
                        && !ctx.index.is_called(&handler.name)
                    {
                        raw_auths.push((name, pi.ident.span()));
                    }
                }
            }
        }
        // Also find `let authority = next_account_info(...)`
        struct NextAccFinder(Vec<(String, proc_macro2::Span)>);
        impl<'ast> Visit<'ast> for NextAccFinder {
            fn visit_local(&mut self, local: &'ast syn::Local) {
                if let syn::Pat::Ident(pi) = &local.pat {
                    let name = pi.ident.to_string();
                    if is_privileged_authority_name(&name) {
                        if let Some(init) = &local.init {
                            if expr_mentions_ident(&init.expr, "next_account_info") {
                                self.0.push((name, pi.ident.span()));
                            }
                        }
                    }
                }
                visit::visit_local(self, local);
            }
        }
        let mut finder = NextAccFinder(Vec::new());
        finder.visit_block(handler.block);
        raw_auths.extend(finder.0);

        for (name, span) in raw_auths {
            if !block_checks_account_property(handler.block, &name, "is_signer")
                && !block_forwards_to_cpi(handler.block, &name)
            {
                ctx.push_finding(
                    "AG001",
                    span,
                    format!(
                        "Authority `AccountInfo` `{}` in `{}` is used without checking `{}.is_signer`.",
                        name, handler.name, name
                    ),
                    format!(
                        "if !{name}.is_signer {{ return Err(ProgramError::MissingRequiredSignature); }}"
                    ),
                );
            }
        }
    }
}

/// AG002: Missing owner / Account<'info, T> type check on UncheckedAccount / AccountInfo without /// CHECK: or explicit owner check.
pub fn detect_unchecked_account_owner(ctx: &mut AnalysisContext<'_>) {
    let structs = ctx.program_structs();
    // Skip fields already reported on the exact same line by AG001 or AG008
    let already_flagged_lines: HashSet<usize> = ctx
        .findings
        .iter()
        .filter(|f| f.rule_id == "AG001" || f.rule_id == "AG008")
        .map(|f| f.line)
        .collect();

    for acc_struct in &structs {
        for field in &acc_struct.fields {
            if !field.wrapper.is_raw_unchecked() {
                continue;
            }
            let (line, _, _, _) = span_range(field.span);
            if already_flagged_lines.contains(&line) {
                continue;
            }
            let name = field.name.as_str();
            // Runs before the CHECK exemption: that comment does not say which type was decoded
            if field.constraints.address.is_none()
                && !field.constraints.has_seeds
                && ctx
                    .index
                    .struct_checked(&acc_struct.name, |b| block_decodes_untagged(b, name))
            {
                ctx.push_finding(
                    "AG002",
                    field.span,
                    format!(
                        "Raw `{:?}` field `{}` in `{}` is decoded with `try_from_slice` and no discriminator check, so another account type with the same layout is accepted (type cosplay).",
                        field.wrapper, field.name, acc_struct.name
                    ),
                    format!("pub {}: Account<'info, State>,", field.name),
                );
                continue;
            }

            if is_program_field_name(&field.name) && field.has_check_comment {
                continue;
            }
            if field.has_check_comment
                || field.constraints.owner.is_some()
                || field.constraints.address.is_some()
                || field.constraints.has_seeds
                || field.constraints.is_signer
                || field.constraints.executable
            {
                continue;
            }

            let bound_by_neighbour = acc_struct
                .fields
                .iter()
                .any(|f| f.constraints.constraint_idents.contains(name));
            if bound_by_neighbour
                || ctx.index.struct_checked(&acc_struct.name, |b| {
                    block_checks_account_property(b, name, "owner")
                        || block_checks_account_property(b, name, "is_signer")
                        || block_checks_account_key(b, name)
                })
            {
                continue;
            }

            ctx.push_finding(
                "AG002",
                field.span,
                format!(
                    "Raw `{:?}` field `{}` in `{}` has no `/// CHECK:` safety annotation, no `#[account(owner = ...)]` or `address = ...` constraint, and no runtime `.owner` verification.",
                    field.wrapper, field.name, acc_struct.name
                ),
                // A program account is owned by its loader, so an owner check says nothing about it.
                if field.name.ends_with("program") {
                    format!(
                        "/// CHECK: Address is pinned to the expected program ID.\n#[account(address = EXPECTED_PROGRAM_ID)]\npub {}: UncheckedAccount<'info>,",
                        field.name
                    )
                } else {
                    format!(
                        "/// CHECK: Account owner is verified against the expected program ID.\n#[account(owner = EXPECTED_PROGRAM_ID)]\npub {}: UncheckedAccount<'info>,",
                        field.name
                    )
                },
            );
        }
    }
}

/// AG005: Unvalidated ctx.remaining_accounts traversal without owner/key/discriminator checks.
pub fn detect_unvalidated_remaining_accounts(ctx: &mut AnalysisContext<'_>) {
    let handlers = ctx.handlers.clone();
    for handler in &handlers {
        struct RemAccVisitor {
            unvalidated_spans: Vec<proc_macro2::Span>,
            in_validated_scope: bool,
        }

        impl RemAccVisitor {
            fn scope_validates_accounts(block: &Block) -> bool {
                block_validates_accounts(block)
            }
        }

        impl<'ast> Visit<'ast> for RemAccVisitor {
            fn visit_expr_for_loop(&mut self, node: &'ast ExprForLoop) {
                if expr_mentions_ident(&node.expr, "remaining_accounts") {
                    if !Self::scope_validates_accounts(&node.body) {
                        self.unvalidated_spans.push(node.expr.span());
                    }
                    let prev = self.in_validated_scope;
                    self.in_validated_scope = true;
                    visit::visit_expr_for_loop(self, node);
                    self.in_validated_scope = prev;
                    return;
                }
                visit::visit_expr_for_loop(self, node);
            }

            fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
                // Counting accounts reads none of them
                let is_count = matches!(node.method.to_string().as_str(), "len" | "is_empty");
                if is_count
                    && matches!(&*node.receiver, Expr::Field(f)
                        if matches!(&f.member, syn::Member::Named(id) if id == "remaining_accounts"))
                {
                    return;
                }
                visit::visit_expr_method_call(self, node);
            }

            fn visit_expr_field(&mut self, node: &'ast ExprField) {
                if !self.in_validated_scope {
                    if let syn::Member::Named(ident) = &node.member {
                        if ident == "remaining_accounts" {
                            self.unvalidated_spans.push(ident.span());
                        }
                    }
                }
                visit::visit_expr_field(self, node);
            }
        }

        let handler_validates = RemAccVisitor::scope_validates_accounts(handler.block)
            || remaining_accounts_delegated(handler.block, ctx.index);
        let mut visitor = RemAccVisitor {
            unvalidated_spans: Vec::new(),
            in_validated_scope: false,
        };
        visitor.visit_block(handler.block);

        for span in visitor.unvalidated_spans {
            // If `remaining_accounts` was used outside a `for` loop (e.g., direct indexing) and
            // the whole handler validates owner/PDA/deserialization, treat as safe.
            if handler_validates {
                let is_for_loop_only = {
                    struct HasUncheckedLoop(bool);
                    impl<'ast> Visit<'ast> for HasUncheckedLoop {
                        fn visit_expr_for_loop(&mut self, node: &'ast ExprForLoop) {
                            if expr_mentions_ident(&node.expr, "remaining_accounts")
                                && !RemAccVisitor::scope_validates_accounts(&node.body)
                            {
                                self.0 = true;
                            }
                            visit::visit_expr_for_loop(self, node);
                        }
                    }
                    let mut h = HasUncheckedLoop(false);
                    h.visit_block(handler.block);
                    h.0
                };
                if !is_for_loop_only {
                    continue;
                }
            }

            ctx.push_finding(
                "AG005",
                span,
                format!(
                    "`ctx.remaining_accounts` in `{}` is accessed without validating account ownership (`.owner`), PDA derivation (`find_program_address`), or Anchor discriminator deserialization.",
                    handler.name
                ),
                "// T is the expected state type. This checks the owner and the discriminator.\nlet state: Account<T> = Account::try_from(acc)?;\nlet (expected, _) = Pubkey::find_program_address(&[b\"seed\", state.authority.as_ref()], ctx.program_id);\nrequire_keys_eq!(acc.key(), expected, ErrorCode::InvalidPda);",
            );
        }
    }
}

/// Every call that receives `remaining_accounts` (or a local bound to it) either checks the
/// accounts, here or in another file of the crate, or passes them on to a CPI.
fn remaining_accounts_delegated(block: &Block, index: &crate::index::CrateIndex<'_>) -> bool {
    struct Delegation<'i> {
        index: &'i crate::index::CrateIndex<'i>,
        aliases: HashSet<String>,
        passed: usize,
        unverified: bool,
    }

    impl Delegation<'_> {
        fn passes(&self, args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>) -> bool {
            args.iter().any(|a| {
                expr_mentions_ident(a, "remaining_accounts")
                    || self.aliases.iter().any(|n| expr_mentions_ident(a, n))
            })
        }

        fn record(&mut self, callee: &str) {
            // Wrappers around the argument, as in `Some(...)` or `iter.next().ok_or(...)`
            if matches!(callee, "Some" | "Ok" | "msg") {
                return;
            }
            self.passed += 1;
            let to_cpi = matches!(
                callee,
                "invoke" | "invoke_signed" | "with_remaining_accounts"
            );
            if !to_cpi && !self.index.callee_validates_accounts(callee) {
                self.unverified = true;
            }
        }
    }

    impl<'ast> Visit<'ast> for Delegation<'_> {
        fn visit_local(&mut self, local: &'ast syn::Local) {
            if let Some(init) = &local.init {
                let mut head = &*init.expr;
                loop {
                    head = match head {
                        Expr::MethodCall(m) => &m.receiver,
                        Expr::Reference(r) => &r.expr,
                        _ => break,
                    };
                }
                if matches!(head, Expr::Field(_)) && expr_mentions_ident(head, "remaining_accounts")
                {
                    crate::ast_utils::collect_pat_idents(&local.pat, &mut self.aliases);
                }
            }
            visit::visit_local(self, local);
        }

        fn visit_expr_call(&mut self, node: &'ast ExprCall) {
            if self.passes(&node.args) {
                self.record(&callee_name(&node.func).unwrap_or_default());
            }
            visit::visit_expr_call(self, node);
        }

        fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
            if self.passes(&node.args) {
                self.record(&node.method.to_string());
            }
            visit::visit_expr_method_call(self, node);
        }

        fn visit_expr_index(&mut self, node: &'ast syn::ExprIndex) {
            // `remaining_accounts[0]` used in place
            if !matches!(&*node.index, Expr::Range(_))
                && expr_mentions_ident(&node.expr, "remaining_accounts")
            {
                self.unverified = true;
            }
            visit::visit_expr_index(self, node);
        }
    }

    let mut d = Delegation {
        index,
        aliases: HashSet::new(),
        passed: 0,
        unverified: false,
    };
    d.visit_block(block);
    d.passed > 0 && !d.unverified
}

/// AG006: PDA bump / canonical seed pitfall or unguarded init_if_needed.
pub fn detect_pda_and_init_if_needed(ctx: &mut AnalysisContext<'_>) {
    let structs = ctx.accounts_structs.clone();
    for acc_struct in &structs {
        let handlers = ctx.handlers_for_struct(&acc_struct.name);
        let handler_params: HashSet<String> = handlers
            .iter()
            .flat_map(|h| h.param_names.iter().cloned())
            .collect();

        for field in &acc_struct.fields {
            // 1. init_if_needed without re-initialization guard on custom state account
            if field.constraints.is_init_if_needed
                && !field.constraints.has_token_binding
                && !is_token_or_mint_type(field.inner_type.as_deref())
            {
                let has_init_guard = !handlers.is_empty()
                    && handlers.iter().all(|h| {
                        block_mentions_any_ident(
                            h.block,
                            &["is_initialized", "initialized", "AlreadyInitialized"],
                        )
                    });
                if !has_init_guard {
                    ctx.push_finding(
                        "AG006",
                        field.span,
                        format!(
                            "Field `{}` in `{}` uses `#[account(init_if_needed, ...)]` without an explicit initialization guard (`is_initialized`), risking re-initialization attacks.",
                            field.name, acc_struct.name
                        ),
                        format!(
                            "#[account(init, payer = payer, space = 8 + ..., seeds = [b\"{}\", authority.key().as_ref()], bump)]",
                            field.name
                        ),
                    );
                }
            }

            // 2. seeds = [...] without bump constraint
            if field.constraints.has_seeds && !field.constraints.has_bump {
                ctx.push_finding(
                    "AG006",
                    field.span,
                    format!(
                        "PDA field `{}` in `{}` defines `seeds = [...]` without a canonical `bump` constraint.",
                        field.name, acc_struct.name
                    ),
                    "#[account(seeds = [...], bump)]",
                );
            }

            // 3. bump = <caller_supplied_arg> instead of canonical `bump` or stored `state.bump`
            if let Some(bump_expr) = &field.constraints.bump_expr {
                let trimmed = bump_expr.trim();
                let is_bare_ident = !trimmed.contains('.')
                    && !trimmed.contains(':')
                    && !trimmed.contains('(')
                    && !trimmed.is_empty();
                if is_bare_ident
                    && (handler_params.contains(trimmed)
                        || trimmed.to_ascii_lowercase().contains("bump"))
                {
                    ctx.push_finding(
                        "AG006",
                        field.span,
                        format!(
                            "PDA field `{}` in `{}` binds `bump = {}` to an unverified caller-supplied bump instead of using Anchor's canonical `bump` or a stored PDA bump field.",
                            field.name, acc_struct.name, trimmed
                        ),
                        "#[account(seeds = [...], bump)] // or bump = state.bump",
                    );
                }
            }
        }
    }

    // 4. Direct Pubkey::create_program_address(...) without canonical find_program_address
    let handlers = ctx.handlers.clone();
    for handler in &handlers {
        let uses_find_pda = block_mentions_any_ident(handler.block, &["find_program_address"]);
        struct CreatePdaFinder(Vec<proc_macro2::Span>);
        impl<'ast> Visit<'ast> for CreatePdaFinder {
            fn visit_expr_call(&mut self, node: &'ast ExprCall) {
                if let Expr::Path(ep) = &*node.func {
                    if ep
                        .path
                        .segments
                        .last()
                        .is_some_and(|s| s.ident == "create_program_address")
                    {
                        self.0.push(node.func.span());
                    }
                }
                visit::visit_expr_call(self, node);
            }
        }
        let mut finder = CreatePdaFinder(Vec::new());
        finder.visit_block(handler.block);
        if !uses_find_pda {
            for span in finder.0 {
                ctx.push_finding(
                    "AG006",
                    span,
                    format!(
                        "`create_program_address` in `{}` does not guarantee the canonical PDA bump and allows non-canonical bump spoofing.",
                        handler.name
                    ),
                    "let (pda, canonical_bump) = Pubkey::find_program_address(&[b\"seed\", user.key().as_ref()], ctx.program_id);",
                );
            }
        }
    }
}

/// AG007: Missing has_one / constraint relationship between mutable state account and authority/mint.
pub fn detect_missing_has_one(ctx: &mut AnalysisContext<'_>) {
    let structs = ctx.program_structs();
    for acc_struct in &structs {
        let authority_candidates: Vec<String> = acc_struct
            .fields
            .iter()
            .filter(|f| {
                is_privileged_authority_name(&f.name)
                    && !matches!(f.name.as_str(), "payer" | "fee_payer")
            })
            .map(|f| f.name.clone())
            .collect();

        let mint_candidates: Vec<String> = acc_struct
            .fields
            .iter()
            .filter(|f| f.inner_type.as_deref() == Some("Mint") || f.name == "mint")
            .map(|f| f.name.clone())
            .collect();

        if authority_candidates.is_empty() && mint_candidates.is_empty() {
            continue;
        }

        // A signer pinned to a fixed key or checked on its own field is authorised already
        let signer_pinned = acc_struct.fields.iter().any(|f| {
            authority_candidates.contains(&f.name)
                && (f.constraints.address.is_some() || !f.constraints.constraints.is_empty())
        });
        if signer_pinned {
            continue;
        }

        for field in &acc_struct.fields {
            if !field.wrapper.is_typed_state()
                || !field.constraints.is_mut
                || field.constraints.is_init
                || is_token_or_mint_type(field.inner_type.as_deref())
            {
                continue;
            }

            // Already constrained via has_one, constraint, seeds, or address
            if !field.constraints.has_one.is_empty()
                || !field.constraints.constraints.is_empty()
                || field.constraints.has_seeds
                || field.constraints.address.is_some()
            {
                continue;
            }

            // The relation can sit on the other side: `address = pool.authority`
            let bound_by_neighbour = acc_struct.fields.iter().any(|f| {
                f.name != field.name && f.constraints.constraint_idents.contains(&field.name)
            });
            if bound_by_neighbour {
                continue;
            }

            let all_candidates: Vec<&String> = authority_candidates
                .iter()
                .chain(mint_candidates.iter())
                .collect();

            let checked_in_handler = ctx.index.struct_checked(&acc_struct.name, |b| {
                all_candidates
                    .iter()
                    .any(|cand| block_compares_keys(b, &field.name, cand))
            });
            if checked_in_handler {
                continue;
            }

            let suggested = authority_candidates
                .first()
                .or_else(|| mint_candidates.first())
                .map(|s| s.as_str())
                .unwrap_or("authority");

            ctx.push_finding(
                "AG007",
                field.span,
                format!(
                    "Mutable state account `{}` in `{}` is not bound to `{}` via `has_one`, `constraint`, PDA `seeds`, or an explicit runtime key check.",
                    field.name, acc_struct.name, suggested
                ),
                format!(
                    "#[account(mut, has_one = {})]\npub {}: Account<'info, {}>,",
                    suggested,
                    field.name,
                    field.inner_type.as_deref().unwrap_or("State")
                ),
            );
        }
    }
}

/// AG009: Account closing / revival pitfall via manual lamport draining without data zeroing & closed discriminator.
pub fn detect_insecure_account_close(ctx: &mut AnalysisContext<'_>) {
    let handlers = ctx.handlers.clone();
    for handler in &handlers {
        struct LamportDrainFinder(Vec<proc_macro2::Span>);

        impl<'ast> Visit<'ast> for LamportDrainFinder {
            fn visit_expr_assign(&mut self, node: &'ast ExprAssign) {
                let lhs_mentions_lamports =
                    expr_mentions_ident(&node.left, "try_borrow_mut_lamports")
                        || (expr_mentions_ident(&node.left, "lamports")
                            && expr_mentions_ident(&node.left, "borrow_mut"));
                let rhs_is_zero = matches!(
                    &*node.right,
                    Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Int(li),
                        ..
                    }) if li.base10_digits() == "0"
                );
                if lhs_mentions_lamports && rhs_is_zero {
                    self.0.push(node.span());
                }
                visit::visit_expr_assign(self, node);
            }

            fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
                if matches!(node.op, syn::BinOp::SubAssign(_)) {
                    let lhs_mentions_lamports =
                        expr_mentions_ident(&node.left, "try_borrow_mut_lamports")
                            || (expr_mentions_ident(&node.left, "lamports")
                                && expr_mentions_ident(&node.left, "borrow_mut"));
                    let rhs_drains_all = expr_mentions_ident(&node.right, "lamports");
                    if lhs_mentions_lamports && rhs_drains_all {
                        self.0.push(node.span());
                    }
                }
                visit::visit_expr_binary(self, node);
            }

            fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
                if node.method == "sub_lamports"
                    && node.args.iter().any(|a| expr_mentions_ident(a, "lamports"))
                {
                    self.0.push(node.method.span());
                }
                visit::visit_expr_method_call(self, node);
            }
        }

        let mut finder = LamportDrainFinder(Vec::new());
        finder.visit_block(handler.block);
        if finder.0.is_empty() {
            continue;
        }

        // Safe manual close requires writing CLOSED_ACCOUNT_DISCRIMINATOR, clearing/truncating data,
        // AND reassigning account ownership to the System Program.
        let mut has_closed_discriminator = false;
        let mut has_data_clear = false;
        let mut has_owner_reassign = false;
        collect_idents_from_tokens(handler.block.to_token_stream(), &mut |id| {
            if matches!(id, "CLOSED_ACCOUNT_DISCRIMINATOR" | "MAX") {
                has_closed_discriminator = true;
            }
            if matches!(
                id,
                "fill"
                    | "realloc"
                    | "copy_from_slice"
                    | "write_all"
                    | "CLOSED_ACCOUNT_DISCRIMINATOR"
            ) {
                has_data_clear = true;
            }
            if matches!(id, "assign" | "system_program") {
                has_owner_reassign = true;
            }
        });

        if has_closed_discriminator && has_data_clear && has_owner_reassign {
            continue;
        }

        for span in finder.0 {
            ctx.push_finding(
                "AG009",
                span,
                format!(
                    "Manual account lamport draining in `{}` does not zero account data, write `CLOSED_ACCOUNT_DISCRIMINATOR`, and reassign ownership to System Program, leaving the account vulnerable to same-transaction revival.",
                    handler.name
                ),
                "#[account(mut, close = destination, has_one = authority)]\npub target_account: Account<'info, State>,",
            );
        }
    }
}

/// AG011: Unsafe Account `realloc` without `realloc::zero = true`, valid mutable signer `realloc::payer`,
/// or size bound on caller-supplied reallocation length; also flags raw `AccountInfo::realloc(_, false)`.
pub fn detect_unsafe_account_realloc(ctx: &mut AnalysisContext<'_>) {
    let structs = ctx.accounts_structs.clone();
    for acc_struct in &structs {
        let handlers = ctx.handlers_for_struct(&acc_struct.name);
        let handler_params: HashSet<String> = handlers
            .iter()
            .flat_map(|h| h.param_names.iter().cloned())
            .collect();

        for field in &acc_struct.fields {
            let Some(realloc_expr) = &field.constraints.realloc_expr else {
                continue;
            };

            let mut issues: Vec<String> = Vec::new();

            // 1. Check realloc::zero = true hygiene
            match field.constraints.realloc_zero.as_deref().map(str::trim) {
                Some("true") => {}
                Some("false") => {
                    issues.push(
                        "`realloc::zero = false` skips zero-initialization of newly allocated bytes, risking stale data resurrection".to_string(),
                    );
                }
                Some(other) => {
                    issues.push(format!(
                        "`realloc::zero = {other}` is not statically guaranteed to be `true`"
                    ));
                }
                None => {
                    issues.push("missing `realloc::zero = true` constraint".to_string());
                }
            }

            // 2. Check realloc::payer presence & mut/signer hygiene
            match field.constraints.realloc_payer.as_deref().map(str::trim) {
                None => {
                    issues.push("missing `realloc::payer = <mut_signer>` constraint".to_string());
                }
                Some(payer_name) => {
                    if let Some(payer_field) =
                        acc_struct.fields.iter().find(|f| f.name == payer_name)
                    {
                        let payer_is_signer =
                            matches!(payer_field.wrapper, AccountWrapperKind::Signer)
                                || payer_field.constraints.is_signer;
                        if !payer_field.constraints.is_mut || !payer_is_signer {
                            issues.push(format!(
                                "`realloc::payer = {payer_name}` must be both `#[account(mut)]` and `Signer<'info>`"
                            ));
                        }
                    }
                }
            }

            // 3. Check unbounded caller-supplied realloc length
            let param_refs: Vec<String> = field
                .constraints
                .realloc_idents
                .iter()
                .filter(|id| handler_params.contains(*id))
                .cloned()
                .collect();
            if !param_refs.is_empty() {
                let bounded_in_constraint = field.constraints.constraints.iter().any(|c| {
                    (c.contains("<=") || c.contains('<'))
                        && param_refs.iter().any(|p| c.contains(p.as_str()))
                });
                let bounded_in_handlers = !handlers.is_empty()
                    && handlers.iter().all(|h| {
                        param_refs
                            .iter()
                            .all(|p| block_bounds_param(h.block, p.as_str()))
                    });
                if !bounded_in_constraint && !bounded_in_handlers {
                    issues.push(format!(
                        "realloc size `{realloc_expr}` depends on unbounded caller input (`{}`) without an explicit upper-bound check (Solana caps per-ix growth at 10 KiB)",
                        param_refs.join(", ")
                    ));
                }
            }

            if !issues.is_empty() {
                let suggested_payer = field
                    .constraints
                    .realloc_payer
                    .as_deref()
                    .unwrap_or("payer");
                ctx.push_finding(
                    "AG011",
                    field.span,
                    format!(
                        "Unsafe `realloc` on `{}` in `{}`: {}.",
                        field.name,
                        acc_struct.name,
                        issues.join("; ")
                    ),
                    format!(
                        "#[account(mut, realloc = {realloc_expr}, realloc::payer = {suggested_payer}, realloc::zero = true)]"
                    ),
                );
            }
        }
    }

    // Also detect raw low-level `account.realloc(new_len, false)` calls in instruction handlers
    let handlers = ctx.handlers.clone();
    for handler in &handlers {
        struct RawReallocFinder(Vec<proc_macro2::Span>);

        impl<'ast> Visit<'ast> for RawReallocFinder {
            fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
                if node.method == "realloc" && node.args.len() >= 2 {
                    if let Some(Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Bool(lb),
                        ..
                    })) = node.args.iter().nth(1)
                    {
                        if !lb.value {
                            self.0.push(node.method.span());
                        }
                    }
                }
                visit::visit_expr_method_call(self, node);
            }
        }

        let mut finder = RawReallocFinder(Vec::new());
        finder.visit_block(handler.block);
        for span in finder.0 {
            ctx.push_finding(
                "AG011",
                span,
                format!(
                    "Low-level `.realloc(..., false)` in `{}` disables zero-initialization (`zero_init = false`), risking stale byte exposure or state resurrection.",
                    handler.name
                ),
                "account_info.realloc(new_len, true)?;",
            );
        }
    }
}

fn block_bounds_param(block: &Block, param: &str) -> bool {
    struct BoundChecker<'a> {
        param: &'a str,
        bounded: bool,
    }

    impl<'ast, 'a> Visit<'ast> for BoundChecker<'a> {
        fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
            if matches!(
                node.op,
                syn::BinOp::Le(_) | syn::BinOp::Lt(_) | syn::BinOp::Ge(_) | syn::BinOp::Gt(_)
            ) && (expr_mentions_ident(&node.left, self.param)
                || expr_mentions_ident(&node.right, self.param))
            {
                self.bounded = true;
            }
            visit::visit_expr_binary(self, node);
        }

        fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
            if matches!(
                node.method.to_string().as_str(),
                "min" | "clamp" | "checked_sub"
            ) && (expr_mentions_ident(&node.receiver, self.param)
                || node.args.iter().any(|a| expr_mentions_ident(a, self.param)))
            {
                self.bounded = true;
            }
            visit::visit_expr_method_call(self, node);
        }

        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            let mac_name = mac
                .path
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .unwrap_or_default();
            if matches!(
                mac_name.as_str(),
                "require" | "require_gte" | "require_gt" | "assert"
            ) {
                let mut has_param = false;
                let tokens_str = mac.tokens.to_string();
                collect_idents_from_tokens(mac.tokens.clone(), &mut |id| {
                    if id == self.param {
                        has_param = true;
                    }
                });
                if has_param
                    && (tokens_str.contains("<=")
                        || tokens_str.contains('<')
                        || tokens_str.contains(">=")
                        || tokens_str.contains('>'))
                {
                    self.bounded = true;
                }
            }
            visit::visit_macro(self, mac);
        }
    }

    let mut checker = BoundChecker {
        param,
        bounded: false,
    };
    checker.visit_block(block);
    checker.bounded
}

/// AG012: Duplicate mutable Anchor state accounts without key inequality constraint (aliasing / exit overwrite).
pub fn detect_duplicate_mutable_accounts(ctx: &mut AnalysisContext<'_>) {
    let structs = ctx.program_structs();
    for acc_struct in &structs {
        let mut_state_fields: Vec<_> = acc_struct
            .fields
            .iter()
            .filter(|f| {
                f.constraints.is_mut
                    && f.wrapper.is_typed_state()
                    && f.inner_type.is_some()
                    && !is_token_or_mint_type(f.inner_type.as_deref())
            })
            .collect();

        for i in 0..mut_state_fields.len() {
            for j in (i + 1)..mut_state_fields.len() {
                let a = mut_state_fields[i];
                let b = mut_state_fields[j];
                if a.inner_type != b.inner_type {
                    continue;
                }

                // Anchor `init` accounts cannot alias an already-initialized typed account
                if a.constraints.is_init != b.constraints.is_init
                    || (a.constraints.is_init && b.constraints.is_init)
                {
                    continue;
                }

                // Distinct static addresses cannot alias
                if let (Some(addr_a), Some(addr_b)) =
                    (&a.constraints.address, &b.constraints.address)
                {
                    if addr_a != addr_b {
                        continue;
                    }
                }

                // Distinct PDA seeds cannot collide
                if let (Some(seeds_a), Some(seeds_b)) =
                    (&a.constraints.seeds_expr, &b.constraints.seeds_expr)
                {
                    if seeds_a != seeds_b {
                        continue;
                    }
                }

                // Check `#[account(constraint = a.key() != b.key())]` on either field
                let has_neq_constraint = a
                    .constraints
                    .constraints
                    .iter()
                    .any(|c| c.contains("!=") && c.contains(b.name.as_str()))
                    || b.constraints
                        .constraints
                        .iter()
                        .any(|c| c.contains("!=") && c.contains(a.name.as_str()));
                if has_neq_constraint {
                    continue;
                }

                // Check explicit runtime key comparison in all handlers for this Accounts struct
                let checked_in_handler = ctx.index.struct_checked(&acc_struct.name, |blk| {
                    block_compares_keys(blk, &a.name, &b.name)
                });
                if checked_in_handler {
                    continue;
                }

                let ty_name = b.inner_type.as_deref().unwrap_or("State");
                ctx.push_finding(
                    "AG012",
                    b.span,
                    format!(
                        "Mutable accounts `{}` and `{}` in `{}` share the same state type `{}` without a `!=` key inequality constraint or distinct PDA seeds; passing the same account twice causes Anchor's exit serialization to overwrite `{}` with `{}`.",
                        a.name, b.name, acc_struct.name, ty_name, a.name, b.name
                    ),
                    format!(
                        "#[account(mut, constraint = {}.key() != {}.key() @ ErrorCode::DuplicateAccount)]\npub {}: Account<'info, {}>,",
                        a.name, b.name, b.name, ty_name
                    ),
                );
            }
        }
    }
}

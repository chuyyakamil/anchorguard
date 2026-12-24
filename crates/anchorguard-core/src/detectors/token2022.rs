use crate::ast_utils::{
    block_mentions_any_ident, expr_mentions_ident, file_uses_token2022, AccountWrapperKind,
};
use crate::detectors::AnalysisContext;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, ExprCall, ExprMethodCall, Stmt};

/// AG010: Token-2022 extension hazards:
/// (a) Calling unchecked `transfer` instead of `transfer_checked` with `TokenInterface` / `token_2022`.
/// (b) Crediting nominal `amount` after `token_interface::transfer_checked` / `token_2022::transfer_checked`
///     without measuring actual post-transfer balance delta or fee-adjusted amount.
pub fn detect_token2022_hazards(ctx: &mut AnalysisContext<'_>) {
    let file_t22 = file_uses_token2022(ctx.ast);
    let handlers = ctx.handlers.clone();

    for handler in &handlers {
        let struct_uses_interface = handler
            .context_struct
            .as_deref()
            .and_then(|name| ctx.find_struct(name))
            .is_some_and(|st| {
                st.fields.iter().any(|f| {
                    matches!(
                        f.wrapper,
                        AccountWrapperKind::Interface | AccountWrapperKind::InterfaceAccount
                    )
                })
            });

        if !file_t22 && !struct_uses_interface {
            continue;
        }

        // (a) Unchecked `transfer` call in Token-2022 / TokenInterface context
        struct UncheckedTransferFinder(Vec<(proc_macro2::Span, String)>);
        impl<'ast> Visit<'ast> for UncheckedTransferFinder {
            fn visit_expr_call(&mut self, node: &'ast ExprCall) {
                if let Expr::Path(ep) = &*node.func {
                    let segs: Vec<String> = ep
                        .path
                        .segments
                        .iter()
                        .map(|s| s.ident.to_string())
                        .collect();
                    let last = segs.last().map(|s| s.as_str()).unwrap_or("");
                    let prev = segs
                        .len()
                        .checked_sub(2)
                        .and_then(|i| segs.get(i))
                        .map(|s| s.as_str())
                        .unwrap_or("");
                    if last == "transfer"
                        && matches!(prev, "token_interface" | "token_2022" | "token")
                    {
                        self.0.push((node.func.span(), format!("{prev}::{last}")));
                    }
                }
                visit::visit_expr_call(self, node);
            }
        }

        let mut unchecked = UncheckedTransferFinder(Vec::new());
        unchecked.visit_block(handler.block);
        for (span, call_name) in unchecked.0 {
            ctx.push_finding(
                "AG010",
                span,
                format!(
                    "`{call_name}` used in a Token-2022 / `TokenInterface` program instead of `transfer_checked`, bypassing mint/decimal checks and breaking Transfer Hook extensions."
                ),
                "token_interface::transfer_checked(cpi_ctx, amount, ctx.accounts.mint.decimals)?;",
            );
        }

        // (b) Transfer-fee accounting hazard: transfer_checked without pre/post balance delta or fee calculation
        check_transfer_fee_delta(ctx, handler.block, &handler.name);
    }
}

fn check_transfer_fee_delta(ctx: &mut AnalysisContext<'_>, block: &Block, handler_name: &str) {
    // If handler explicitly calculates Token-2022 transfer fee, treat as safe
    if block_mentions_any_ident(
        block,
        &[
            "TransferFeeConfig",
            "calculate_epoch_fee",
            "get_epoch_fee",
            "calculate_inverse_epoch_fee",
        ],
    ) {
        return;
    }

    let mut saw_pre_amount_read = false;
    let mut transfer_checked_info: Option<(proc_macro2::Span, String)> = None;
    let mut saw_reload_after_transfer = false;
    let mut saw_post_delta_sub = false;
    let mut nominal_credit_span: Option<proc_macro2::Span> = None;

    for stmt in &block.stmts {
        if transfer_checked_info.is_none() {
            if stmt_reads_amount_field(stmt) {
                saw_pre_amount_read = true;
            }
            if let Some((span, amount_ident)) = find_t22_transfer_checked(stmt) {
                transfer_checked_info = Some((span, amount_ident));
            }
        } else if let Some((_, ref amount_ident)) = transfer_checked_info {
            if stmt_calls_reload(stmt) {
                saw_reload_after_transfer = true;
            }
            if stmt_computes_balance_delta(stmt) {
                saw_post_delta_sub = true;
            }
            if stmt_credits_nominal_amount(stmt, amount_ident) {
                nominal_credit_span = Some(stmt.span());
            }
        }
    }

    let measured_delta = saw_pre_amount_read && saw_reload_after_transfer && saw_post_delta_sub;
    if let Some((tc_span, amount_ident)) = transfer_checked_info {
        if !measured_delta {
            if let Some(credit_span) = nominal_credit_span {
                ctx.push_finding(
                    "AG010",
                    credit_span,
                    format!(
                        "`{handler_name}` executes Token-2022 `transfer_checked` and credits nominal `{amount_ident}` to protocol state without measuring actual received balance (`post_balance - pre_balance` after `.reload()?`), risking vault insolvency on TransferFee mints."
                    ),
                    "let before = ctx.accounts.vault_token.amount;\ntoken_interface::transfer_checked(cpi_ctx, amount, ctx.accounts.mint.decimals)?;\nctx.accounts.vault_token.reload()?;\nlet received = ctx.accounts.vault_token.amount.checked_sub(before).ok_or(ErrorCode::MathOverflow)?;",
                );
                let _ = tc_span;
            }
        }
    }
}

fn find_t22_transfer_checked(stmt: &Stmt) -> Option<(proc_macro2::Span, String)> {
    struct Finder(Option<(proc_macro2::Span, String)>);
    impl<'ast> Visit<'ast> for Finder {
        fn visit_expr_call(&mut self, node: &'ast ExprCall) {
            if self.0.is_none() {
                if let Expr::Path(ep) = &*node.func {
                    let segs: Vec<String> = ep
                        .path
                        .segments
                        .iter()
                        .map(|s| s.ident.to_string())
                        .collect();
                    let last = segs.last().map(|s| s.as_str()).unwrap_or("");
                    let prev = segs
                        .len()
                        .checked_sub(2)
                        .and_then(|i| segs.get(i))
                        .map(|s| s.as_str())
                        .unwrap_or("");
                    if last == "transfer_checked"
                        && matches!(prev, "token_interface" | "token_2022" | "")
                    {
                        if let Some(Expr::Path(amt_path)) = node.args.iter().nth(1) {
                            if let Some(id) = amt_path.path.get_ident() {
                                self.0 = Some((node.func.span(), id.to_string()));
                            }
                        }
                    }
                }
            }
            visit::visit_expr_call(self, node);
        }
    }
    let mut f = Finder(None);
    f.visit_stmt(stmt);
    f.0
}

fn stmt_reads_amount_field(stmt: &Stmt) -> bool {
    struct AmountField(bool);
    impl<'ast> Visit<'ast> for AmountField {
        fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
            if let syn::Member::Named(id) = &node.member {
                if id == "amount" {
                    self.0 = true;
                }
            }
            visit::visit_expr_field(self, node);
        }
    }
    let mut f = AmountField(false);
    f.visit_stmt(stmt);
    f.0
}

fn stmt_calls_reload(stmt: &Stmt) -> bool {
    struct ReloadFinder(bool);
    impl<'ast> Visit<'ast> for ReloadFinder {
        fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
            if node.method == "reload" {
                self.0 = true;
            }
            visit::visit_expr_method_call(self, node);
        }
    }
    let mut f = ReloadFinder(false);
    f.visit_stmt(stmt);
    f.0
}

fn stmt_computes_balance_delta(stmt: &Stmt) -> bool {
    struct DeltaFinder(bool);
    impl<'ast> Visit<'ast> for DeltaFinder {
        fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
            if matches!(
                node.method.to_string().as_str(),
                "checked_sub" | "saturating_sub"
            ) && expr_mentions_ident(&node.receiver, "amount")
            {
                self.0 = true;
            }
            visit::visit_expr_method_call(self, node);
        }
        fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
            if matches!(node.op, syn::BinOp::Sub(_)) && expr_mentions_ident(&node.left, "amount") {
                self.0 = true;
            }
            visit::visit_expr_binary(self, node);
        }
    }
    let mut f = DeltaFinder(false);
    f.visit_stmt(stmt);
    f.0
}

fn stmt_credits_nominal_amount(stmt: &Stmt, amount_ident: &str) -> bool {
    struct CreditFinder<'a> {
        amount: &'a str,
        found: bool,
    }
    impl<'ast, 'a> Visit<'ast> for CreditFinder<'a> {
        fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
            if matches!(&*node.left, Expr::Field(_))
                && expr_mentions_ident(&node.right, self.amount)
            {
                self.found = true;
            }
            visit::visit_expr_assign(self, node);
        }
        fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
            if matches!(node.op, syn::BinOp::AddAssign(_))
                && matches!(&*node.left, Expr::Field(_))
                && expr_mentions_ident(&node.right, self.amount)
            {
                self.found = true;
            }
            visit::visit_expr_binary(self, node);
        }
    }
    let mut f = CreditFinder {
        amount: amount_ident,
        found: false,
    };
    f.visit_stmt(stmt);
    f.found
}

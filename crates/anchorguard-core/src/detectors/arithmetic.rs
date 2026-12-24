use crate::detectors::AnalysisContext;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{BinOp, Expr, ExprBinary, ExprCast, Item, Lit, Type};

const INTEGER_TYPES: &[&str] = &[
    "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
];

/// AG003: Unchecked arithmetic (+, -, *, /, +=, -=, *=, /=) or unsafe integer `as` casts in instruction logic.
pub fn detect_unchecked_arithmetic_and_casts(ctx: &mut AnalysisContext<'_>) {
    let handlers = ctx.handlers.clone();
    for handler in &handlers {
        struct ArithVisitor {
            findings: Vec<(proc_macro2::Span, String, String)>,
        }

        impl<'ast> Visit<'ast> for ArithVisitor {
            // Skip nested const/static definitions inside function bodies
            fn visit_item(&mut self, item: &'ast Item) {
                if matches!(item, Item::Const(_) | Item::Static(_)) {
                    return;
                }
                visit::visit_item(self, item);
            }

            fn visit_expr_cast(&mut self, node: &'ast ExprCast) {
                if let Type::Path(tp) = &*node.ty {
                    if let Some(seg) = tp.path.segments.last() {
                        let target = seg.ident.to_string();
                        if INTEGER_TYPES.contains(&target.as_str()) && !is_pure_literal(&node.expr)
                        {
                            self.findings.push((
                                node.as_token.span(),
                                format!(
                                    "Unsafe `as {target}` cast can silently truncate high bits or reinterpret signs without returning an error."
                                ),
                                format!(
                                    "{target}::try_from(value).map_err(|_| ErrorCode::MathOverflow)?"
                                ),
                            ));
                        }
                    }
                }
                visit::visit_expr_cast(self, node);
            }

            fn visit_expr_binary(&mut self, node: &'ast ExprBinary) {
                let checked_method = match node.op {
                    BinOp::Add(_) | BinOp::AddAssign(_) => Some(("+", "checked_add")),
                    BinOp::Sub(_) | BinOp::SubAssign(_) => Some(("-", "checked_sub")),
                    BinOp::Mul(_) | BinOp::MulAssign(_) => Some(("*", "checked_mul")),
                    BinOp::Div(_) | BinOp::DivAssign(_) => Some(("/", "checked_div")),
                    _ => None,
                };

                if let Some((op_sym, checked)) = checked_method {
                    let both_lits = is_pure_literal(&node.left) && is_pure_literal(&node.right);
                    let any_str = is_string_lit(&node.left) || is_string_lit(&node.right);
                    if !both_lits && !any_str {
                        self.findings.push((
                            node.op.span(),
                            format!(
                                "Unchecked `{op_sym}` arithmetic in instruction handler can overflow, underflow, or divide by zero in BPF release builds."
                            ),
                            format!("lhs.{checked}(rhs).ok_or(ErrorCode::MathOverflow)?"),
                        ));
                    }
                }
                visit::visit_expr_binary(self, node);
            }
        }

        let mut visitor = ArithVisitor {
            findings: Vec::new(),
        };
        visitor.visit_block(handler.block);
        for (span, msg, hint) in visitor.findings {
            ctx.push_finding("AG003", span, msg, hint);
        }
    }
}

fn is_pure_literal(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(_) => true,
        Expr::Unary(u) => is_pure_literal(&u.expr),
        Expr::Paren(p) => is_pure_literal(&p.expr),
        Expr::Group(g) => is_pure_literal(&g.expr),
        _ => false,
    }
}

fn is_string_lit(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Lit(syn::ExprLit {
            lit: Lit::Str(_),
            ..
        })
    )
}

use crate::detectors::AnalysisContext;
use quote::ToTokens;
use std::collections::HashMap;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{BinOp, Expr, ExprBinary, ExprCast, Item, Lit, Type};

const INTEGER_TYPES: &[&str] = &[
    "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
];

/// AG003: Unchecked arithmetic (+, -, *, /, +=, -=, *=, /=) or unsafe integer `as` casts in instruction logic.
pub fn detect_unchecked_arithmetic_and_casts(ctx: &mut AnalysisContext<'_>) {
    let handlers = ctx.handlers.clone();
    let overflow_checks = ctx.overflow_checks;
    for handler in &handlers {
        struct ArithVisitor {
            types: HashMap<String, String>,
            overflow_checks: bool,
            findings: Vec<(proc_macro2::Span, String, String)>,
        }

        impl<'ast> Visit<'ast> for ArithVisitor {
            fn visit_local(&mut self, local: &'ast syn::Local) {
                if let syn::Pat::Type(pt) = &local.pat {
                    record_type(&pt.pat, &pt.ty, &mut self.types);
                }
                visit::visit_local(self, local);
            }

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
                        if INTEGER_TYPES.contains(&target.as_str())
                            && !is_constant(&node.expr)
                            && !cast_is_lossless(&node.expr, &target, &self.types)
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
                    let both_lits = is_constant(&node.left) && is_constant(&node.right);
                    let is_div = op_sym == "/";
                    // Dividing by a constant cannot trap: rustc rejects a constant zero
                    let cannot_trap = is_div && is_constant(&node.right);
                    let aborts = self.overflow_checks && !is_div;
                    let any_str = is_string_lit(&node.left) || is_string_lit(&node.right);
                    if !both_lits && !any_str && !cannot_trap && !aborts {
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

        let mut types = HashMap::new();
        for input in &handler.sig.inputs {
            if let syn::FnArg::Typed(pt) = input {
                record_type(&pt.pat, &pt.ty, &mut types);
            }
        }
        let mut visitor = ArithVisitor {
            types,
            overflow_checks,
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

/// Literals, `SCREAMING_CASE` paths, `size_of` and arithmetic over them.
fn is_constant(expr: &Expr) -> bool {
    match expr {
        Expr::Binary(b) => is_constant(&b.left) && is_constant(&b.right),
        Expr::Paren(p) => is_constant(&p.expr),
        Expr::Cast(c) => is_constant(&c.expr),
        Expr::Path(p) => p.path.segments.last().is_some_and(|s| {
            let id = s.ident.to_string();
            id.len() > 1 && !id.contains(|c: char| c.is_lowercase())
        }),
        Expr::Call(c) => matches!(&*c.func, Expr::Path(p)
            if p.path.segments.last().is_some_and(|s| s.ident == "size_of")),
        _ => is_pure_literal(expr),
    }
}

fn record_type(pat: &syn::Pat, ty: &Type, out: &mut HashMap<String, String>) {
    if let syn::Pat::Ident(pi) = pat {
        out.insert(pi.ident.to_string(), ty.to_token_stream().to_string());
    }
}

fn int_width(ty: &str) -> Option<(bool, u32)> {
    let signed = match ty.as_bytes().first()? {
        b'i' => true,
        b'u' => false,
        _ => return None,
    };
    match &ty[1..] {
        // 64-bit on SBF
        "size" => Some((signed, 64)),
        bits => bits.parse().ok().map(|b| (signed, b)),
    }
}

fn cast_is_lossless(expr: &Expr, target: &str, types: &HashMap<String, String>) -> bool {
    let source = match expr {
        Expr::Paren(p) => return cast_is_lossless(&p.expr, target, types),
        Expr::Path(p) => p
            .path
            .get_ident()
            .and_then(|id| types.get(&id.to_string()))
            .cloned(),
        Expr::Cast(c) => Some(c.ty.to_token_stream().to_string()),
        Expr::MethodCall(m) if m.method == "len" => Some("usize".to_string()),
        Expr::Field(f) => match &f.member {
            // Clock::unix_timestamp is an i64 that is never negative on chain
            syn::Member::Named(id) if id == "unix_timestamp" => Some("u63".to_string()),
            _ => None,
        },
        _ => None,
    };
    let (Some((src_signed, src)), Some((dst_signed, dst))) =
        (source.as_deref().and_then(int_width), int_width(target))
    else {
        return false;
    };
    match (src_signed, dst_signed) {
        (false, false) | (true, true) => src <= dst,
        (false, true) => src < dst,
        (true, false) => false,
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

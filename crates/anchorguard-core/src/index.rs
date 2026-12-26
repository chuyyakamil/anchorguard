use crate::ast_utils::{
    block_mentions_any_ident, collect_idents_from_tokens, expr_mentions_ident, HandlerInfo,
};
use quote::ToTokens;
use std::collections::{HashMap, HashSet};
use syn::visit::{self, Visit};
use syn::{Block, File, ImplItem, Item, Signature, Type};

const MAX_CALL_DEPTH: usize = 5;

struct FnBody<'a> {
    block: &'a Block,
    takes_accounts: bool,
}

/// Functions, handlers and `#[derive(Accounts)]` impl methods of one crate.
/// Lookup is by name because `syn` gives no type information.
#[derive(Default)]
pub struct CrateIndex<'a> {
    handlers: HashMap<String, Vec<HandlerInfo<'a>>>,
    methods: HashMap<String, Vec<HandlerInfo<'a>>>,
    functions: HashMap<String, Vec<FnBody<'a>>>,
    called: HashSet<String>,
    cpi_structs: HashSet<String>,
}

impl<'a> CrateIndex<'a> {
    pub fn build(files: impl IntoIterator<Item = &'a File>) -> Self {
        let mut index = Self::default();
        for file in files {
            index.add_items(&file.items);
            index.visit_calls(file);
            for h in crate::ast_utils::collect_handlers(file) {
                let Some(name) = h.context_struct.clone() else {
                    continue;
                };
                let bucket = if h.is_method {
                    &mut index.methods
                } else {
                    &mut index.handlers
                };
                bucket.entry(name).or_default().push(h);
            }
        }
        index
    }

    fn add_items(&mut self, items: &'a [Item]) {
        for item in items {
            match item {
                Item::Fn(f) => self.add_fn(&f.sig, &f.block),
                Item::Impl(imp) => {
                    for it in &imp.items {
                        if let ImplItem::Fn(f) = it {
                            self.add_fn(&f.sig, &f.block);
                        }
                    }
                }
                Item::Mod(m) => {
                    if let Some((_, sub)) = &m.content {
                        self.add_items(sub);
                    }
                }
                _ => {}
            }
        }
    }

    fn add_fn(&mut self, sig: &'a Signature, block: &'a Block) {
        let mut takes_accounts = false;
        for input in &sig.inputs {
            collect_idents_from_tokens(input.to_token_stream(), &mut |id| {
                takes_accounts |= matches!(id, "AccountInfo" | "AccountInfoIter" | "Context");
            });
        }
        collect_cpi_context_types(sig, &mut self.cpi_structs);
        self.functions
            .entry(sig.ident.to_string())
            .or_default()
            .push(FnBody {
                block,
                takes_accounts,
            });
    }

    fn visit_calls(&mut self, file: &'a File) {
        struct Calls<'s>(&'s mut HashSet<String>);
        impl<'ast> Visit<'ast> for Calls<'_> {
            fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
                if let Some(name) = callee_name(&node.func) {
                    self.0.insert(name);
                }
                visit::visit_expr_call(self, node);
            }
        }
        Calls(&mut self.called).visit_file(file);
    }

    pub fn handlers_for(&self, struct_name: &str) -> &[HandlerInfo<'a>] {
        self.handlers.get(struct_name).map_or(&[], Vec::as_slice)
    }

    pub fn is_called(&self, fn_name: &str) -> bool {
        self.called.contains(fn_name)
    }

    /// `T` in a `CpiContext<'_, '_, '_, '_, T>` parameter lists the accounts of a CPI, so
    /// the invoked program validates them.
    pub fn is_cpi_struct(&self, struct_name: &str) -> bool {
        self.cpi_structs.contains(struct_name)
    }

    /// Every instruction of the crate is an empty `Ok(())`: a stub kept for its IDL. One or two
    /// empty handlers are not enough, since constraints such as `close` act without a body.
    pub fn is_stub_crate(&self) -> bool {
        self.methods.is_empty()
            && self.handlers.values().map(Vec::len).sum::<usize>() >= 3
            && self
                .handlers
                .values()
                .flatten()
                .all(|h| is_ok_unit_block(h.block))
    }

    /// True when each handler of the struct passes `check`, directly or in an impl method of
    /// the struct that the handler or its `#[access_control]` names.
    pub fn struct_checked(&self, struct_name: &str, check: impl Fn(&Block) -> bool) -> bool {
        let methods = self.methods.get(struct_name).map_or(&[][..], Vec::as_slice);
        let handlers = self.handlers_for(struct_name);
        if handlers.is_empty() {
            return methods.iter().any(|m| check(m.block));
        }
        // `lib.rs` entry points that only call the real handler have no checks to look for
        let dispatches = |i: usize| {
            let called = called_names(handlers[i].block);
            handlers
                .iter()
                .enumerate()
                .any(|(j, other)| j != i && called.contains(&other.name))
        };
        let mut bodies: Vec<_> = (0..handlers.len())
            .filter(|&i| !dispatches(i))
            .map(|i| &handlers[i])
            .collect();
        if bodies.is_empty() {
            bodies = handlers.iter().collect();
        }
        bodies.iter().all(|h| {
            if check(h.block) {
                return true;
            }
            let mut names = HashSet::new();
            let mut add = |id: &str| {
                names.insert(id.to_string());
            };
            collect_idents_from_tokens(h.block.to_token_stream(), &mut add);
            for attr in h.attrs {
                collect_idents_from_tokens(attr.to_token_stream(), &mut add);
            }
            let mut seen = HashSet::new();
            loop {
                let next: Vec<_> = methods
                    .iter()
                    .filter(|m| names.contains(&m.name) && !seen.contains(&m.name))
                    .collect();
                if next.is_empty() {
                    return false;
                }
                for m in next {
                    if check(m.block) {
                        return true;
                    }
                    seen.insert(m.name.clone());
                    collect_idents_from_tokens(m.block.to_token_stream(), &mut |id| {
                        names.insert(id.to_string());
                    });
                }
            }
        })
    }

    /// Follows account-taking functions by name. Same-named functions must all validate.
    pub fn callee_validates_accounts(&self, fn_name: &str) -> bool {
        self.validates(fn_name, 0, &mut HashSet::new())
    }

    fn validates(&self, fn_name: &str, depth: usize, seen: &mut HashSet<String>) -> bool {
        if depth > MAX_CALL_DEPTH || !seen.insert(fn_name.to_string()) {
            return false;
        }
        let candidates: Vec<_> = self
            .functions
            .get(fn_name)
            .into_iter()
            .flatten()
            .filter(|f| f.takes_accounts)
            .collect();
        !candidates.is_empty()
            && candidates.iter().all(|f| {
                block_validates_accounts(f.block)
                    || called_names(f.block)
                        .iter()
                        .any(|n| self.validates(n, depth + 1, seen))
            })
    }
}

pub fn callee_name(func: &syn::Expr) -> Option<String> {
    match func {
        syn::Expr::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
        _ => None,
    }
}

fn called_names(block: &Block) -> Vec<String> {
    struct Calls(Vec<String>);
    impl<'ast> Visit<'ast> for Calls {
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            self.0.extend(callee_name(&node.func));
            visit::visit_expr_call(self, node);
        }
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            self.0.push(node.method.to_string());
            visit::visit_expr_method_call(self, node);
        }
    }
    let mut calls = Calls(Vec::new());
    calls.visit_block(block);
    calls.0
}

pub fn block_validates_accounts(block: &Block) -> bool {
    if block_mentions_any_ident(
        block,
        &[
            "owner",
            "try_deserialize",
            "find_program_address",
            "Account",
            "InterfaceAccount",
            "AccountLoader",
            "require_keys_eq",
        ],
    ) {
        return true;
    }
    struct KeyEq(bool);
    impl<'ast> Visit<'ast> for KeyEq {
        fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
            if matches!(node.op, syn::BinOp::Eq(_) | syn::BinOp::Ne(_)) {
                self.0 |= expr_mentions_ident(&node.left, "key")
                    || expr_mentions_ident(&node.right, "key");
            }
            visit::visit_expr_binary(self, node);
        }
    }
    let mut eq = KeyEq(false);
    eq.visit_block(block);
    eq.0
}

fn is_ok_unit_block(block: &Block) -> bool {
    let body = block.to_token_stream().to_string();
    body.split_whitespace().collect::<String>() == "{Ok(())}"
}

fn collect_cpi_context_types(sig: &Signature, out: &mut HashSet<String>) {
    for input in &sig.inputs {
        let syn::FnArg::Typed(pt) = input else {
            continue;
        };
        let Type::Path(tp) = &*pt.ty else { continue };
        let Some(seg) = tp.path.segments.last() else {
            continue;
        };
        if seg.ident == "CpiContext" {
            out.extend(crate::ast_utils::extract_last_type_generic(&seg.arguments));
        }
    }
}

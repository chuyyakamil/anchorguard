use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};
use quote::ToTokens;
use std::collections::HashSet;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Block, Expr, Field, File, GenericArgument, Item, ItemStruct, Meta, PathArguments,
    Signature, Type,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountWrapperKind {
    Signer,
    Account,
    InterfaceAccount,
    AccountLoader,
    Program,
    Interface,
    Sysvar,
    SystemAccount,
    UncheckedAccount,
    AccountInfo,
    Other(String),
}

impl AccountWrapperKind {
    pub fn is_raw_unchecked(&self) -> bool {
        matches!(
            self,
            AccountWrapperKind::UncheckedAccount | AccountWrapperKind::AccountInfo
        )
    }

    pub fn is_typed_state(&self) -> bool {
        matches!(
            self,
            AccountWrapperKind::Account | AccountWrapperKind::AccountLoader
        )
    }

    pub fn is_typed_program(&self) -> bool {
        matches!(
            self,
            AccountWrapperKind::Program | AccountWrapperKind::Interface
        )
    }
}

#[derive(Debug, Clone, Default)]
pub struct AccountConstraints {
    pub is_mut: bool,
    pub is_init: bool,
    pub is_init_if_needed: bool,
    pub is_signer: bool,
    pub has_seeds: bool,
    pub seeds_expr: Option<String>,
    pub has_bump: bool,
    pub bump_expr: Option<String>,
    pub has_one: Vec<String>,
    pub constraints: Vec<String>,
    pub constraint_idents: HashSet<String>,
    pub close: Option<String>,
    pub owner: Option<String>,
    pub address: Option<String>,
    pub executable: bool,
    pub has_token_binding: bool,
    pub realloc_expr: Option<String>,
    pub realloc_idents: HashSet<String>,
    pub realloc_payer: Option<String>,
    pub realloc_zero: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AccountFieldInfo {
    pub name: String,
    pub wrapper: AccountWrapperKind,
    pub inner_type: Option<String>,
    pub constraints: AccountConstraints,
    pub has_check_comment: bool,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct AccountsStructInfo {
    pub name: String,
    pub fields: Vec<AccountFieldInfo>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct HandlerInfo<'a> {
    pub name: String,
    pub context_struct: Option<String>,
    pub sig: &'a Signature,
    pub block: &'a Block,
    pub in_program_mod: bool,
    /// Method in an `impl` of a `#[derive(Accounts)]` struct, where accounts are `self.x`
    pub is_method: bool,
    pub attrs: &'a [Attribute],
    pub param_names: HashSet<String>,
}

pub fn span_range(span: Span) -> (usize, usize, usize, usize) {
    let start = span.start();
    let end = span.end();
    let line = start.line.max(1);
    let col = start.column + 1;
    let end_line = end.line.max(line);
    let end_col = (end.column + 1).max(col);
    (line, col, end_line, end_col)
}

pub fn extract_snippet(source: &str, line: usize) -> String {
    if line == 0 {
        return String::new();
    }
    source
        .lines()
        .nth(line - 1)
        .map(|s| s.trim_end().to_string())
        .unwrap_or_default()
}

pub fn is_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        if let Meta::List(list) = &attr.meta {
            let mut found = false;
            collect_idents_from_tokens(list.tokens.clone(), &mut |id| {
                if id == "test" {
                    found = true;
                }
            });
            return found;
        }
        false
    })
}

pub fn has_derive_accounts(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("derive") {
            return false;
        }
        if let Meta::List(list) = &attr.meta {
            let mut found = false;
            collect_idents_from_tokens(list.tokens.clone(), &mut |id| {
                if id == "Accounts" {
                    found = true;
                }
            });
            return found;
        }
        false
    })
}

pub fn has_program_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("program")
            || attr
                .path()
                .segments
                .last()
                .is_some_and(|s| s.ident == "program")
    })
}

pub fn has_check_doc_comment(attrs: &[Attribute]) -> bool {
    for attr in attrs {
        if !attr.path().is_ident("doc") {
            continue;
        }
        if let Meta::NameValue(nv) = &attr.meta {
            if let Expr::Lit(lit) = &nv.value {
                if let syn::Lit::Str(s) = &lit.lit {
                    if s.value().contains("CHECK") {
                        return true;
                    }
                }
            }
        }
    }
    false
}

pub fn collect_idents_from_tokens(stream: TokenStream, cb: &mut impl FnMut(&str)) {
    for tt in stream {
        match tt {
            TokenTree::Ident(ident) => cb(&ident.to_string()),
            TokenTree::Group(group) => collect_idents_from_tokens(group.stream(), cb),
            _ => {}
        }
    }
}

pub fn parse_account_constraints(attrs: &[Attribute]) -> AccountConstraints {
    let mut c = AccountConstraints::default();
    for attr in attrs {
        if !attr.path().is_ident("account") {
            continue;
        }
        let Meta::List(list) = &attr.meta else {
            continue;
        };
        let chunks = split_top_level_commas(list.tokens.clone());
        for chunk in chunks {
            parse_single_account_constraint(&chunk, &mut c);
        }
    }
    c
}

fn split_top_level_commas(stream: TokenStream) -> Vec<Vec<TokenTree>> {
    let mut parts = Vec::new();
    let mut current = Vec::new();
    for tt in stream {
        if let TokenTree::Punct(ref p) = tt {
            if p.as_char() == ',' {
                if !current.is_empty() {
                    parts.push(std::mem::take(&mut current));
                }
                continue;
            }
        }
        current.push(tt);
    }
    if !current.is_empty() {
        parts.push(current);
    }
    parts
}

fn parse_single_account_constraint(tokens: &[TokenTree], out: &mut AccountConstraints) {
    if tokens.is_empty() {
        return;
    }

    // Collect key tokens up to '=' or end
    let eq_pos = tokens
        .iter()
        .position(|tt| matches!(tt, TokenTree::Punct(p) if p.as_char() == '='));

    let key_tokens = match eq_pos {
        Some(idx) => &tokens[..idx],
        None => tokens,
    };
    let val_tokens = match eq_pos {
        Some(idx) => &tokens[idx + 1..],
        None => &[],
    };

    // Strip `@ ErrorCode::...` suffix from value tokens for clean expression capture
    let val_before_at = match val_tokens
        .iter()
        .position(|tt| matches!(tt, TokenTree::Punct(p) if p.as_char() == '@'))
    {
        Some(at_idx) => &val_tokens[..at_idx],
        None => val_tokens,
    };

    let key = key_tokens
        .iter()
        .map(|t| t.to_string())
        .collect::<Vec<_>>()
        .join("");

    let val_stream: TokenStream = val_before_at.iter().cloned().collect();
    let val_str = val_stream.to_string().trim().to_string();

    match key.as_str() {
        "mut" => out.is_mut = true,
        "init" => out.is_init = true,
        "init_if_needed" => {
            out.is_init_if_needed = true;
            out.is_init = true;
        }
        "signer" => out.is_signer = true,
        "executable" => out.executable = true,
        "seeds" => {
            out.has_seeds = true;
            if !val_str.is_empty() {
                out.seeds_expr = Some(val_str);
            }
            collect_idents_from_tokens(val_stream, &mut |id| {
                out.constraint_idents.insert(id.to_string());
            });
        }
        "bump" => {
            out.has_bump = true;
            if !val_str.is_empty() {
                out.bump_expr = Some(val_str);
            }
        }
        "has_one" => {
            if !val_str.is_empty() {
                out.has_one.push(val_str.clone());
                collect_idents_from_tokens(val_stream, &mut |id| {
                    out.constraint_idents.insert(id.to_string());
                });
            }
        }
        "constraint" => {
            if !val_str.is_empty() {
                out.constraints.push(val_str);
                collect_idents_from_tokens(val_stream, &mut |id| {
                    out.constraint_idents.insert(id.to_string());
                });
            }
        }
        "close" => {
            if !val_str.is_empty() {
                out.close = Some(val_str);
            }
        }
        "owner" => {
            if !val_str.is_empty() {
                out.owner = Some(val_str);
            }
        }
        "address" => {
            if !val_str.is_empty() {
                out.address = Some(val_str);
                collect_idents_from_tokens(val_stream, &mut |id| {
                    out.constraint_idents.insert(id.to_string());
                });
            }
        }
        "realloc" => {
            if !val_str.is_empty() {
                out.realloc_expr = Some(val_str);
                collect_idents_from_tokens(val_stream, &mut |id| {
                    out.realloc_idents.insert(id.to_string());
                    out.constraint_idents.insert(id.to_string());
                });
            }
        }
        "realloc::payer" => {
            if !val_str.is_empty() {
                out.realloc_payer = Some(val_str);
            }
        }
        "realloc::zero" => {
            if !val_str.is_empty() {
                out.realloc_zero = Some(val_str);
            }
        }
        other => {
            if other.starts_with("token::") || other.starts_with("associated_token::") {
                out.has_token_binding = true;
                collect_idents_from_tokens(val_stream, &mut |id| {
                    out.constraint_idents.insert(id.to_string());
                });
            }
        }
    }
}

pub fn classify_account_type(ty: &Type) -> (AccountWrapperKind, Option<String>) {
    let Type::Path(tp) = ty else {
        return (
            AccountWrapperKind::Other(ty.to_token_stream().to_string()),
            None,
        );
    };
    let Some(seg) = tp.path.segments.last() else {
        return (
            AccountWrapperKind::Other(ty.to_token_stream().to_string()),
            None,
        );
    };
    let ident = seg.ident.to_string();

    // Unwrap Box<T> and Option<T>
    if ident == "Box" || ident == "Option" {
        if let PathArguments::AngleBracketed(args) = &seg.arguments {
            for arg in &args.args {
                if let GenericArgument::Type(inner_ty) = arg {
                    return classify_account_type(inner_ty);
                }
            }
        }
    }

    let inner_type = extract_last_type_generic(&seg.arguments);
    let kind = match ident.as_str() {
        "Signer" => AccountWrapperKind::Signer,
        "Account" => AccountWrapperKind::Account,
        "InterfaceAccount" => AccountWrapperKind::InterfaceAccount,
        "AccountLoader" => AccountWrapperKind::AccountLoader,
        "Program" => AccountWrapperKind::Program,
        "Interface" => AccountWrapperKind::Interface,
        "Sysvar" => AccountWrapperKind::Sysvar,
        "SystemAccount" => AccountWrapperKind::SystemAccount,
        "UncheckedAccount" => AccountWrapperKind::UncheckedAccount,
        "AccountInfo" => AccountWrapperKind::AccountInfo,
        _ => AccountWrapperKind::Other(ident),
    };
    (kind, inner_type)
}

pub(crate) fn extract_last_type_generic(args: &PathArguments) -> Option<String> {
    let PathArguments::AngleBracketed(ab) = args else {
        return None;
    };
    let mut last_ty = None;
    for arg in &ab.args {
        if let GenericArgument::Type(Type::Path(tp)) = arg {
            if let Some(seg) = tp.path.segments.last() {
                last_ty = Some(seg.ident.to_string());
            }
        }
    }
    last_ty
}

pub fn collect_accounts_structs(file: &File) -> Vec<AccountsStructInfo> {
    let mut structs = Vec::new();
    collect_accounts_structs_in_items(&file.items, &mut structs);
    structs
}

fn collect_accounts_structs_in_items(items: &[Item], out: &mut Vec<AccountsStructInfo>) {
    for item in items {
        match item {
            Item::Struct(s) if !is_cfg_test(&s.attrs) && has_derive_accounts(&s.attrs) => {
                out.push(extract_accounts_struct(s));
            }
            Item::Mod(m) if !is_cfg_test(&m.attrs) => {
                if let Some((_, sub_items)) = &m.content {
                    collect_accounts_structs_in_items(sub_items, out);
                }
            }
            _ => {}
        }
    }
}

fn extract_accounts_struct(s: &ItemStruct) -> AccountsStructInfo {
    let mut fields = Vec::new();
    if let syn::Fields::Named(named) = &s.fields {
        for f in &named.named {
            fields.push(extract_account_field(f));
        }
    }
    AccountsStructInfo {
        name: s.ident.to_string(),
        fields,
        span: s.ident.span(),
    }
}

fn extract_account_field(f: &Field) -> AccountFieldInfo {
    let name = f.ident.as_ref().map(|i| i.to_string()).unwrap_or_default();
    let (wrapper, inner_type) = classify_account_type(&f.ty);
    let constraints = parse_account_constraints(&f.attrs);
    let has_check_comment = has_check_doc_comment(&f.attrs);
    let span = f
        .ident
        .as_ref()
        .map(|i| i.span())
        .unwrap_or_else(|| f.span());
    AccountFieldInfo {
        name,
        wrapper,
        inner_type,
        constraints,
        has_check_comment,
        span,
    }
}

pub fn collect_handlers(file: &File) -> Vec<HandlerInfo<'_>> {
    let mut handlers = Vec::new();
    collect_handlers_in_items(&file.items, false, &mut handlers);
    let accounts: HashSet<String> = collect_accounts_structs(file)
        .into_iter()
        .map(|s| s.name)
        .collect();
    collect_impl_methods(&file.items, &accounts, &mut handlers);
    handlers
}

fn collect_impl_methods<'a>(
    items: &'a [Item],
    accounts: &HashSet<String>,
    out: &mut Vec<HandlerInfo<'a>>,
) {
    for item in items {
        match item {
            Item::Impl(imp) if imp.trait_.is_none() && !is_cfg_test(&imp.attrs) => {
                let Type::Path(tp) = &*imp.self_ty else {
                    continue;
                };
                let Some(name) = tp.path.segments.last().map(|s| s.ident.to_string()) else {
                    continue;
                };
                for it in &imp.items {
                    let syn::ImplItem::Fn(f) = it else { continue };
                    if is_cfg_test(&f.attrs) {
                        continue;
                    }
                    // `impl Foo { fn handler(ctx: Context<Foo>) }` is a plain handler
                    if let Some(ctx_struct) = extract_context_struct(&f.sig) {
                        out.push(make_handler(
                            &f.sig,
                            &f.block,
                            &f.attrs,
                            Some(ctx_struct),
                            false,
                        ));
                    } else if accounts.contains(&name) && f.sig.receiver().is_some() {
                        let mut h =
                            make_handler(&f.sig, &f.block, &f.attrs, Some(name.clone()), false);
                        h.is_method = true;
                        out.push(h);
                    }
                }
            }
            Item::Mod(m) if !is_cfg_test(&m.attrs) => {
                if let Some((_, sub_items)) = &m.content {
                    collect_impl_methods(sub_items, accounts, out);
                }
            }
            _ => {}
        }
    }
}

fn collect_handlers_in_items<'a>(
    items: &'a [Item],
    in_program_mod: bool,
    out: &mut Vec<HandlerInfo<'a>>,
) {
    for item in items {
        match item {
            Item::Fn(func) if !is_cfg_test(&func.attrs) => {
                let ctx_struct = extract_context_struct(&func.sig);
                if in_program_mod || ctx_struct.is_some() || has_account_info_param(&func.sig) {
                    out.push(make_handler(
                        &func.sig,
                        &func.block,
                        &func.attrs,
                        ctx_struct,
                        in_program_mod,
                    ));
                }
            }
            Item::Mod(m) if !is_cfg_test(&m.attrs) => {
                let is_prog = in_program_mod || has_program_attr(&m.attrs);
                if let Some((_, sub_items)) = &m.content {
                    collect_handlers_in_items(sub_items, is_prog, out);
                }
            }
            _ => {}
        }
    }
}

fn make_handler<'a>(
    sig: &'a Signature,
    block: &'a Block,
    attrs: &'a [Attribute],
    context_struct: Option<String>,
    in_program_mod: bool,
) -> HandlerInfo<'a> {
    let mut param_names = HashSet::new();
    for input in &sig.inputs {
        if let syn::FnArg::Typed(pt) = input {
            collect_pat_idents(&pt.pat, &mut param_names);
        }
    }
    HandlerInfo {
        name: sig.ident.to_string(),
        context_struct,
        sig,
        block,
        in_program_mod,
        is_method: false,
        attrs,
        param_names,
    }
}

pub fn collect_pat_idents(pat: &syn::Pat, out: &mut HashSet<String>) {
    match pat {
        syn::Pat::Ident(pi) => {
            out.insert(pi.ident.to_string());
        }
        syn::Pat::Tuple(t) => {
            for elem in &t.elems {
                collect_pat_idents(elem, out);
            }
        }
        syn::Pat::Reference(r) => collect_pat_idents(&r.pat, out),
        syn::Pat::Type(t) => collect_pat_idents(&t.pat, out),
        _ => {}
    }
}

fn extract_context_struct(sig: &Signature) -> Option<String> {
    for input in &sig.inputs {
        let syn::FnArg::Typed(pt) = input else {
            continue;
        };
        if let Some(name) = extract_context_type_name(&pt.ty) {
            return Some(name);
        }
    }
    None
}

fn extract_context_type_name(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(tp) => {
            let seg = tp.path.segments.last()?;
            if seg.ident == "Context" {
                return extract_last_type_generic(&seg.arguments);
            }
            None
        }
        Type::Reference(r) => extract_context_type_name(&r.elem),
        _ => None,
    }
}

fn has_account_info_param(sig: &Signature) -> bool {
    let mut found = false;
    for input in &sig.inputs {
        if let syn::FnArg::Typed(pt) = input {
            collect_idents_from_tokens(pt.ty.to_token_stream(), &mut |id| {
                if id == "AccountInfo" {
                    found = true;
                }
            });
        }
    }
    found
}

/// Checks whether a block checks a specific field/method (e.g., `is_signer` or `owner`)
/// on an account identified by `account_name`, including inside macro calls like `require!`.
pub fn block_checks_account_property(block: &Block, account_name: &str, property: &str) -> bool {
    struct PropChecker<'a> {
        account: &'a str,
        property: &'a str,
        shadowed: bool,
        found: bool,
    }

    impl PropChecker<'_> {
        // After `let token = Token::unpack(&ctx.accounts.token.data)?`, a bare `token.owner`
        // is a field of the decoded data and says nothing about the account.
        fn is_account(&self, base: &Expr) -> bool {
            if self.shadowed && matches!(base, Expr::Path(_)) {
                return false;
            }
            expr_mentions_ident(base, self.account)
        }
    }

    impl<'ast, 'a> Visit<'ast> for PropChecker<'a> {
        fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
            if let syn::Member::Named(ident) = &node.member {
                if ident == self.property && self.is_account(&node.base) {
                    self.found = true;
                }
            }
            visit::visit_expr_field(self, node);
        }

        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            if node.method == self.property && self.is_account(&node.receiver) {
                self.found = true;
            }
            visit::visit_expr_method_call(self, node);
        }

        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            let mut has_acc = false;
            let mut has_prop = false;
            collect_idents_from_tokens(mac.tokens.clone(), &mut |id| {
                if id == self.account {
                    has_acc = true;
                }
                if id == self.property {
                    has_prop = true;
                }
            });
            if has_acc && has_prop {
                self.found = true;
            }
            visit::visit_macro(self, mac);
        }
    }

    let mut checker = PropChecker {
        account: account_name,
        property,
        shadowed: decodes_into(block, account_name),
        found: false,
    };
    checker.visit_block(block);
    checker.found
}

const DECODERS: &[&str] = &["unpack", "try_from_slice", "deserialize", "try_deserialize"];

fn decodes_into(block: &Block, name: &str) -> bool {
    struct Locals<'a>(&'a str, bool);
    impl<'ast> Visit<'ast> for Locals<'_> {
        fn visit_local(&mut self, local: &'ast syn::Local) {
            let mut names = HashSet::new();
            collect_pat_idents(&local.pat, &mut names);
            if let (true, Some(init)) = (names.contains(self.0), &local.init) {
                self.1 |= DECODERS.iter().any(|d| expr_mentions_ident(&init.expr, d));
            }
            visit::visit_local(self, local);
        }
    }
    let mut locals = Locals(name, false);
    locals.visit_block(block);
    locals.1
}

/// `acc.key() == X`, `X != acc.key` or `require_keys_eq!(acc.key(), X)`.
pub fn block_checks_account_key(block: &Block, account_name: &str) -> bool {
    struct KeyCheck {
        needle: String,
        found: bool,
    }
    impl<'ast> Visit<'ast> for KeyCheck {
        fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
            if matches!(node.op, syn::BinOp::Eq(_) | syn::BinOp::Ne(_)) {
                self.found |= squash(node.to_token_stream()).contains(&self.needle);
            }
            visit::visit_expr_binary(self, node);
        }
        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            let name = mac.path.segments.last().map(|s| s.ident.to_string());
            if matches!(
                name.as_deref(),
                Some("require" | "require_eq" | "require_keys_eq" | "assert_eq")
            ) {
                self.found |= squash(mac.tokens.clone()).contains(&self.needle);
            }
            visit::visit_macro(self, mac);
        }
    }
    let mut check = KeyCheck {
        needle: format!(".{account_name}.key"),
        found: false,
    };
    check.visit_block(block);
    check.found
}

/// `T::try_from_slice(&ctx.accounts.acc.data...)` in a block that never looks at a
/// discriminator: any account of the program with a compatible layout decodes.
pub fn block_decodes_untagged(block: &Block, account_name: &str) -> bool {
    struct Decode<'a>(&'a str, bool);
    impl<'ast> Visit<'ast> for Decode<'_> {
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if expr_mentions_ident(&node.func, "try_from_slice")
                && node.args.iter().any(|a| expr_mentions_ident(a, self.0))
            {
                self.1 = true;
            }
            visit::visit_expr_call(self, node);
        }
    }
    let mut decode = Decode(account_name, false);
    decode.visit_block(block);
    let mut tagged = false;
    collect_idents_from_tokens(block.to_token_stream(), &mut |id| {
        tagged |= id.to_ascii_lowercase().contains("discrimina");
    });
    decode.1 && !tagged
}

/// The account is handed to another program without PDA seeds, so the runtime and that
/// program check its signature.
pub fn block_forwards_to_cpi(block: &Block, account_name: &str) -> bool {
    struct Forward<'a>(&'a str, bool);
    impl<'ast> Visit<'ast> for Forward<'_> {
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            let callee = squash(node.func.to_token_stream());
            if [
                "invoke",
                "invoke_signed",
                "CpiContext::new",
                "CpiContext::new_with_signer",
            ]
            .iter()
            .any(|c| callee.ends_with(c))
            {
                self.1 |= node.args.iter().any(|a| expr_mentions_ident(a, self.0));
            }
            visit::visit_expr_call(self, node);
        }
        // `let accounts = Transfer { authority: ctx.accounts.authority.to_account_info() }`
        fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
            for f in &node.fields {
                let value = squash(f.expr.to_token_stream());
                self.1 |= value.contains("to_account_info") && expr_mentions_ident(&f.expr, self.0);
            }
            visit::visit_expr_struct(self, node);
        }
    }
    let mut fwd = Forward(account_name, false);
    fwd.visit_block(block);
    fwd.1
}

fn squash(tokens: TokenStream) -> String {
    tokens.to_string().split_whitespace().collect()
}

pub fn expr_mentions_ident(expr: &Expr, target: &str) -> bool {
    let mut found = false;
    collect_idents_from_tokens(expr.to_token_stream(), &mut |id| {
        if id == target {
            found = true;
        }
    });
    found
}

pub fn block_mentions_any_ident(block: &Block, targets: &[&str]) -> bool {
    let mut found = false;
    collect_idents_from_tokens(block.to_token_stream(), &mut |id| {
        if targets.contains(&id) {
            found = true;
        }
    });
    found
}

/// Checks if a block contains a key comparison between two identifiers (e.g., `vault.authority == authority.key()` or `require_keys_eq!(vault.authority, authority.key())`).
pub fn block_compares_keys(block: &Block, state_acc: &str, related_acc: &str) -> bool {
    struct KeyCmp<'a> {
        state_acc: &'a str,
        related_acc: &'a str,
        found: bool,
    }

    impl<'ast, 'a> Visit<'ast> for KeyCmp<'a> {
        fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
            if matches!(node.op, syn::BinOp::Eq(_) | syn::BinOp::Ne(_)) {
                let lhs_has_state = expr_mentions_ident(&node.left, self.state_acc);
                let rhs_has_rel = expr_mentions_ident(&node.right, self.related_acc);
                let lhs_has_rel = expr_mentions_ident(&node.left, self.related_acc);
                let rhs_has_state = expr_mentions_ident(&node.right, self.state_acc);
                if (lhs_has_state && rhs_has_rel) || (lhs_has_rel && rhs_has_state) {
                    self.found = true;
                }
            }
            visit::visit_expr_binary(self, node);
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
                "require_keys_eq" | "require_keys_neq" | "require_eq" | "require" | "assert_eq"
            ) {
                let mut has_state = false;
                let mut has_rel = false;
                collect_idents_from_tokens(mac.tokens.clone(), &mut |id| {
                    if id == self.state_acc {
                        has_state = true;
                    }
                    if id == self.related_acc {
                        has_rel = true;
                    }
                });
                if has_state && has_rel {
                    self.found = true;
                }
            }
            visit::visit_macro(self, mac);
        }
    }

    let mut cmp = KeyCmp {
        state_acc,
        related_acc,
        found: false,
    };
    cmp.visit_block(block);
    cmp.found
}

/// Extracts account name from expressions like `ctx.accounts.vault_token.to_account_info()`,
/// `ctx.accounts.vault_token`, or `vault_token`.
pub fn extract_account_name(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(p) => p.path.get_ident().map(|i| i.to_string()),
        Expr::Field(f) => {
            if let syn::Member::Named(member) = &f.member {
                // `ctx.accounts.vault_token` -> "vault_token"
                if let Expr::Field(parent) = &*f.base {
                    if let syn::Member::Named(p_mem) = &parent.member {
                        if p_mem == "accounts" {
                            return Some(member.to_string());
                        }
                    }
                }
                if matches!(&*f.base, Expr::Path(p) if p.path.is_ident("self")) {
                    return Some(member.to_string());
                }
                // `vault.token` -> fallback to base if it's a nested account access
                return extract_account_name(&f.base).or_else(|| Some(member.to_string()));
            }
            None
        }
        Expr::MethodCall(mc) => {
            if mc.method == "to_account_info" || mc.method == "as_ref" || mc.method == "clone" {
                extract_account_name(&mc.receiver)
            } else {
                None
            }
        }
        Expr::Reference(r) => extract_account_name(&r.expr),
        Expr::Unary(u) => extract_account_name(&u.expr),
        Expr::Paren(p) => extract_account_name(&p.expr),
        Expr::Try(t) => extract_account_name(&t.expr),
        _ => None,
    }
}

/// Checks if a file imports or references Token-2022 / `token_interface`.
pub fn file_uses_token2022(file: &File) -> bool {
    let mut uses_t22 = false;
    collect_idents_from_tokens(file.to_token_stream(), &mut |id| {
        if matches!(
            id,
            "token_interface" | "token_2022" | "spl_token_2022" | "TokenInterface" | "Token2022"
        ) {
            uses_t22 = true;
        }
    });
    uses_t22
}

/// Checks if token stream contains any non-trivial validation inside a `#[derive(Accounts)]` or function.
pub fn is_privileged_authority_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const EXACT: &[&str] = &[
        "authority",
        "admin",
        "owner",
        "payer",
        "signer",
        "governance",
        "operator",
        "manager",
        "withdrawer",
        "updater",
        "minter",
        "freezer",
        "creator",
        "sender",
    ];
    if EXACT.contains(&lower.as_str()) {
        return true;
    }
    const SUFFIXES: &[&str] = &[
        "_authority",
        "_admin",
        "_owner",
        "_signer",
        "_payer",
        "_operator",
        "_manager",
    ];
    SUFFIXES.iter().any(|suf| lower.ends_with(suf))
}

pub fn is_program_field_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "program" || lower.ends_with("_program") || lower.ends_with("program_id")
}

pub fn is_token_or_mint_type(inner: Option<&str>) -> bool {
    matches!(
        inner,
        Some(
            "TokenAccount" | "Mint" | "AssociatedToken" | "Token" | "Token2022" | "TokenInterface"
        )
    )
}

/// Helper to inspect `TokenStream` for whether a group of delimiter exists (unused warning prevention).
pub fn has_brace_group(stream: TokenStream) -> bool {
    stream
        .into_iter()
        .any(|tt| matches!(tt, TokenTree::Group(g) if g.delimiter() == Delimiter::Brace))
}

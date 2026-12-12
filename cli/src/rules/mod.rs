use serde::Serialize;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};

pub mod sor001_auth;
pub mod sor002_overflow;
pub mod sor003_ttl;
pub mod sor004_upgrade;
pub mod sor005_loop;
pub mod sor006_crosscall;

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule_id: &'static str,
    pub title: &'static str,
    pub severity: &'static str,
    pub file: String,
    pub line: usize,
    pub function: String,
    pub snippet: String,
    pub explanation: String,
    pub autofix_diff: String,
}

/// One method call found inside a function body, in source order.
#[derive(Debug, Clone)]
pub struct CallSite {
    /// Method chain, e.g. ["storage", "persistent", "set"] for env.storage().persistent().set(..)
    pub chain: Vec<String>,
    pub method: String,
    pub line: usize,
    /// Monotonic statement-order index inside the function (source order).
    pub stmt_idx: usize,
    /// Arguments as source text (quote-formatted, may contain spaces).
    pub args: Vec<String>,
    /// Receiver expression as source text.
    pub receiver_text: String,
}

#[derive(Debug, Clone)]
pub struct ForLoopInfo {
    pub line: usize,
    pub iter_text: String,
    pub stmt_idx: usize,
}

#[derive(Debug, Clone)]
pub struct FnInfo {
    pub name: String,
    pub line: usize,
    /// The function signature line (source text).
    pub snippet: String,
    /// (param name, param type as source text)
    pub params: Vec<(String, String)>,
    pub calls: Vec<CallSite>,
    pub has_binary_op: bool,
    pub first_binary_op_line: Option<usize>,
    pub uses_checked_math: bool,
    pub has_len_check: bool,
    /// Statement-order index of the first `.len()` call, if any.
    pub first_len_check_idx: Option<usize>,
    pub for_loops: Vec<ForLoopInfo>,
    pub is_test: bool,
    /// Plain (non-method) function calls made from this function body, e.g.
    /// `only_admin(&env)`. Used to resolve auth performed inside helpers.
    pub called_fns: Vec<String>,
    /// True when the function is a `#[contractimpl]` entrypoint.
    pub is_contract_entrypoint: bool,
    /// True when raw arithmetic was seen inside a macro invocation.
    pub has_binary_op_in_macro: bool,
    /// (variable name, initializer source text) for `let` bindings in the fn.
    pub let_bindings: Vec<(String, String)>,
}

/// Flatten a method-call receiver chain into method names, outermost last.
/// e.g. env.storage().persistent().set(..) -> ["storage", "persistent", "set"]
pub fn method_chain(expr: &syn::Expr) -> Vec<String> {
    let mut chain = Vec::new();
    let mut cur = expr;
    while let syn::Expr::MethodCall(mc) = cur {
        chain.push(mc.method.to_string());
        cur = &mc.receiver;
    }
    chain.reverse();
    chain
}

/// quote-formatted source text with whitespace removed (for robust substring checks).
pub fn norm(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

fn expr_text(e: &syn::Expr) -> String {
    quote::quote!(#e).to_string()
}

fn type_text(t: &syn::Type) -> String {
    quote::quote!(#t).to_string()
}

/// True if the call chain is a storage write: storage tier + set/remove.
pub fn is_storage_mutation(chain: &[String]) -> bool {
    chain.iter().any(|m| m == "storage")
        && matches!(
            chain.last().map(|s| s.as_str()),
            Some("set") | Some("remove")
        )
}

/// True if the chain touches the given storage tier ("persistent" / "instance" / "temporary").
pub fn touches_tier(chain: &[String], tier: &str) -> bool {
    chain.iter().any(|m| m == "storage") && chain.iter().any(|m| m == tier)
}

pub fn has_auth(calls: &[CallSite]) -> bool {
    calls
        .iter()
        .any(|c| c.method == "require_auth" || c.method == "require_auth_for_args")
}

/// First parameter whose type mentions Address (normalized), if any.
pub fn address_param(f: &FnInfo) -> Option<String> {
    f.params
        .iter()
        .find(|(_, t)| norm(t).contains("Address"))
        .map(|(n, _)| n.clone())
}

/// Reduce a quote-formatted expression to a bare identifier (letters/digits/underscore).
pub fn bare_ident(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect()
}

struct BodyVisitor {
    info: FnInfo,
    stmt_counter: usize,
    /// Depth of macro invocations currently being visited.
    macro_depth: usize,
}

impl<'ast> Visit<'ast> for BodyVisitor {
    fn visit_stmt(&mut self, stmt: &'ast syn::Stmt) {
        self.stmt_counter += 1;
        visit::visit_stmt(self, stmt);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        if method == "len" {
            self.info.has_len_check = true;
            if self.info.first_len_check_idx.is_none() {
                self.info.first_len_check_idx = Some(self.stmt_counter);
            }
        }
        if method.starts_with("checked_")
            || method.starts_with("saturating_")
            || method.starts_with("overflowing_")
        {
            self.info.uses_checked_math = true;
        }
        let chain = method_chain(&syn::Expr::MethodCall(node.clone()));
        let args: Vec<String> = node.args.iter().map(expr_text).collect();
        self.info.calls.push(CallSite {
            chain,
            method,
            line: node.method.span().start().line,
            stmt_idx: self.stmt_counter,
            args,
            receiver_text: expr_text(&node.receiver),
        });
        visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        // `assert!(items.len() <= 50, "...")` hides the `.len()` call inside
        // macro tokens. Parse the macro arguments as expressions so the
        // length-check detection (SOR-005) sees them.
        let parsed = node.parse_body_with(
            syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated,
        );
        if let Ok(exprs) = parsed {
            self.macro_depth += 1;
            for e in exprs {
                self.visit_expr(&e);
            }
            self.macro_depth -= 1;
        }
        visit::visit_macro(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        // Plain (non-method) call, e.g. `only_admin(&env)`. Recorded so rules
        // can resolve authorization performed inside helper functions.
        if let syn::Expr::Path(p) = &*node.func {
            if p.path.segments.len() == 1 {
                let name = p.path.segments[0].ident.to_string();
                if !self.info.called_fns.contains(&name) {
                    self.info.called_fns.push(name);
                }
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        // syn 2 parses `a += b` as ExprBinary with BinOp::AddAssign, so the
        // compound forms are covered here too.
        if matches!(
            node.op,
            syn::BinOp::Add(_)
                | syn::BinOp::Sub(_)
                | syn::BinOp::Mul(_)
                | syn::BinOp::AddAssign(_)
                | syn::BinOp::SubAssign(_)
                | syn::BinOp::MulAssign(_)
        ) {
            if self.macro_depth > 0 {
                // Arithmetic inside a macro invocation is not attributable to
                // the contract source; v0.1 ignores it.
                self.info.has_binary_op_in_macro = true;
            } else {
                self.info.has_binary_op = true;
                if self.info.first_binary_op_line.is_none() {
                    self.info.first_binary_op_line = Some(node.left.span().start().line);
                }
            }
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        if let syn::Pat::Ident(pi) = &node.pat {
            let init_text = node
                .init
                .as_ref()
                .map(|i| expr_text(&i.expr))
                .unwrap_or_default();
            self.info
                .let_bindings
                .push((pi.ident.to_string(), init_text));
        }
        visit::visit_local(self, node);
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.info.for_loops.push(ForLoopInfo {
            line: node.for_token.span().start().line,
            iter_text: expr_text(&node.expr),
            stmt_idx: self.stmt_counter,
        });
        visit::visit_expr_for_loop(self, node);
    }
}

struct FnVisitor<'a> {
    source: &'a str,
    fns: Vec<FnInfo>,
    /// Inside a `#[cfg(test)]` module.
    in_test_mod: bool,
    /// Inside a `#[contractimpl]` impl block.
    in_contract_impl: bool,
}

impl<'a> FnVisitor<'a> {
    fn process_fn(&mut self, sig: &syn::Signature, block: &syn::Block, attrs: &[syn::Attribute]) {
        let name = sig.ident.to_string();
        let is_test = self.in_test_mod
            || attrs.iter().any(|a| {
                let t = quote::quote!(#a).to_string();
                t.contains("test")
            });
        let line = sig.fn_token.span().start().line;
        let snippet = self
            .source
            .lines()
            .nth(line.saturating_sub(1))
            .unwrap_or("")
            .trim()
            .to_string();
        let mut params = Vec::new();
        for arg in &sig.inputs {
            if let syn::FnArg::Typed(pt) = arg {
                if let syn::Pat::Ident(pi) = &*pt.pat {
                    params.push((pi.ident.to_string(), type_text(&pt.ty)));
                }
            }
        }
        let mut body = BodyVisitor {
            info: FnInfo {
                name,
                line,
                snippet,
                params,
                calls: Vec::new(),
                has_binary_op: false,
                first_binary_op_line: None,
                uses_checked_math: false,
                has_len_check: false,
                first_len_check_idx: None,
                for_loops: Vec::new(),
                is_test,
                called_fns: Vec::new(),
                is_contract_entrypoint: self.in_contract_impl,
                has_binary_op_in_macro: false,
                let_bindings: Vec::new(),
            },
            stmt_counter: 0,
            macro_depth: 0,
        };
        body.visit_block(block);
        self.fns.push(body.info);
    }
}

impl<'a, 'ast> Visit<'ast> for FnVisitor<'a> {
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.process_fn(&node.sig, &node.block, &node.attrs);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.process_fn(&node.sig, &node.block, &node.attrs);
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        let was = self.in_test_mod;
        let t = quote::quote!(#node.attrs).to_string();
        if t.contains("test") {
            self.in_test_mod = true;
        }
        visit::visit_item_mod(self, node);
        self.in_test_mod = was;
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        let was = self.in_contract_impl;
        let t = quote::quote!(#node.attrs).to_string();
        if t.contains("contractimpl") {
            self.in_contract_impl = true;
        }
        visit::visit_item_impl(self, node);
        self.in_contract_impl = was;
    }
}

/// Collect per-function analysis info for every function in a parsed file.
pub fn collect_fns(ast: &syn::File, source: &str) -> Vec<FnInfo> {
    let mut v = FnVisitor {
        source,
        fns: Vec::new(),
        in_test_mod: false,
        in_contract_impl: false,
    };
    v.visit_file(ast);
    v.fns
}

// =============================================================================
// Sigma Rule Engine — Condition Compiler
// =============================================================================
// Compiles Sigma condition expressions into an AST ([`ConditionNode`]) and
// lowers it into a contiguous flat register bytecode tape (`DecisionTape`) for
// iterative hot-path evaluation.
//
// The Sigma condition language supports:
//   - Identifier references: `selection`, `filter`
//   - Boolean operators: `and`, `or`, `not`
//   - Grouping: `(selection_a or selection_b) and not filter`
//   - Quantifiers: `1 of selection*`, `all of them`, `1 of (sel1, sel2)`
//   - Pipe aggregation (`selection | count() > 5`) is NOT supported — the
//     parser rejects it with a clear error before compilation.
//
// COMPILATION PIPELINE:
//   1. Tokenize: condition string → Vec<Token>
//   2. Parse: tokens → ConditionNode (recursive descent + balanced AST folding)
//   3. Compile: ConditionNode → DecisionTape (checked `u16` bytecode ops)
//
// This is a classic expression parser: Pratt parser / recursive descent with
// operator precedence. NOT has highest precedence, then AND, then OR.
// =============================================================================

use crate::types::SearchIdentifier;
use std::collections::{BTreeMap, HashMap};

// ─────────────────────────────────────────────────────────────────────────────
// AST — The compiled condition tree
// ─────────────────────────────────────────────────────────────────────────────

/// A node in the compiled condition expression tree.
///
/// After parsing, the condition becomes a tree of these nodes that can be
/// evaluated by checking search identifier results.
///
/// Example: `"(selection_a or selection_b) and not filter"`
/// Becomes:
/// ```text
///   And
///   ├── Or
///   │   ├── Identifier("selection_a")
///   │   └── Identifier("selection_b")
///   └── Not
///       └── Identifier("filter")
/// ```
#[derive(Debug, Clone)]
pub enum ConditionNode {
    /// Reference to a named search identifier. Evaluates to true if the
    /// identifier's field conditions match the event.
    Identifier(String),

    /// Boolean AND — both children must be true.
    And(Box<ConditionNode>, Box<ConditionNode>),

    /// Boolean OR — at least one child must be true.
    Or(Box<ConditionNode>, Box<ConditionNode>),

    /// Boolean NOT — child must be false.
    Not(Box<ConditionNode>),

    /// Quantifier: "N of pattern" — at least N identifiers matching the
    /// pattern must be true. `count = 0` means "all of".
    ///
    /// Examples:
    ///   - `1 of selection*` → `OneOf` { count: 1, pattern: "selection*" }
    ///   - `all of them` → `OneOf` { count: 0, identifiers: \[all\] }
    ///   - `all of selection*` → `OneOf` { count: 0, pattern: "selection*" }
    OneOf {
        /// How many must match. 0 = all.
        count: usize,
        /// Resolved identifier names that match the pattern.
        identifiers: Vec<String>,
    },
}

impl ConditionNode {
    /// Evaluate this condition tree against a set of identifier match results.
    ///
    /// `results` maps identifier name → did it match the event?
    #[must_use]
    pub fn evaluate(&self, results: &HashMap<String, bool>) -> bool {
        match self {
            ConditionNode::Identifier(name) => *results.get(name).unwrap_or(&false),

            ConditionNode::And(left, right) => left.evaluate(results) && right.evaluate(results),

            ConditionNode::Or(left, right) => left.evaluate(results) || right.evaluate(results),

            ConditionNode::Not(inner) => !inner.evaluate(results),

            ConditionNode::OneOf { count, identifiers } => {
                let matched = identifiers
                    .iter()
                    .filter(|name| *results.get(name.as_str()).unwrap_or(&false))
                    .count();

                if *count == 0 {
                    // "all of" — every identifier must match
                    matched == identifiers.len() && !identifiers.is_empty()
                } else {
                    matched >= *count
                }
            }
        }
    }

    /// Resolve all identifier names in this condition AST to dense indices in `ident_index`.
    #[must_use]
    pub(crate) fn resolve_indices(
        &self,
        ident_index: &HashMap<String, usize>,
    ) -> Option<ResolvedConditionNode> {
        self.resolve_indices_with(&|name| ident_index.get(name).copied())
            .ok()
    }

    /// Resolve all identifier names in this condition AST to dense indices in
    /// `ident_index`, returning an explicit [`CompileError::UnknownIdentifier`]
    /// if any identifier name is absent.
    pub(crate) fn resolve_indices_checked(
        &self,
        ident_index: &BTreeMap<&str, usize>,
    ) -> Result<ResolvedConditionNode, CompileError> {
        self.resolve_indices_with(&|name| ident_index.get(name).copied())
    }

    fn resolve_indices_with<F>(&self, lookup: &F) -> Result<ResolvedConditionNode, CompileError>
    where
        F: Fn(&str) -> Option<usize>,
    {
        match self {
            ConditionNode::Identifier(name) => {
                let idx = lookup(name.as_str())
                    .ok_or_else(|| CompileError::UnknownIdentifier { name: name.clone() })?;
                Ok(ResolvedConditionNode::Identifier(idx))
            }
            ConditionNode::And(left, right) => {
                let l = left.resolve_indices_with(lookup)?;
                let r = right.resolve_indices_with(lookup)?;
                Ok(ResolvedConditionNode::And(Box::new(l), Box::new(r)))
            }
            ConditionNode::Or(left, right) => {
                let l = left.resolve_indices_with(lookup)?;
                let r = right.resolve_indices_with(lookup)?;
                Ok(ResolvedConditionNode::Or(Box::new(l), Box::new(r)))
            }
            ConditionNode::Not(inner) => {
                let i = inner.resolve_indices_with(lookup)?;
                Ok(ResolvedConditionNode::Not(Box::new(i)))
            }
            ConditionNode::OneOf { count, identifiers } => {
                let mut resolved = Vec::with_capacity(identifiers.len());
                for name in identifiers {
                    let idx = lookup(name.as_str())
                        .ok_or_else(|| CompileError::UnknownIdentifier { name: name.clone() })?;
                    resolved.push(idx);
                }
                Ok(ResolvedConditionNode::OneOf {
                    count: *count,
                    identifiers: resolved,
                })
            }
        }
    }
}

/// A condition expression node with identifier names resolved to dense `usize` indices.
///
/// Eliminates runtime `HashMap` lookups and enables lazy short-circuiting:
/// in `A and B`, `B` is never evaluated if `A` is false.
#[derive(Debug, Clone)]
pub(crate) enum ResolvedConditionNode {
    /// Reference to a search identifier by dense index in `CompiledRule::identifiers`.
    Identifier(usize),
    /// Boolean AND — short-circuits if left is false.
    And(Box<ResolvedConditionNode>, Box<ResolvedConditionNode>),
    /// Boolean OR — short-circuits if left is true.
    Or(Box<ResolvedConditionNode>, Box<ResolvedConditionNode>),
    /// Boolean NOT — inverts child result.
    Not(Box<ResolvedConditionNode>),
    /// Quantifier: "N of pattern" with resolved identifier indices.
    OneOf {
        /// How many must match. 0 = all.
        count: usize,
        /// Resolved identifier indices.
        identifiers: Vec<usize>,
    },
}

impl ResolvedConditionNode {
    /// Evaluate this condition tree lazily on demand.
    ///
    /// Identifiers are evaluated via `eval_ident` only when reached by boolean
    /// short-circuiting.
    #[cfg(test)]
    #[inline]
    pub(crate) fn evaluate_lazy<F>(&self, eval_ident: &mut F) -> bool
    where
        F: FnMut(usize) -> bool,
    {
        match self {
            ResolvedConditionNode::Identifier(idx) => eval_ident(*idx),
            ResolvedConditionNode::And(left, right) => {
                left.evaluate_lazy(eval_ident) && right.evaluate_lazy(eval_ident)
            }
            ResolvedConditionNode::Or(left, right) => {
                left.evaluate_lazy(eval_ident) || right.evaluate_lazy(eval_ident)
            }
            ResolvedConditionNode::Not(inner) => !inner.evaluate_lazy(eval_ident),
            ResolvedConditionNode::OneOf { count, identifiers } => {
                if *count == 0 {
                    !identifiers.is_empty() && identifiers.iter().all(|&idx| eval_ident(idx))
                } else {
                    let mut matched = 0usize;
                    let needed = *count;
                    let total = identifiers.len();
                    for (i, &idx) in identifiers.iter().enumerate() {
                        if eval_ident(idx) {
                            matched += 1;
                            if matched >= needed {
                                return true;
                            }
                        }
                        let remaining = total - 1 - i;
                        if matched + remaining < needed {
                            return false;
                        }
                    }
                    false
                }
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Flat Register Decision Tape — Linear Bytecode Condition Representation
// ─────────────────────────────────────────────────────────────────────────────

/// Single instruction in a flat linear decision tape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecisionOp {
    /// If `eval_ident(ident_idx)` is false, jump to `target`.
    /// Otherwise fall through to `pc + 1`.
    JumpIfFalse { ident_idx: u16, target: u16 },

    /// Quantifier: evaluate identifiers in `quantifier_lists[list_idx]`.
    /// If quantifier condition failed, jump to `target`.
    /// Otherwise fall through to `pc + 1`.
    Quantifier {
        list_idx: u16,
        min_matches: u16,
        target: u16,
    },

    /// Unconditional jump to `target`.
    Jump(u16),

    /// Return match result immediately.
    Return(bool),
}

/// Contiguous linear decision bytecode for rule condition evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DecisionTape {
    pub(crate) ops: Box<[DecisionOp]>,
    pub(crate) quantifier_lists: Box<[Box<[u16]>]>,
}

impl DecisionTape {
    /// Evaluate the decision tape.
    ///
    /// Identifiers are evaluated lazily via `eval_ident` only when reached.
    /// Returns `true` if condition evaluates to true, `false` otherwise.
    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(crate) fn evaluate<F>(&self, mut eval_ident: F) -> bool
    where
        F: FnMut(usize) -> bool,
    {
        let ops = &self.ops;
        let mut pc = 0usize;

        while pc < ops.len() {
            match ops[pc] {
                DecisionOp::JumpIfFalse { ident_idx, target } => {
                    if eval_ident(ident_idx as usize) {
                        pc += 1;
                    } else {
                        pc = target as usize;
                    }
                }
                DecisionOp::Quantifier {
                    list_idx,
                    min_matches,
                    target,
                } => {
                    if Self::eval_quantifier(
                        &self.quantifier_lists,
                        list_idx,
                        min_matches,
                        &mut eval_ident,
                    ) {
                        pc += 1;
                    } else {
                        pc = target as usize;
                    }
                }
                DecisionOp::Jump(target) => {
                    pc = target as usize;
                }
                DecisionOp::Return(result) => return result,
            }
        }

        false
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    fn eval_quantifier<F>(
        quantifier_lists: &[Box<[u16]>],
        list_idx: u16,
        min_matches: u16,
        eval_ident: &mut F,
    ) -> bool
    where
        F: FnMut(usize) -> bool,
    {
        let list = &quantifier_lists[usize::from(list_idx)];
        if min_matches == 0 {
            if list.is_empty() {
                return false;
            }
            for &id in list {
                if !eval_ident(usize::from(id)) {
                    return false;
                }
            }
            true
        } else {
            let mut hits = 0usize;
            let needed = usize::from(min_matches);
            let total = list.len();
            for (i, &id) in list.iter().enumerate() {
                if eval_ident(usize::from(id)) {
                    hits += 1;
                    if hits >= needed {
                        return true;
                    }
                }
                let remaining = total - 1 - i;
                if hits + remaining < needed {
                    return false;
                }
            }
            false
        }
    }

    /// Compile a resolved condition AST into a flat decision tape.
    ///
    /// # Errors
    ///
    /// Returns a [`CompileError`] if instruction counts, identifier indices,
    /// jump targets, or quantifier entries exceed checked `u16` or policy limits.
    pub(crate) fn compile(node: &ResolvedConditionNode) -> Result<Self, CompileError> {
        let mut builder = TapeBuilder::new();
        let (truelist, falselist) = builder.compile_node(node)?;

        let ret_true = builder.emit(DecisionOp::Return(true))?;
        for jmp in truelist {
            builder.patch(jmp, ret_true)?;
        }

        let ret_false = builder.emit(DecisionOp::Return(false))?;
        for jmp in falselist {
            builder.patch(jmp, ret_false)?;
        }

        builder.optimize()?;

        Ok(Self {
            ops: builder.ops.into_boxed_slice(),
            quantifier_lists: builder.quantifier_lists.into_boxed_slice(),
        })
    }
}

struct TapeBuilder {
    ops: Vec<DecisionOp>,
    quantifier_lists: Vec<Box<[u16]>>,
}

impl TapeBuilder {
    fn new() -> Self {
        Self {
            ops: Vec::new(),
            quantifier_lists: Vec::new(),
        }
    }

    fn emit(&mut self, op: DecisionOp) -> Result<usize, CompileError> {
        if self.ops.len() >= MAX_DECISION_OPS {
            return Err(CompileError::DecisionTapeCapacityExceeded {
                ops: self.ops.len() + 1,
                max_ops: MAX_DECISION_OPS,
            });
        }
        let idx = self.ops.len();
        if u16::try_from(idx).is_err() {
            return Err(CompileError::DecisionTapeCapacityExceeded {
                ops: idx + 1,
                max_ops: MAX_DECISION_OPS,
            });
        }
        self.ops.push(op);
        Ok(idx)
    }

    fn checked_target(target_idx: usize) -> Result<u16, CompileError> {
        u16::try_from(target_idx).map_err(|_| CompileError::DecisionTapeCapacityExceeded {
            ops: target_idx,
            max_ops: MAX_DECISION_OPS,
        })
    }

    fn patch(&mut self, op_idx: usize, target_idx: usize) -> Result<(), CompileError> {
        let target = Self::checked_target(target_idx)?;
        match &mut self.ops[op_idx] {
            DecisionOp::JumpIfFalse { target: t, .. }
            | DecisionOp::Quantifier { target: t, .. }
            | DecisionOp::Jump(t) => *t = target,
            DecisionOp::Return(_) => {
                return Err(CompileError::DecisionTapeCapacityExceeded {
                    ops: op_idx,
                    max_ops: MAX_DECISION_OPS,
                });
            }
        }
        Ok(())
    }

    fn compile_node(
        &mut self,
        node: &ResolvedConditionNode,
    ) -> Result<(Vec<usize>, Vec<usize>), CompileError> {
        match node {
            ResolvedConditionNode::Identifier(idx) => {
                if *idx >= MAX_RULE_IDENTIFIERS {
                    return Err(CompileError::IdentifierLimitExceeded {
                        count: *idx + 1,
                        max_identifiers: MAX_RULE_IDENTIFIERS,
                    });
                }
                let ident_idx =
                    u16::try_from(*idx).map_err(|_| CompileError::IdentifierLimitExceeded {
                        count: *idx + 1,
                        max_identifiers: MAX_RULE_IDENTIFIERS,
                    })?;
                let op = self.emit(DecisionOp::JumpIfFalse {
                    ident_idx,
                    target: 0,
                })?;
                let jmp = self.emit(DecisionOp::Jump(0))?;
                Ok((vec![jmp], vec![op]))
            }
            ResolvedConditionNode::Not(inner) => {
                let (inner_t, inner_f) = self.compile_node(inner)?;
                // Swapping truelist and falselist implements boolean NOT
                Ok((inner_f, inner_t))
            }
            ResolvedConditionNode::And(left, right) => {
                let (left_t, mut left_f) = self.compile_node(left)?;
                let right_start = self.ops.len();
                for jmp in left_t {
                    self.patch(jmp, right_start)?;
                }
                let (right_t, right_f) = self.compile_node(right)?;
                left_f.extend(right_f);
                Ok((right_t, left_f))
            }
            ResolvedConditionNode::Or(left, right) => {
                let (mut left_t, left_f) = self.compile_node(left)?;
                let right_start = self.ops.len();
                for jmp in left_f {
                    self.patch(jmp, right_start)?;
                }
                let (right_t, right_f) = self.compile_node(right)?;
                left_t.extend(right_t);
                Ok((left_t, right_f))
            }
            ResolvedConditionNode::OneOf { count, identifiers } => {
                if self.quantifier_lists.len() >= MAX_QUANTIFIER_LISTS {
                    return Err(CompileError::QuantifierLimitExceeded {
                        count: self.quantifier_lists.len() + 1,
                        max: MAX_QUANTIFIER_LISTS,
                    });
                }
                if identifiers.len() > MAX_QUANTIFIER_LIST_LEN {
                    return Err(CompileError::QuantifierLimitExceeded {
                        count: identifiers.len(),
                        max: MAX_QUANTIFIER_LIST_LEN,
                    });
                }
                if *count > MAX_QUANTIFIER_LIST_LEN {
                    return Err(CompileError::QuantifierLimitExceeded {
                        count: *count,
                        max: MAX_QUANTIFIER_LIST_LEN,
                    });
                }
                let min_matches =
                    u16::try_from(*count).map_err(|_| CompileError::QuantifierLimitExceeded {
                        count: *count,
                        max: MAX_QUANTIFIER_LIST_LEN,
                    })?;

                let mut list = Vec::with_capacity(identifiers.len());
                for &id in identifiers {
                    if id >= MAX_RULE_IDENTIFIERS {
                        return Err(CompileError::IdentifierLimitExceeded {
                            count: id + 1,
                            max_identifiers: MAX_RULE_IDENTIFIERS,
                        });
                    }
                    let id_u16 =
                        u16::try_from(id).map_err(|_| CompileError::IdentifierLimitExceeded {
                            count: id + 1,
                            max_identifiers: MAX_RULE_IDENTIFIERS,
                        })?;
                    list.push(id_u16);
                }

                self.quantifier_lists.push(list.into_boxed_slice());
                let list_idx = u16::try_from(self.quantifier_lists.len() - 1).map_err(|_| {
                    CompileError::QuantifierLimitExceeded {
                        count: self.quantifier_lists.len(),
                        max: MAX_QUANTIFIER_LISTS,
                    }
                })?;
                let op = self.emit(DecisionOp::Quantifier {
                    list_idx,
                    min_matches,
                    target: 0,
                })?;
                let jmp = self.emit(DecisionOp::Jump(0))?;
                Ok((vec![jmp], vec![op]))
            }
        }
    }

    fn optimize(&mut self) -> Result<(), CompileError> {
        // Jump threading: eliminate jumps to jumps and jumps to returns
        let n = self.ops.len();
        for i in 0..n {
            let initial_target = match self.ops[i] {
                DecisionOp::JumpIfFalse { target, .. }
                | DecisionOp::Quantifier { target, .. }
                | DecisionOp::Jump(target) => target,
                DecisionOp::Return(_) => continue,
            };

            let mut dest = usize::from(initial_target);
            let mut visited = 0;
            while dest < n && visited < n {
                if let DecisionOp::Jump(next_dest) = self.ops[dest] {
                    dest = usize::from(next_dest);
                    visited += 1;
                } else {
                    break;
                }
            }

            let new_target = Self::checked_target(dest)?;
            match &mut self.ops[i] {
                DecisionOp::JumpIfFalse { target, .. }
                | DecisionOp::Quantifier { target, .. }
                | DecisionOp::Jump(target) => *target = new_target,
                DecisionOp::Return(_) => {}
            }
        }
        Ok(())
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tokens — Lexer output
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
enum Token {
    /// An identifier name (e.g., "selection", "filter").
    Ident(String),
    /// `and` keyword.
    And,
    /// `or` keyword.
    Or,
    /// `not` keyword.
    Not,
    /// `(` — open paren.
    LParen,
    /// `)` — close paren.
    RParen,
    /// `,` — separator in an explicit quantifier list.
    Comma,
    /// A number (for "1 of ...", "3 of ...").
    Number(usize),
    /// `of` keyword (for quantifiers).
    Of,
    /// `all` keyword (for "all of ...").
    All,
    /// `them` keyword (for "all of them", "1 of them").
    Them,
    /// Pipe `|` token — recognised by the tokenizer but rejected by the parser;
    /// pipe aggregation (`selection | count() > 5`) is not supported.
    Pipe,
    /// A character that is not valid condition syntax.
    Invalid(char),
    /// End of input.
    Eof,
}

// ─────────────────────────────────────────────────────────────────────────────
// Tokenizer
// ─────────────────────────────────────────────────────────────────────────────

/// Tokenize a Sigma condition string.
fn tokenize(input: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();

    while let Some(&ch) = chars.peek() {
        match ch {
            ' ' | '\t' | '\n' | '\r' => {
                chars.next();
            }
            '(' => {
                tokens.push(Token::LParen);
                chars.next();
            }
            ')' => {
                tokens.push(Token::RParen);
                chars.next();
            }
            ',' => {
                tokens.push(Token::Comma);
                chars.next();
            }
            '|' => {
                tokens.push(Token::Pipe);
                chars.next();
            }
            _ => {
                // Collect a word (identifier or keyword)
                let mut word = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_alphanumeric() || c == '_' || c == '-' || c == '*' || c == '.' {
                        word.push(c);
                        chars.next();
                    } else {
                        break;
                    }
                }

                if word.is_empty() {
                    tokens.push(Token::Invalid(ch));
                    chars.next();
                    continue;
                }

                let token = match word.to_lowercase().as_str() {
                    "and" => Token::And,
                    "or" => Token::Or,
                    "not" => Token::Not,
                    "of" => Token::Of,
                    "all" => Token::All,
                    "them" => Token::Them,
                    _ => {
                        // Try to parse as number (for "1 of selection*")
                        if let Ok(n) = word.parse::<usize>() {
                            Token::Number(n)
                        } else {
                            Token::Ident(word)
                        }
                    }
                };
                tokens.push(token);
            }
        }
    }

    tokens.push(Token::Eof);
    tokens
}

// ─────────────────────────────────────────────────────────────────────────────
// Parser — Recursive descent with operator precedence
// ─────────────────────────────────────────────────────────────────────────────

/// Maximum nesting depth for condition expressions before rejection.
pub const MAX_CONDITION_DEPTH: usize = 128;
/// Maximum raw byte length of a single condition expression.
pub const MAX_CONDITION_BYTES: usize = 65_536;
/// Maximum token count permitted in a single condition expression.
pub const MAX_CONDITION_TOKENS: usize = 16_384;
/// Maximum instruction count in a compiled `DecisionTape`.
pub const MAX_DECISION_OPS: usize = 4_096;
/// Maximum distinct identifiers allowed in a single rule condition/tape.
pub const MAX_RULE_IDENTIFIERS: usize = 4_096;
/// Maximum quantifier clauses (`N of ...`) per rule condition.
pub const MAX_QUANTIFIER_LISTS: usize = 1_024;
/// Maximum identifier entries in a single quantifier list.
pub const MAX_QUANTIFIER_LIST_LEN: usize = 4_096;

/// Fold associative terms into a balanced binary tree preserving left-to-right order.
/// Keeps AST depth `O(log N)` on wide flat chains so drop/compile cannot overflow the stack.
fn fold_balanced(
    mut terms: Vec<ConditionNode>,
    combine: fn(Box<ConditionNode>, Box<ConditionNode>) -> ConditionNode,
) -> ConditionNode {
    debug_assert!(!terms.is_empty());
    if terms.len() == 1 {
        return terms.pop().expect("len == 1");
    }
    let mid = terms.len() / 2;
    let right = terms.split_off(mid);
    let left_node = fold_balanced(terms, combine);
    let right_node = fold_balanced(right, combine);
    combine(Box::new(left_node), Box::new(right_node))
}

/// Parser state for recursive descent parsing.
struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
    /// All known identifier names (for resolving "them" and wildcard patterns).
    known_identifiers: Vec<String>,
}

impl Parser {
    fn new(tokens: Vec<Token>, known_identifiers: Vec<String>) -> Self {
        Parser {
            tokens,
            pos: 0,
            depth: 0,
            known_identifiers,
        }
    }

    fn peek(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or(&Token::Eof)
    }

    fn advance(&mut self) -> Token {
        let token = self.tokens.get(self.pos).cloned().unwrap_or(Token::Eof);
        self.pos += 1;
        token
    }

    fn expect(&mut self, expected: &Token) -> Result<(), CompileError> {
        let actual = self.advance();
        if &actual == expected {
            Ok(())
        } else {
            Err(CompileError::UnexpectedToken {
                expected: format!("{expected:?}"),
                got: format!("{actual:?}"),
            })
        }
    }

    /// Parse a complete condition expression.
    /// Entry point — handles the lowest precedence (OR).
    fn parse_expr(&mut self) -> Result<ConditionNode, CompileError> {
        self.parse_or()
    }

    /// OR expression — lowest precedence.
    /// `expr := and_expr ('or' and_expr)*`
    fn parse_or(&mut self) -> Result<ConditionNode, CompileError> {
        let first = self.parse_and()?;
        if *self.peek() != Token::Or {
            return Ok(first);
        }
        let mut terms = vec![first];
        while *self.peek() == Token::Or {
            self.advance(); // consume 'or'
            terms.push(self.parse_and()?);
        }
        Ok(fold_balanced(terms, ConditionNode::Or))
    }

    /// AND expression — middle precedence.
    /// `and_expr := not_expr ('and' not_expr)*`
    fn parse_and(&mut self) -> Result<ConditionNode, CompileError> {
        let first = self.parse_not()?;
        if *self.peek() != Token::And {
            return Ok(first);
        }
        let mut terms = vec![first];
        while *self.peek() == Token::And {
            self.advance(); // consume 'and'
            terms.push(self.parse_not()?);
        }
        Ok(fold_balanced(terms, ConditionNode::And))
    }

    /// NOT expression — higher precedence than AND/OR.
    /// `not_expr := 'not' not_expr | primary`
    fn parse_not(&mut self) -> Result<ConditionNode, CompileError> {
        if *self.peek() == Token::Not {
            self.advance(); // consume 'not'
            self.depth += 1;
            if self.depth > MAX_CONDITION_DEPTH {
                return Err(CompileError::ConditionDepthExceeded {
                    max_depth: MAX_CONDITION_DEPTH,
                });
            }
            let inner = self.parse_not();
            self.depth -= 1;
            let inner = inner?;
            Ok(ConditionNode::Not(Box::new(inner)))
        } else {
            self.parse_primary()
        }
    }

    /// Primary expression — highest precedence.
    /// `primary := '(' expr ')' | quantifier | identifier`
    fn parse_primary(&mut self) -> Result<ConditionNode, CompileError> {
        match self.peek().clone() {
            Token::LParen => {
                self.advance(); // consume '('
                self.depth += 1;
                if self.depth > MAX_CONDITION_DEPTH {
                    return Err(CompileError::ConditionDepthExceeded {
                        max_depth: MAX_CONDITION_DEPTH,
                    });
                }
                let expr = self.parse_expr();
                self.depth -= 1;
                let expr = expr?;
                self.expect(&Token::RParen)?;
                Ok(expr)
            }

            // "1 of selection*" / "1 of them" / "1 of (sel1, sel2)"
            Token::Number(n) => {
                self.advance(); // consume number
                if *self.peek() == Token::Of {
                    // `ConditionNode::OneOf` reserves `count == 0` as the sentinel
                    // for `all of ...`; `0 of ...` is invalid in Sigma and must
                    // never silently compile into `all of ...`.
                    if n == 0 {
                        return Err(CompileError::UnexpectedToken {
                            expected: "positive integer >= 1 before 'of'".to_string(),
                            got: "Number(0)".to_string(),
                        });
                    }
                    if n > MAX_QUANTIFIER_LIST_LEN {
                        return Err(CompileError::QuantifierLimitExceeded {
                            count: n,
                            max: MAX_QUANTIFIER_LIST_LEN,
                        });
                    }
                    self.advance(); // consume 'of'
                    let identifiers = self.parse_of_target()?;
                    Ok(ConditionNode::OneOf {
                        count: n,
                        identifiers,
                    })
                } else {
                    // Just a number as identifier? Shouldn't happen but handle gracefully
                    Err(CompileError::UnexpectedToken {
                        expected: "'of' after number".to_string(),
                        got: format!("{:?}", self.peek()),
                    })
                }
            }

            // "all of them" / "all of selection*"
            Token::All => {
                self.advance(); // consume 'all'
                if *self.peek() == Token::Of {
                    self.advance(); // consume 'of'
                    let identifiers = self.parse_of_target()?;
                    Ok(ConditionNode::OneOf {
                        count: 0,
                        identifiers,
                    })
                } else {
                    Err(CompileError::UnexpectedToken {
                        expected: "'of' after 'all'".to_string(),
                        got: format!("{:?}", self.peek()),
                    })
                }
            }

            // Plain identifier: "selection", "filter"
            Token::Ident(name) => {
                self.advance();
                if name.contains('*') {
                    return Err(CompileError::UnexpectedToken {
                        expected: "identifier without '*' (wildcards are only valid inside 'of' quantifiers)".to_string(),
                        got: format!("Ident({name:?})"),
                    });
                }
                if !self.known_identifiers.iter().any(|id| id == &name) {
                    return Err(CompileError::UnknownIdentifier { name });
                }
                Ok(ConditionNode::Identifier(name))
            }

            ref other => Err(CompileError::UnexpectedToken {
                expected: "identifier, '(', number, or 'all'".to_string(),
                got: format!("{other:?}"),
            }),
        }
    }

    /// Parse the target of an "of" expression.
    /// Can be: `them`, `selection*`, `(sel1, sel2, sel3)`
    fn parse_of_target(&mut self) -> Result<Vec<String>, CompileError> {
        match self.peek().clone() {
            // "all of them" / "1 of them" — matches ALL identifiers
            Token::Them => {
                self.advance();
                if self.known_identifiers.is_empty() {
                    return Err(CompileError::EmptyQuantifierPattern {
                        pattern: "them".to_string(),
                    });
                }
                Ok(self.known_identifiers.clone())
            }

            // "1 of selection*" — wildcard pattern (or exact identifier)
            Token::Ident(pattern) => {
                self.advance();
                self.resolve_wildcard(&pattern)
            }

            // "1 of (sel1, sel2)" — explicit list
            Token::LParen => {
                self.advance(); // consume '('
                let mut names = Vec::new();
                loop {
                    let Token::Ident(name) = self.peek().clone() else {
                        return Err(CompileError::UnexpectedToken {
                            expected: "identifier in explicit quantifier list".to_string(),
                            got: format!("{:?}", self.peek()),
                        });
                    };
                    self.advance();
                    for resolved in self.resolve_wildcard(&name)? {
                        if names.iter().any(|existing| existing == &resolved) {
                            return Err(CompileError::DuplicateQuantifierIdentifier {
                                name: resolved,
                            });
                        }
                        names.push(resolved);
                    }

                    match self.peek().clone() {
                        Token::RParen => {
                            self.advance();
                            break;
                        }
                        Token::Comma => {
                            self.advance();
                        }
                        ref other => {
                            return Err(CompileError::UnexpectedToken {
                                expected: "',' or ')' after quantifier identifier".to_string(),
                                got: format!("{other:?}"),
                            });
                        }
                    }
                }
                Ok(names)
            }

            ref other => Err(CompileError::UnexpectedToken {
                expected: "'them', identifier pattern, or '('".to_string(),
                got: format!("{other:?}"),
            }),
        }
    }

    /// Resolve a quantifier target or `*`-glob pattern against known identifiers.
    fn resolve_wildcard(&self, pattern: &str) -> Result<Vec<String>, CompileError> {
        if !pattern.contains('*') {
            return if self.known_identifiers.iter().any(|id| id == pattern) {
                Ok(vec![pattern.to_string()])
            } else {
                Err(CompileError::UnknownIdentifier {
                    name: pattern.to_string(),
                })
            };
        }

        let matched: Vec<String> = self
            .known_identifiers
            .iter()
            .filter(|name| glob_matches(pattern, name))
            .cloned()
            .collect();
        if matched.is_empty() {
            return Err(CompileError::EmptyQuantifierPattern {
                pattern: pattern.to_string(),
            });
        }
        Ok(matched)
    }
}

/// Non-backtracking two-pointer glob matcher supporting arbitrary `*` wildcards.
///
/// Operates on UTF-8 bytes: `*` (`0x2A`) is ASCII and can never collide with
/// multi-byte UTF-8 lead or continuation bytes.
fn glob_matches(pattern: &str, candidate: &str) -> bool {
    let p = pattern.as_bytes();
    let t = candidate.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut match_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            match_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

// ─────────────────────────────────────────────────────────────────────────────
// Compile Errors
// ─────────────────────────────────────────────────────────────────────────────

/// Errors that can occur when compiling a Sigma condition string into an AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    /// The condition parser encountered a token it didn't expect at this position.
    UnexpectedToken {
        /// Description of what the parser expected at this position.
        expected: String,
        /// The token that was actually encountered.
        got: String,
    },
    /// The condition string was empty or contained only whitespace.
    EmptyCondition,
    /// An explicit quantifier list contains the same identifier more than once.
    DuplicateQuantifierIdentifier {
        /// The duplicated identifier name.
        name: String,
    },
    /// The condition nesting depth exceeded [`MAX_CONDITION_DEPTH`].
    ConditionDepthExceeded {
        /// The maximum allowed nesting depth.
        max_depth: usize,
    },
    /// The condition expression string exceeded [`MAX_CONDITION_BYTES`].
    ConditionTooLarge {
        /// Actual byte length.
        bytes: usize,
        /// Maximum allowed byte length.
        max_bytes: usize,
    },
    /// The tokenized condition exceeded [`MAX_CONDITION_TOKENS`].
    ConditionTokensExceeded {
        /// Actual token count.
        tokens: usize,
        /// Maximum allowed tokens.
        max_tokens: usize,
    },
    /// The compiled bytecode tape exceeded [`MAX_DECISION_OPS`] or `u16` addressing limits.
    DecisionTapeCapacityExceeded {
        /// Operations or target index attempted.
        ops: usize,
        /// Maximum allowed operations.
        max_ops: usize,
    },
    /// Number of search identifiers exceeded [`MAX_RULE_IDENTIFIERS`].
    IdentifierLimitExceeded {
        /// Identifier count or index attempted.
        count: usize,
        /// Maximum allowed identifiers.
        max_identifiers: usize,
    },
    /// Quantifier target list or clause count exceeded configured limits.
    QuantifierLimitExceeded {
        /// Count attempted.
        count: usize,
        /// Maximum allowed count.
        max: usize,
    },
    /// Condition referenced an identifier not defined in the detection block.
    UnknownIdentifier {
        /// The unknown identifier name.
        name: String,
    },
    /// A quantifier pattern (e.g. `1 of *_missing` or `1 of them`) matched zero identifiers.
    EmptyQuantifierPattern {
        /// The quantifier pattern or `"them"` that resolved to zero identifiers.
        pattern: String,
    },
    /// Pipe aggregation (`| count() > ...`) is not supported for stateless matching.
    UnsupportedPipeAggregation,
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CompileError::UnexpectedToken { expected, got } => {
                write!(f, "Expected {expected}, got {got}")
            }
            CompileError::EmptyCondition => write!(f, "Empty condition expression"),
            CompileError::DuplicateQuantifierIdentifier { name } => {
                write!(f, "Duplicate identifier in quantifier list: {name}")
            }
            CompileError::ConditionDepthExceeded { max_depth } => {
                write!(f, "Condition nesting exceeds maximum depth of {max_depth}")
            }
            CompileError::ConditionTooLarge { bytes, max_bytes } => {
                write!(
                    f,
                    "Condition size {bytes} bytes exceeds maximum of {max_bytes} bytes"
                )
            }
            CompileError::ConditionTokensExceeded { tokens, max_tokens } => {
                write!(
                    f,
                    "Condition token count {tokens} exceeds maximum of {max_tokens}"
                )
            }
            CompileError::DecisionTapeCapacityExceeded { ops, max_ops } => {
                write!(
                    f,
                    "Condition decision tape {ops} ops exceeds maximum of {max_ops}"
                )
            }
            CompileError::IdentifierLimitExceeded {
                count,
                max_identifiers,
            } => {
                write!(
                    f,
                    "Rule identifier count/index {count} exceeds maximum of {max_identifiers}"
                )
            }
            CompileError::QuantifierLimitExceeded { count, max } => {
                write!(
                    f,
                    "Condition quantifier limit exceeded: {count} > maximum {max}"
                )
            }
            CompileError::UnknownIdentifier { name } => {
                write!(
                    f,
                    "Identifier '{name}' referenced in condition but not defined in detection block"
                )
            }
            CompileError::EmptyQuantifierPattern { pattern } => {
                write!(
                    f,
                    "Quantifier pattern '{pattern}' matched no identifiers in detection block"
                )
            }
            CompileError::UnsupportedPipeAggregation => {
                write!(f, "Pipe aggregation conditions ('|') are not yet supported")
            }
        }
    }
}

impl std::error::Error for CompileError {}

// ─────────────────────────────────────────────────────────────────────────────
// Public API
// ─────────────────────────────────────────────────────────────────────────────

/// Compile a Sigma condition expression string into an evaluable AST.
///
/// `identifiers` is the list of search identifiers defined in the detection
/// block — needed to resolve "them" and wildcard patterns.
///
/// # Errors
///
/// Returns [`CompileError::EmptyCondition`] if `condition` is empty or
/// contains only whitespace, [`CompileError::UnknownIdentifier`] or
/// [`CompileError::EmptyQuantifierPattern`] if referenced identifiers or
/// quantifier targets are absent, [`CompileError::UnsupportedPipeAggregation`]
/// if pipe aggregation (`|`) is used, or [`CompileError::UnexpectedToken`] /
/// limit errors for malformed or oversized expressions.
pub fn compile_condition(
    condition: &str,
    identifiers: &[SearchIdentifier],
) -> Result<ConditionNode, CompileError> {
    if identifiers.len() > MAX_RULE_IDENTIFIERS {
        return Err(CompileError::IdentifierLimitExceeded {
            count: identifiers.len(),
            max_identifiers: MAX_RULE_IDENTIFIERS,
        });
    }
    let condition = condition.trim();
    if condition.is_empty() {
        return Err(CompileError::EmptyCondition);
    }
    if condition.len() > MAX_CONDITION_BYTES {
        return Err(CompileError::ConditionTooLarge {
            bytes: condition.len(),
            max_bytes: MAX_CONDITION_BYTES,
        });
    }

    let tokens = tokenize(condition);
    if tokens.len() > MAX_CONDITION_TOKENS {
        return Err(CompileError::ConditionTokensExceeded {
            tokens: tokens.len(),
            max_tokens: MAX_CONDITION_TOKENS,
        });
    }
    if tokens.contains(&Token::Pipe) {
        return Err(CompileError::UnsupportedPipeAggregation);
    }
    let known_names: Vec<String> = identifiers.iter().map(|id| id.name.clone()).collect();
    let mut parser = Parser::new(tokens, known_names);
    let node = parser.parse_expr()?;
    if *parser.peek() != Token::Eof {
        return Err(CompileError::UnexpectedToken {
            expected: "end of condition".to_string(),
            got: format!("{:?}", parser.peek()),
        });
    }
    Ok(node)
}

/// Compile `condition` and resolve all identifier names against `identifiers`,
/// failing loudly if any unknown identifier remains.
pub(crate) fn compile_and_resolve(
    condition: &str,
    identifiers: &[SearchIdentifier],
) -> Result<ResolvedConditionNode, CompileError> {
    let ast = compile_condition(condition, identifiers)?;
    let mut ident_index = BTreeMap::new();
    for (idx, ident) in identifiers.iter().enumerate() {
        ident_index.entry(ident.name.as_str()).or_insert(idx);
    }
    ast.resolve_indices_checked(&ident_index)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decision_tape_single_identifier() {
        let node = ResolvedConditionNode::Identifier(0);
        let tape = DecisionTape::compile(&node).unwrap();

        assert!(tape.evaluate(|idx| idx == 0));
        assert!(!tape.evaluate(|_| false));
    }

    #[test]
    fn test_decision_tape_and() {
        let node = ResolvedConditionNode::And(
            Box::new(ResolvedConditionNode::Identifier(0)),
            Box::new(ResolvedConditionNode::Identifier(1)),
        );
        let tape = DecisionTape::compile(&node).unwrap();

        // Truth table for A and B:
        for a in [false, true] {
            for b in [false, true] {
                let expected = a && b;
                let actual = tape.evaluate(|idx| if idx == 0 { a } else { b });
                assert_eq!(actual, expected, "Failed for A={a}, B={b}");
            }
        }
    }

    #[test]
    fn test_decision_tape_or() {
        let node = ResolvedConditionNode::Or(
            Box::new(ResolvedConditionNode::Identifier(0)),
            Box::new(ResolvedConditionNode::Identifier(1)),
        );
        let tape = DecisionTape::compile(&node).unwrap();

        // Truth table for A or B:
        for a in [false, true] {
            for b in [false, true] {
                let expected = a || b;
                let actual = tape.evaluate(|idx| if idx == 0 { a } else { b });
                assert_eq!(actual, expected, "Failed for A={a}, B={b}");
            }
        }
    }

    #[test]
    fn test_decision_tape_not() {
        let node = ResolvedConditionNode::Not(Box::new(ResolvedConditionNode::Identifier(0)));
        let tape = DecisionTape::compile(&node).unwrap();

        assert!(!tape.evaluate(|idx| idx == 0));
        assert!(tape.evaluate(|_| false));
    }

    #[test]
    fn test_decision_tape_and_not() {
        // selection and not filter
        let node = ResolvedConditionNode::And(
            Box::new(ResolvedConditionNode::Identifier(0)),
            Box::new(ResolvedConditionNode::Not(Box::new(
                ResolvedConditionNode::Identifier(1),
            ))),
        );
        let tape = DecisionTape::compile(&node).unwrap();

        for a in [false, true] {
            for b in [false, true] {
                let expected = a && !b;
                let actual = tape.evaluate(|idx| if idx == 0 { a } else { b });
                assert_eq!(actual, expected, "Failed for A={a}, B={b}");
            }
        }
    }

    #[test]
    fn test_decision_tape_compound() {
        // (A or B) and not C
        let node = ResolvedConditionNode::And(
            Box::new(ResolvedConditionNode::Or(
                Box::new(ResolvedConditionNode::Identifier(0)),
                Box::new(ResolvedConditionNode::Identifier(1)),
            )),
            Box::new(ResolvedConditionNode::Not(Box::new(
                ResolvedConditionNode::Identifier(2),
            ))),
        );
        let tape = DecisionTape::compile(&node).unwrap();

        for a in [false, true] {
            for b in [false, true] {
                for c in [false, true] {
                    let expected = (a || b) && !c;
                    let actual = tape.evaluate(|idx| match idx {
                        0 => a,
                        1 => b,
                        2 => c,
                        _ => false,
                    });
                    assert_eq!(actual, expected, "Failed for A={a}, B={b}, C={c}");
                }
            }
        }
    }

    #[test]
    fn test_decision_tape_quantifiers() {
        // 1 of [0, 1, 2]
        let one_of = ResolvedConditionNode::OneOf {
            count: 1,
            identifiers: vec![0, 1, 2],
        };
        let tape_one = DecisionTape::compile(&one_of).unwrap();

        assert!(!tape_one.evaluate(|_| false));
        assert!(tape_one.evaluate(|idx| idx == 1));
        assert!(tape_one.evaluate(|idx| idx == 0 || idx == 2));

        // all of [0, 1, 2] (count == 0)
        let all_of = ResolvedConditionNode::OneOf {
            count: 0,
            identifiers: vec![0, 1, 2],
        };
        let tape_all = DecisionTape::compile(&all_of).unwrap();

        assert!(!tape_all.evaluate(|idx| idx == 0 || idx == 1));
        assert!(tape_all.evaluate(|idx| idx < 3));

        // 2 of [0, 1, 2]
        let two_of = ResolvedConditionNode::OneOf {
            count: 2,
            identifiers: vec![0, 1, 2],
        };
        let tape_two = DecisionTape::compile(&two_of).unwrap();

        assert!(!tape_two.evaluate(|idx| idx == 0));
        assert!(tape_two.evaluate(|idx| idx == 0 || idx == 2));
    }

    #[test]
    fn test_decision_tape_short_circuit() {
        // A and B: if A is false, B MUST NOT be evaluated
        let node = ResolvedConditionNode::And(
            Box::new(ResolvedConditionNode::Identifier(0)),
            Box::new(ResolvedConditionNode::Identifier(1)),
        );
        let tape = DecisionTape::compile(&node).unwrap();

        let mut b_evaluated = false;
        let res = tape.evaluate(|idx| {
            if idx == 0 {
                false
            } else {
                b_evaluated = true;
                true
            }
        });
        assert!(!res);
        assert!(!b_evaluated, "B was evaluated despite A being false!");

        // A or B: if A is true, B MUST NOT be evaluated
        let node_or = ResolvedConditionNode::Or(
            Box::new(ResolvedConditionNode::Identifier(0)),
            Box::new(ResolvedConditionNode::Identifier(1)),
        );
        let tape_or = DecisionTape::compile(&node_or).unwrap();

        let mut b_or_evaluated = false;
        let res_or = tape_or.evaluate(|idx| {
            if idx == 0 {
                true
            } else {
                b_or_evaluated = true;
                false
            }
        });
        assert!(res_or);
        assert!(!b_or_or_evaluated(&mut b_or_evaluated));
    }

    fn b_or_or_evaluated(b: &mut bool) -> bool {
        *b
    }

    #[test]
    fn test_decision_tape_matches_ast_lazy() {
        // (A and B) or (C and not D)
        let node = ResolvedConditionNode::Or(
            Box::new(ResolvedConditionNode::And(
                Box::new(ResolvedConditionNode::Identifier(0)),
                Box::new(ResolvedConditionNode::Identifier(1)),
            )),
            Box::new(ResolvedConditionNode::And(
                Box::new(ResolvedConditionNode::Identifier(2)),
                Box::new(ResolvedConditionNode::Not(Box::new(
                    ResolvedConditionNode::Identifier(3),
                ))),
            )),
        );
        let tape = DecisionTape::compile(&node).unwrap();

        for a in [false, true] {
            for b in [false, true] {
                for c in [false, true] {
                    for d in [false, true] {
                        let eval_fn = |idx: usize| match idx {
                            0 => a,
                            1 => b,
                            2 => c,
                            3 => d,
                            _ => false,
                        };
                        let ast_res = node.evaluate_lazy(&mut eval_fn.clone());
                        let tape_res = tape.evaluate(eval_fn);
                        assert_eq!(
                            tape_res, ast_res,
                            "Disagreement for A={a},B={b},C={c},D={d}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn test_condition_depth_guard() {
        let mut deep_cond = String::from("a");
        for _ in 0..150 {
            deep_cond = format!("({deep_cond})");
        }
        let idents = vec![SearchIdentifier {
            name: "a".to_string(),
            groups: vec![],
        }];
        let res = compile_condition(&deep_cond, &idents);
        assert_eq!(
            res.unwrap_err(),
            CompileError::ConditionDepthExceeded {
                max_depth: MAX_CONDITION_DEPTH
            }
        );
    }

    fn build_balanced_or(
        leaf: &dyn Fn(usize) -> ResolvedConditionNode,
        start: usize,
        end: usize,
    ) -> ResolvedConditionNode {
        let count = end - start;
        if count == 1 {
            leaf(start)
        } else {
            let mid = start + count / 2;
            ResolvedConditionNode::Or(
                Box::new(build_balanced_or(leaf, start, mid)),
                Box::new(build_balanced_or(leaf, mid, end)),
            )
        }
    }

    #[test]
    fn test_decision_tape_identifier_limit_exact_boundary() {
        let max_valid = ResolvedConditionNode::Identifier(MAX_RULE_IDENTIFIERS - 1);
        let tape = DecisionTape::compile(&max_valid).expect("MAX - 1 must succeed");
        assert!(tape.evaluate(|idx| idx == MAX_RULE_IDENTIFIERS - 1));
        assert!(!tape.evaluate(|idx| idx == 0));

        let at_limit = ResolvedConditionNode::Identifier(MAX_RULE_IDENTIFIERS);
        let err = DecisionTape::compile(&at_limit).unwrap_err();
        assert!(matches!(err, CompileError::IdentifierLimitExceeded { .. }));

        // Verify index >= 65536 never silently wraps to u16 (0)
        let u16_wrap = ResolvedConditionNode::Identifier(65_536);
        let err_wrap = DecisionTape::compile(&u16_wrap).unwrap_err();
        assert!(matches!(
            err_wrap,
            CompileError::IdentifierLimitExceeded { .. }
        ));
    }

    #[test]
    fn test_decision_tape_ops_limit_exact_boundary() {
        // Each leaf emits 2 ops (JumpIfFalse + Jump), plus 2 Return ops.
        // 2047 leaves => 2047 * 2 + 2 = 4096 == MAX_DECISION_OPS.
        let max_leaves = (MAX_DECISION_OPS - 2) / 2;
        let at_limit = build_balanced_or(&|_| ResolvedConditionNode::Identifier(0), 0, max_leaves);
        let tape = DecisionTape::compile(&at_limit).expect("exact MAX_DECISION_OPS must compile");
        assert_eq!(tape.ops.len(), MAX_DECISION_OPS);

        // One more leaf => 4098 > MAX_DECISION_OPS -> must fail cleanly
        let over_limit =
            build_balanced_or(&|_| ResolvedConditionNode::Identifier(0), 0, max_leaves + 1);
        let err = DecisionTape::compile(&over_limit).unwrap_err();
        assert!(matches!(
            err,
            CompileError::DecisionTapeCapacityExceeded { .. }
        ));
    }

    #[test]
    fn test_decision_tape_quantifier_list_len_and_count_boundaries() {
        // Exact list length limit
        let valid_list: Vec<usize> = (0..MAX_QUANTIFIER_LIST_LEN).collect();
        let node_valid = ResolvedConditionNode::OneOf {
            count: 1,
            identifiers: valid_list.clone(),
        };
        assert!(DecisionTape::compile(&node_valid).is_ok());

        // List len + 1
        let mut over_list = valid_list;
        over_list.push(0);
        let node_over = ResolvedConditionNode::OneOf {
            count: 1,
            identifiers: over_list,
        };
        assert!(matches!(
            DecisionTape::compile(&node_over).unwrap_err(),
            CompileError::QuantifierLimitExceeded { .. }
        ));

        // Min matches > u16::MAX must never wrap to 1
        let wrap_count = ResolvedConditionNode::OneOf {
            count: 65_537,
            identifiers: vec![0, 1],
        };
        assert!(matches!(
            DecisionTape::compile(&wrap_count).unwrap_err(),
            CompileError::QuantifierLimitExceeded { .. }
        ));

        // Quantifier clauses count at limit vs +1
        let exact_clauses = build_balanced_or(
            &|_| ResolvedConditionNode::OneOf {
                count: 1,
                identifiers: vec![0],
            },
            0,
            MAX_QUANTIFIER_LISTS,
        );
        assert!(DecisionTape::compile(&exact_clauses).is_ok());

        let over_clauses = build_balanced_or(
            &|_| ResolvedConditionNode::OneOf {
                count: 1,
                identifiers: vec![0],
            },
            0,
            MAX_QUANTIFIER_LISTS + 1,
        );
        assert!(matches!(
            DecisionTape::compile(&over_clauses).unwrap_err(),
            CompileError::QuantifierLimitExceeded { .. }
        ));
    }

    #[test]
    fn test_zero_of_quantifier_rejected_not_all_of() {
        let idents = vec![crate::types::SearchIdentifier {
            name: "selection_1".to_string(),
            groups: vec![],
        }];
        let err = compile_condition("0 of selection*", &idents).unwrap_err();
        assert!(
            matches!(err, CompileError::UnexpectedToken { .. }),
            "expected UnexpectedToken for `0 of ...`, got {err:?}"
        );
    }

    fn make_ident(name: &str) -> SearchIdentifier {
        SearchIdentifier {
            name: name.to_string(),
            groups: vec![],
        }
    }

    #[test]
    fn test_arbitrary_wildcard_globs_in_quantifiers() {
        let idents = vec![
            make_ident("sel_proc_win"),
            make_ident("sel_cmd_win"),
            make_ident("sel_net_linux"),
            make_ident("filter_admin"),
        ];

        // Suffix glob: `*_win`
        let node = compile_condition("1 of *_win", &idents).unwrap();
        match &node {
            ConditionNode::OneOf { count, identifiers } => {
                assert_eq!(*count, 1);
                assert_eq!(
                    identifiers,
                    &vec!["sel_proc_win".to_string(), "sel_cmd_win".to_string()]
                );
            }
            other => panic!("expected OneOf, got {other:?}"),
        }

        // Middle glob: `sel_*_win`
        let node_mid = compile_condition("all of sel_*_win", &idents).unwrap();
        match &node_mid {
            ConditionNode::OneOf { count, identifiers } => {
                assert_eq!(*count, 0);
                assert_eq!(
                    identifiers,
                    &vec!["sel_proc_win".to_string(), "sel_cmd_win".to_string()]
                );
            }
            other => panic!("expected OneOf, got {other:?}"),
        }

        // Multiple `*` globs: `*_*_win`
        let node_multi = compile_condition("2 of *_*_win", &idents).unwrap();
        assert!(matches!(
            node_multi,
            ConditionNode::OneOf {
                count: 2,
                ref identifiers
            } if identifiers.len() == 2
        ));
    }

    #[test]
    fn test_rejects_zero_match_wildcards_empty_them_and_bare_wildcards() {
        let idents = vec![make_ident("sel_1"), make_ident("filter")];

        // Unmatched wildcard pattern in `of`
        for cond in ["1 of *_missing", "all of sel_*_x", "1 of (sel_1, nope*)"] {
            let err = compile_condition(cond, &idents).unwrap_err();
            assert!(
                matches!(err, CompileError::EmptyQuantifierPattern { .. }),
                "expected EmptyQuantifierPattern for `{cond}`, got {err:?}"
            );
        }

        // `1 of them` / `all of them` with empty known_identifiers
        for cond in ["1 of them", "all of them"] {
            let err = compile_condition(cond, &[]).unwrap_err();
            assert!(
                matches!(err, CompileError::EmptyQuantifierPattern { ref pattern } if pattern == "them"),
                "expected EmptyQuantifierPattern for `{cond}` with empty idents, got {err:?}"
            );
        }

        // Bare wildcard outside `of`
        for cond in ["sel*", "not *_1", "sel_1 and filter*"] {
            let err = compile_condition(cond, &idents).unwrap_err();
            assert!(
                matches!(err, CompileError::UnexpectedToken { .. }),
                "expected UnexpectedToken for bare wildcard `{cond}`, got {err:?}"
            );
        }
    }

    #[test]
    fn test_rejects_unknown_identifiers_and_pipe_and_checked_resolve() {
        let idents = vec![make_ident("selection")];

        assert!(matches!(
            compile_condition("missing", &idents).unwrap_err(),
            CompileError::UnknownIdentifier { ref name } if name == "missing"
        ));
        assert!(matches!(
            compile_condition("1 of (selection, missing)", &idents).unwrap_err(),
            CompileError::UnknownIdentifier { ref name } if name == "missing"
        ));
        assert!(matches!(
            compile_condition("selection | count() > 5", &idents).unwrap_err(),
            CompileError::UnsupportedPipeAggregation
        ));

        let node = ConditionNode::Identifier("ghost".to_string());
        let index = BTreeMap::from([("selection", 0)]);
        assert!(matches!(
            node.resolve_indices_checked(&index).unwrap_err(),
            CompileError::UnknownIdentifier { ref name } if name == "ghost"
        ));
    }
}

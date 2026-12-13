"""Falco-compatible YAML rule compiler, macro/list expander, and safe AST evaluator."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any

import yaml

from runtime_sentinel.models import FalcoRuleSpec, SyscallEvent

TECHNIQUE_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)


class FalcoCompileError(ValueError):
    """Raised when Falco YAML rules, macros, lists, or conditions are invalid."""


@dataclass(frozen=True)
class Token:
    kind: str  # IDENT, STRING, NUMBER, BOOL, LPAREN, RPAREN, COMMA, OP
    value: Any


_TOKEN_SPEC = [
    ("SKIP", r"[ \t\r\n]+"),
    ("LPAREN", r"\("),
    ("RPAREN", r"\)"),
    ("COMMA", r","),
    ("SQSTR", r"'(?:\\.|[^'])*'"),
    ("DQSTR", r'"(?:\\.|[^"])*"'),
    ("OP", r"==|!=|<=|>=|<|>|="),
    ("NUMBER", r"-?\d+(?:\.\d+)?"),
    ("WORD", r"[A-Za-z_./][A-Za-z0-9_.*:/-]*"),
]
_MASTER_RE = re.compile("|".join(f"(?P<{name}>{pat})" for name, pat in _TOKEN_SPEC))

_KW_OPS = {"and", "or", "not", "in", "contains", "icontains", "startswith", "endswith", "exists"}


def tokenize_condition(text: str) -> list[Token]:
    """Tokenize an expanded Falco boolean condition expression."""
    tokens: list[Token] = []
    pos = 0
    while pos < len(text):
        m = _MASTER_RE.match(text, pos)
        if not m:
            raise FalcoCompileError(f"Unexpected character in condition near {text[pos:pos+24]!r}")
        kind = m.lastgroup
        raw = m.group()
        pos = m.end()
        if kind == "SKIP":
            continue
        if kind in {"LPAREN", "RPAREN", "COMMA", "OP"}:
            tokens.append(Token(kind, raw))
        elif kind in {"SQSTR", "DQSTR"}:
            tokens.append(Token("STRING", raw[1:-1]))
        elif kind == "NUMBER":
            tokens.append(Token("NUMBER", float(raw) if "." in raw else int(raw)))
        elif kind == "WORD":
            lower = raw.lower()
            if lower in {"true", "false"}:
                tokens.append(Token("BOOL", lower == "true"))
            elif lower in _KW_OPS:
                tokens.append(Token("OP", lower))
            else:
                tokens.append(Token("IDENT", raw))
    return tokens


# AST node types
@dataclass
class BinOp:
    op: str
    left: Any
    right: Any


@dataclass
class NotOp:
    operand: Any


@dataclass
class ExistsOp:
    field: str


@dataclass
class CompareOp:
    field: str
    op: str
    value: Any


class _ConditionParser:
    def __init__(self, tokens: list[Token], lists: dict[str, list[Any]]) -> None:
        self.tokens = tokens
        self.lists = lists
        self.idx = 0

    def _peek(self) -> Token | None:
        return self.tokens[self.idx] if self.idx < len(self.tokens) else None

    def _consume(self, expected_kind: str | None = None, expected_val: str | None = None) -> Token:
        tok = self._peek()
        if tok is None:
            raise FalcoCompileError("Unexpected end of Falco condition")
        if expected_kind and tok.kind != expected_kind:
            raise FalcoCompileError(f"Expected {expected_kind}, got {tok.kind} ({tok.value!r})")
        if expected_val is not None and tok.value != expected_val:
            raise FalcoCompileError(f"Expected {expected_val!r}, got {tok.value!r}")
        self.idx += 1
        return tok

    def parse(self) -> Any:
        node = self._parse_or()
        if self._peek() is not None:
            raise FalcoCompileError(f"Unexpected trailing token {self._peek()!r}")
        return node

    def _parse_or(self) -> Any:
        node = self._parse_and()
        while (tok := self._peek()) and tok.kind == "OP" and tok.value == "or":
            self._consume()
            node = BinOp("or", node, self._parse_and())
        return node

    def _parse_and(self) -> Any:
        node = self._parse_not()
        while (tok := self._peek()) and tok.kind == "OP" and tok.value == "and":
            self._consume()
            node = BinOp("and", node, self._parse_not())
        return node

    def _parse_not(self) -> Any:
        tok = self._peek()
        if tok and tok.kind == "OP" and tok.value == "not":
            self._consume()
            return NotOp(self._parse_not())
        return self._parse_atom()

    def _expand_list_items(self, raw_items: list[Any]) -> list[Any]:
        expanded: list[Any] = []
        for item in raw_items:
            if isinstance(item, str) and item in self.lists:
                expanded.extend(self._expand_list_items(self.lists[item]))
            else:
                expanded.append(item)
        return expanded

    def _parse_atom(self) -> Any:
        tok = self._peek()
        if tok is None:
            raise FalcoCompileError("Unexpected end of condition inside expression")
        if tok.kind == "LPAREN":
            self._consume("LPAREN")
            expr = self._parse_or()
            self._consume("RPAREN")
            return expr

        field_tok = self._consume("IDENT")
        op_tok = self._consume("OP")
        op = op_tok.value

        if op == "exists":
            return ExistsOp(field_tok.value)

        if op == "in":
            self._consume("LPAREN")
            items: list[Any] = []
            while True:
                item_tok = self._peek()
                if item_tok is None:
                    raise FalcoCompileError("Unterminated 'in (...)' list")
                if item_tok.kind == "RPAREN":
                    break
                tok_val = self._consume()
                items.append(tok_val.value)
                if (nxt := self._peek()) and nxt.kind == "COMMA":
                    self._consume("COMMA")
            self._consume("RPAREN")
            return CompareOp(field_tok.value, "in", self._expand_list_items(items))

        val_tok = self._consume()
        if val_tok.kind not in {"STRING", "NUMBER", "BOOL", "IDENT"}:
            raise FalcoCompileError(f"Invalid comparison RHS value {val_tok!r}")
        return CompareOp(field_tok.value, op, val_tok.value)


def _eval_ast(node: Any, event: SyscallEvent) -> bool:
    if isinstance(node, BinOp):
        if node.op == "and":
            return _eval_ast(node.left, event) and _eval_ast(node.right, event)
        return _eval_ast(node.left, event) or _eval_ast(node.right, event)
    if isinstance(node, NotOp):
        return not _eval_ast(node.operand, event)
    if isinstance(node, ExistsOp):
        val = event.falco_field(node.field)
        return val is not None and val != ""
    if isinstance(node, CompareOp):
        val = event.falco_field(node.field)
        op = node.op
        rhs = node.value
        if op == "in":
            if val is None:
                return False
            str_val = str(val)
            return any(str_val == str(item) for item in rhs)
        if op in {"=", "=="}:
            if val is None:
                return False
            if isinstance(rhs, bool):
                return bool(val) is rhs
            return str(val) == str(rhs)
        if op == "!=":
            if val is None:
                return False
            if isinstance(rhs, bool):
                return bool(val) is not rhs
            return str(val) != str(rhs)
        if op == "contains":
            return val is not None and str(rhs) in str(val)
        if op == "icontains":
            return val is not None and str(rhs).lower() in str(val).lower()
        if op == "startswith":
            return val is not None and str(val).startswith(str(rhs))
        if op == "endswith":
            return val is not None and str(val).endswith(str(rhs))
        if op in {"<", "<=", ">", ">="}:
            if val is None:
                return False
            try:
                num_l = float(val)
                num_r = float(rhs)
            except (TypeError, ValueError):
                return False
            if op == "<":
                return num_l < num_r
            if op == "<=":
                return num_l <= num_r
            if op == ">":
                return num_l > num_r
            return num_l >= num_r
    raise FalcoCompileError(f"Unsupported AST node {node!r}")


def _expand_macros(
    condition: str, macros: dict[str, str], stack: tuple[str, ...] = ()
) -> str:
    """Recursively expand Falco macro identifiers outside string literals."""
    if not macros:
        return condition

    tokens = tokenize_condition(condition)
    out_parts: list[str] = []
    for tok in tokens:
        if tok.kind == "IDENT" and tok.value in macros:
            name = tok.value
            if name in stack:
                raise FalcoCompileError(f"Cyclic macro reference detected: {' -> '.join((*stack, name))}")
            expanded_macro = _expand_macros(macros[name], macros, (*stack, name))
            out_parts.append(f"({expanded_macro})")
        elif tok.kind == "STRING":
            escaped = str(tok.value).replace('"', '\\"')
            out_parts.append(f'"{escaped}"')
        elif tok.kind == "BOOL":
            out_parts.append("true" if tok.value else "false")
        else:
            out_parts.append(str(tok.value))
    return " ".join(out_parts)


@dataclass
class CompiledFalcoRule:
    """Compiled rule with executable AST evaluator."""

    spec: FalcoRuleSpec
    ast: Any

    def matches(self, event: SyscallEvent) -> bool:
        return _eval_ast(self.ast, event)


def load_falco_rules(rules_dir: Path) -> list[CompiledFalcoRule]:
    """Load Falco YAML files, expand lists & macros, and compile condition ASTs."""
    if not rules_dir.exists():
        raise FileNotFoundError(f"Rules directory not found: {rules_dir}")

    yaml_files = sorted(
        p for p in rules_dir.rglob("*") if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
    )
    if not yaml_files:
        raise FalcoCompileError(f"No Falco YAML files found in {rules_dir}")

    lists: dict[str, list[Any]] = {}
    macros: dict[str, str] = {}
    raw_rules: list[dict[str, Any]] = []

    for yf in yaml_files:
        docs = yaml.safe_load(yf.read_text(encoding="utf-8"))
        if not isinstance(docs, list):
            raise FalcoCompileError(f"{yf}: Falco file must be a YAML list of items.")
        for entry in docs:
            if not isinstance(entry, dict):
                continue
            if "list" in entry:
                lists[str(entry["list"])] = list(entry.get("items", []))
            elif "macro" in entry:
                macros[str(entry["macro"])] = str(entry["condition"])
            elif "rule" in entry:
                raw_rules.append(entry)

    if not raw_rules:
        raise FalcoCompileError(f"No rules defined in {rules_dir}")

    compiled: list[CompiledFalcoRule] = []
    seen_ids: set[str] = set()
    for item in raw_rules:
        rule_id = str(item.get("id") or item["rule"]).strip()
        if rule_id in seen_ids:
            raise FalcoCompileError(f"Duplicate Falco rule id: {rule_id}")
        seen_ids.add(rule_id)

        raw_cond = str(item["condition"])
        expanded_cond = _expand_macros(raw_cond, macros)
        tokens = tokenize_condition(expanded_cond)
        ast = _ConditionParser(tokens, lists).parse()

        tags = [str(t) for t in item.get("tags", [])]
        techniques: list[str] = []
        for t in tags:
            m = TECHNIQUE_RE.search(t)
            if m:
                tech = m.group(1).upper()
                if tech not in techniques:
                    techniques.append(tech)

        spec = FalcoRuleSpec(
            rule_id=rule_id,
            name=str(item["rule"]),
            description=str(item.get("desc", "")),
            raw_condition=raw_cond,
            expanded_condition=expanded_cond,
            priority=str(item.get("priority", "WARNING")).upper(),
            tags=tags,
            mitre_techniques=techniques,
        )
        compiled.append(CompiledFalcoRule(spec=spec, ast=ast))
    return compiled

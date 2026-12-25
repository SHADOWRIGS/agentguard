"""Policy DSL — compile YAML policies into evaluable rule objects.

The expression evaluator is a safe recursive-descent parser.
No eval(), no exec(), no AST compilation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


@dataclass
class Rule:
    id: str
    when: str


@dataclass
class Policy:
    id: str
    version: int
    scope: str
    required_evidence: list[str] = field(default_factory=list)
    deny_if: list[Rule] = field(default_factory=list)
    allow_if: list[Rule] = field(default_factory=list)
    escalate_to: str = ""
    status: str = "ACTIVE"
    author: str = ""
    approved_by: str = ""
    signature: str = ""


# ---------------------------------------------------------------------------
# Compiler
# ---------------------------------------------------------------------------


class PolicyCompiler:
    """Compile YAML policy files into Policy objects."""

    def compile(self, yaml_path: str | Path) -> Policy:
        path = Path(yaml_path)
        with path.open() as f:
            data = yaml.safe_load(f)
        return self.compile_from_dict(data)

    def compile_from_dict(self, data: dict[str, Any]) -> Policy:
        deny_rules = [Rule(id=r["id"], when=r["when"]) for r in data.get("deny_if", [])]
        allow_rules = [Rule(id=r["id"], when=r["when"]) for r in data.get("allow_if", [])]
        return Policy(
            id=data.get("policy", "unknown"),
            version=int(data.get("version", 1)),
            scope=data.get("scope", ""),
            required_evidence=data.get("required_evidence", []),
            deny_if=deny_rules,
            allow_if=allow_rules,
            escalate_to=data.get("escalate_to", ""),
            status=data.get("status", "ACTIVE"),
            author=data.get("author", ""),
            approved_by=data.get("approved_by", ""),
            signature=data.get("signature", ""),
        )


# ---------------------------------------------------------------------------
# Safe expression evaluator — recursive descent, NO eval/exec
# ---------------------------------------------------------------------------

# Token types
_TOK_NUM = "NUM"
_TOK_STR = "STR"
_TOK_BOOL = "BOOL"
_TOK_IDENT = "IDENT"
_TOK_OP = "OP"
_TOK_LPAREN = "LPAREN"
_TOK_RPAREN = "RPAREN"
_TOK_EOF = "EOF"

# Comparison and logical operators recognised by the lexer
_OPERATORS = {"==", "!=", ">=", "<=", ">", "<", "and", "or", "not", "contains"}

# Tokeniser regex — order matters: longest match first
_TOKEN_RE = re.compile(
    r"""
    (?P<STRING>"[^"]*"|'[^']*')        # quoted string
    | (?P<NUMBER>-?\d+(?:\.\d+)?)       # integer or float
    | (?P<IDENT>[a-zA-Z_][\w.]*)        # identifier (dotted paths)
    | (?P<OP>==|!=|>=|<=|>|<)           # comparison operators
    | (?P<LPAREN>\()
    | (?P<RPAREN>\))
    | (?P<WS>\s+)                       # whitespace (skip)
    """,
    re.VERBOSE,
)


@dataclass
class _Token:
    type: str
    value: Any


def _tokenize(expr: str) -> list[_Token]:
    tokens: list[_Token] = []
    pos = 0
    while pos < len(expr):
        m = _TOKEN_RE.match(expr, pos)
        if m is None:
            raise ValueError(f"Unexpected character at position {pos}: {expr[pos:]!r}")
        pos = m.end()

        if m.group("WS"):
            continue
        if m.group("STRING"):
            raw = m.group("STRING")
            tokens.append(_Token(_TOK_STR, raw[1:-1]))
        elif m.group("NUMBER"):
            raw = m.group("NUMBER")
            tokens.append(_Token(_TOK_NUM, float(raw) if "." in raw else int(raw)))
        elif m.group("IDENT"):
            word = m.group("IDENT")
            if word in ("true", "True"):
                tokens.append(_Token(_TOK_BOOL, True))
            elif word in ("false", "False"):
                tokens.append(_Token(_TOK_BOOL, False))
            elif word in _OPERATORS:
                tokens.append(_Token(_TOK_OP, word))
            else:
                tokens.append(_Token(_TOK_IDENT, word))
        elif m.group("OP"):
            tokens.append(_Token(_TOK_OP, m.group("OP")))
        elif m.group("LPAREN"):
            tokens.append(_Token(_TOK_LPAREN, "("))
        elif m.group("RPAREN"):
            tokens.append(_Token(_TOK_RPAREN, ")"))

    tokens.append(_Token(_TOK_EOF, None))
    return tokens


class _Parser:
    """Recursive descent parser/evaluator for policy conditions.

    Grammar (informal):
        expr     → or_expr
        or_expr  → and_expr ("or" and_expr)*
        and_expr → not_expr ("and" not_expr)*
        not_expr → "not" not_expr | cmp_expr
        cmp_expr → primary (("==" | "!=" | ">=" | "<=" | ">" | "<" | "contains") primary)?
        primary  → IDENT "(" args ")" | IDENT | NUM | STR | BOOL | "(" expr ")"
    """

    def __init__(self, tokens: list[_Token], context: dict[str, Any]) -> None:
        self._tokens = tokens
        self._pos = 0
        self._ctx = context

    def _peek(self) -> _Token:
        return self._tokens[self._pos]

    def _advance(self) -> _Token:
        tok = self._tokens[self._pos]
        self._pos += 1
        return tok

    def _expect(self, ttype: str) -> _Token:
        tok = self._advance()
        if tok.type != ttype:
            raise ValueError(f"Expected {ttype}, got {tok.type}({tok.value!r})")
        return tok

    # ---- grammar rules ----

    def parse(self) -> Any:
        result = self._or_expr()
        if self._peek().type != _TOK_EOF:
            raise ValueError(f"Unexpected token after expression: {self._peek()}")
        return result

    def _or_expr(self) -> Any:
        left = self._and_expr()
        while self._peek().type == _TOK_OP and self._peek().value == "or":
            self._advance()
            right = self._and_expr()
            left = bool(left) or bool(right)
        return left

    def _and_expr(self) -> Any:
        left = self._not_expr()
        while self._peek().type == _TOK_OP and self._peek().value == "and":
            self._advance()
            right = self._not_expr()
            left = bool(left) and bool(right)
        return left

    def _not_expr(self) -> Any:
        if self._peek().type == _TOK_OP and self._peek().value == "not":
            self._advance()
            return not bool(self._not_expr())
        return self._cmp_expr()

    def _cmp_expr(self) -> Any:
        left = self._primary()
        tok = self._peek()
        if tok.type == _TOK_OP and tok.value in ("==", "!=", ">=", "<=", ">", "<", "contains"):
            op = self._advance().value
            right = self._primary()
            return self._compare(left, op, right)
        return left

    @staticmethod
    def _compare(left: Any, op: str, right: Any) -> bool:
        if op == "==":
            return left == right
        if op == "!=":
            return left != right
        if op == "contains":
            if isinstance(left, (list, tuple, set, frozenset)):
                return right in left
            if isinstance(left, str):
                return str(right) in left
            return False
        # numeric comparisons — coerce to float
        try:
            lf, rf = float(left), float(right)
        except (TypeError, ValueError):
            return False
        if op == ">=":
            return lf >= rf
        if op == "<=":
            return lf <= rf
        if op == ">":
            return lf > rf
        if op == "<":
            return lf < rf
        return False  # pragma: no cover

    def _primary(self) -> Any:
        tok = self._peek()

        # Parenthesised sub-expression
        if tok.type == _TOK_LPAREN:
            self._advance()
            val = self._or_expr()
            self._expect(_TOK_RPAREN)
            return val

        # Literals
        if tok.type in (_TOK_NUM, _TOK_STR, _TOK_BOOL):
            return self._advance().value

        # Identifier — could be a dotted path or a function call
        if tok.type == _TOK_IDENT:
            ident = self._advance().value
            assert isinstance(ident, str)

            # Function-call syntax: ident.has("x") or evidence.has("x")
            if self._peek().type == _TOK_LPAREN:
                return self._call(ident)

            # Check if this is a method call on a context path: "x.y.has"
            parts = ident.rsplit(".", 1)
            if len(parts) == 2 and parts[1] == "has" and self._peek().type == _TOK_LPAREN:
                return self._call(ident)

            return self._resolve(ident)

        raise ValueError(f"Unexpected token in primary: {tok.type}({tok.value!r})")

    def _call(self, name: str) -> Any:
        """Handle function calls: evidence.has("manager_ack"), etc."""
        self._expect(_TOK_LPAREN)

        args: list[Any] = []
        if self._peek().type != _TOK_RPAREN:
            args.append(self._or_expr())
            while self._peek().type == _TOK_OP and self._peek().value == ",":
                self._advance()
                args.append(self._or_expr())

        self._expect(_TOK_RPAREN)

        # Dispatch built-in functions
        parts = name.rsplit(".", 1)
        func_name = parts[-1] if len(parts) == 2 else name
        obj_path = parts[0] if len(parts) == 2 else ""

        if func_name == "has":
            if obj_path:
                container = self._resolve(obj_path)
            else:
                container = self._ctx
            if isinstance(container, dict):
                return args[0] in container if args else False
            if isinstance(container, (list, tuple, set, frozenset)):
                return args[0] in container if args else False
            return False

        if func_name == "len":
            target = (
                self._resolve(args[0])
                if args and isinstance(args[0], str)
                else args[0]
                if args
                else []
            )
            return len(target) if hasattr(target, "__len__") else 0

        raise ValueError(f"Unknown function: {name}")

    def _resolve(self, path: str) -> Any:
        """Resolve a dotted path against the context dict."""
        # Direct lookup first
        if path in self._ctx:
            return self._ctx[path]

        # Walk nested dicts
        parts = path.split(".")
        current: Any = self._ctx
        for part in parts:
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return None
        return current


def evaluate_condition(condition: str, context: dict[str, Any]) -> bool:
    """Evaluate a policy condition string against a context dict. Safe — no eval()."""
    tokens = _tokenize(condition)
    parser = _Parser(tokens, context)
    result = parser.parse()
    return bool(result)

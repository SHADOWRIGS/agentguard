"""Policy export and import: OPA / Rego (v1) and AWS Cedar.

Marshall X stays the decision point; the export lets a customer review, test or
run our policies in the engine they already use, and the import brings their
rules in as Marshall X policies, which then go through the normal analyzer,
dry-run and approver publish (:mod:`marshall_x.governor.policy_store`).

Input contract for both engines: the *flattened* evidence context Marshall X
builds (``<fact>_<field>`` keys, see ``engine._build_context``) plus
``evidence_types``, the list of fact types present. :func:`export_context`
builds it from an evidence bundle.

Semantics that are kept:

* order of verdicts: missing evidence → DENY → STEER → CONFIRM → ALLOW →
  the policy default;
* a deny / steer / confirm rule reads a missing field as ``False`` (``0`` when
  it is compared with a number), as the Governor does;
* an allow rule never matches on a missing field (strict, fail closed).

In Cedar there are only ``permit`` and ``forbid``: allow rules become permits,
deny, steer and confirm rules become forbids (with ``@marshall_x("deny|steer|
confirm")``), so Cedar says Allow exactly when Marshall X would say ALLOW.
Cedar has no floating-point numbers: a policy with a non-integer constant is
exported fail-closed (its permits never match, its forbids always do) and the
export says so.
"""

from __future__ import annotations

import ast
import json
import re
from typing import Any

from marshall_x.governor.dsl import Policy, PolicyRule

KINDS = ("deny_if", "steer_if", "confirm_if", "allow_if")
_SHORT = {"deny_if": "deny", "steer_if": "steer", "confirm_if": "confirm", "allow_if": "allow"}


class InteropError(ValueError):
    pass


def export_context(bundle) -> dict[str, Any]:
    from marshall_x.governor.engine import _build_context

    ctx = {k: v for k, v in _build_context(bundle).items() if not isinstance(v, dict)}
    ctx["evidence_types"] = sorted({f.type for f in bundle.facts})
    return ctx


def _const(node: ast.AST) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name) and node.id in ("True", "False", "None"):
        return {"True": True, "False": False, "None": None}[node.id]
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [_const(e) for e in node.elts]
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub) and isinstance(node.operand, ast.Constant):
        return -node.operand.value
    raise InteropError("not a constant")


def _is_const(node: ast.AST) -> bool:
    try:
        _const(node)
        return True
    except InteropError:
        return False


def _default_for(other: ast.AST | None) -> Any:
    """What a missing field reads as next to ``other`` (Python's False == 0)."""
    if other is not None and _is_const(other):
        c = _const(other)
        if isinstance(c, (int, float)) and not isinstance(c, bool):
            return 0
    return False


_CMP = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">="}


# --- Rego -----------------------------------------------------------------------

class _Rego:
    def __init__(self, prefix: str) -> None:
        self.prefix, self.n, self.helpers = prefix, 0, []

    def _ref(self, node: ast.AST, strict: bool, other: ast.AST | None) -> str:
        if isinstance(node, ast.Name) and node.id not in ("True", "False", "None"):
            if strict:
                return f"input[{json.dumps(node.id)}]"
            return f"object.get(input, {json.dumps(node.id)}, {json.dumps(_default_for(other))})"
        if _is_const(node):
            return json.dumps(_const(node))
        raise InteropError(f"unsupported operand: {ast.dump(node)[:60]}")

    def _helper(self, bodies: list[list[str]]) -> str:
        self.n += 1
        name = f"_{self.prefix}_h{self.n}"
        for b in bodies:
            self.helpers.append(f"{name} if {{\n\t" + "\n\t".join(b) + "\n}")
        return name

    def cond(self, node: ast.AST, strict: bool) -> list[str]:
        """Body lines (AND) for ``node``."""
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
            return [line for v in node.values for line in self.cond(v, strict)]
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            return [self._helper([self.cond(v, strict) for v in node.values])]
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            guards = []
            if strict:
                # Rego's `not` is true on an undefined field; the Governor's
                # allow rules never match on a missing one. Require presence.
                names = sorted({n.id for n in ast.walk(node.operand) if isinstance(n, ast.Name)
                                and n.id not in ("True", "False", "None")})
                guards = [f"{json.dumps(n)} in object.keys(input)" for n in names]
            return guards + ["not " + self._helper([self.cond(node.operand, strict)])]
        if isinstance(node, ast.Compare):
            lines, left = [], node.left
            for op, right in zip(node.ops, node.comparators):
                if isinstance(op, (ast.In, ast.NotIn)):
                    item = self._ref(left, strict, None)
                    coll = json.dumps(_const(right))
                    lines.append(f"{item} in {coll}" if isinstance(op, ast.In)
                                 else f"not {item} in {coll}")
                else:
                    sym = _CMP.get(type(op))
                    if sym is None:
                        raise InteropError("unsupported comparison")
                    if strict and sym in ("<", "<=", ">", ">="):
                        # allow rules are type-strict, as in the Governor
                        for side in (left, right):
                            if isinstance(side, ast.Name) and side.id not in ("True", "False", "None"):
                                lines.append(f"is_number({self._ref(side, strict, None)})")
                    lines.append(f"{self._ref(left, strict, right)} {sym} {self._ref(right, strict, left)}")
                left = right
            return lines
        if isinstance(node, ast.Name):
            return [f"_truthy({self._ref(node, strict, None)})"]
        if _is_const(node):
            return ["true"] if _const(node) else ["false"]
        raise InteropError(f"unsupported expression: {type(node).__name__}")


def to_rego(policy: Policy) -> str:
    pkg = re.sub(r"[^a-z0-9_]", "_", policy.policy_id.lower())
    out = [f"# Generated by Marshall X from {policy.policy_id} v{policy.version}. Edit in Marshall X.",
           f"package marshall_x.policies.{pkg}", "", "import rego.v1", "",
           f"intents := {json.dumps(policy.intents)}",
           f"required_evidence := {json.dumps(policy.required_evidence)}", "",
           "missing_evidence contains t if {", "\tsome t in required_evidence",
           "\tnot t in object.get(input, \"evidence_types\", [])", "}", ""]
    gen = _Rego(pkg)
    for kind in KINDS:
        for rule in getattr(policy, kind):
            tree = ast.parse(rule.when.strip(), mode="eval").body
            body = gen.cond(tree, strict=(kind == "allow_if"))
            if rule.description:
                out.append(f"# {rule.id}: {rule.description}")
            out.append(f"{_SHORT[kind]} contains {json.dumps(rule.id)} if {{\n\t" + "\n\t".join(body) + "\n}")
            out.append("")
    default = "DENY" if policy.default == "deny" else "ESCALATE"
    out += gen.helpers + ["",
                          "_truthy(x) if {", "\tx != false", "\tx != null", "\tx != 0", "\tx != \"\"",
                          "\tx != []", "\tx != {}", "}", "",
                          "verdict := \"REQUIRE_MORE_EVIDENCE\" if count(missing_evidence) > 0",
                          "else := \"DENY\" if count(deny) > 0",
                          "else := \"STEER\" if count(steer) > 0",
                          "else := \"CONFIRM\" if {\n\tcount(allow) > 0\n\tcount(confirm) > 0\n}",
                          "else := \"ALLOW\" if count(allow) > 0",
                          f"else := {json.dumps(default)}", "",
                          "deny contains x if { some x in [] }",
                          "steer contains x if { some x in [] }",
                          "confirm contains x if { some x in [] }",
                          "allow contains x if { some x in [] }", ""]
    return "\n".join(out)


# --- Cedar ----------------------------------------------------------------------

class _Cedar:
    def __init__(self) -> None:
        self.unsupported: list[str] = []

    def _lit(self, v: Any) -> str:
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, int):
            return str(v)
        if isinstance(v, float):
            if v.is_integer():
                return str(int(v))
            self.unsupported.append(f"non-integer constant {v}")
            return "0"
        if isinstance(v, str):
            return json.dumps(v)
        if isinstance(v, list):
            return "[" + ", ".join(self._lit(x) for x in v) + "]"
        if v is None:
            self.unsupported.append("null constant")
            return "false"
        raise InteropError("unsupported constant")

    def _ref(self, node: ast.AST, strict: bool, other: ast.AST | None) -> str:
        if isinstance(node, ast.Name) and node.id not in ("True", "False", "None"):
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", node.id):
                raise InteropError("field name not usable in Cedar")
            if strict:
                return f"context.{node.id}"
            return f"(if context has {node.id} then context.{node.id} else {self._lit(_default_for(other))})"
        return self._lit(_const(node))

    def expr(self, node: ast.AST, strict: bool) -> str:
        if isinstance(node, ast.BoolOp):
            sep = " && " if isinstance(node.op, ast.And) else " || "
            return "(" + sep.join(self.expr(v, strict) for v in node.values) + ")"
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return f"!({self.expr(node.operand, strict)})"
        if isinstance(node, ast.Compare):
            parts, left = [], node.left
            for op, right in zip(node.ops, node.comparators):
                if isinstance(op, (ast.In, ast.NotIn)):
                    s = f"{self._lit(_const(right))}.contains({self._ref(left, strict, None)})"
                    parts.append(s if isinstance(op, ast.In) else f"!({s})")
                else:
                    parts.append(f"{self._ref(left, strict, right)} {_CMP[type(op)]} {self._ref(right, strict, left)}")
                left = right
            return parts[0] if len(parts) == 1 else "(" + " && ".join(parts) + ")"
        if isinstance(node, ast.Name):
            return f"({self._ref(node, strict, None)} == true)"
        if _is_const(node):
            return "true" if _const(node) else "false"
        raise InteropError(f"unsupported expression: {type(node).__name__}")


def to_cedar(policy: Policy) -> tuple[str, list[str]]:
    """(Cedar text, list of things that could not be expressed and were made fail-closed)."""
    actions = ", ".join(f'Action::{json.dumps(i)}' for i in policy.intents) or 'Action::"__none__"'
    head = f"principal, action in [{actions}], resource"
    gen = _Cedar()
    out = [f"// Generated by Marshall X from {policy.policy_id} v{policy.version}. Edit in Marshall X.",
           "// context = flattened evidence (<fact>_<field>) + evidence_types (Set<String>)."]
    for t in policy.required_evidence:
        out.append(f'@id("{policy.policy_id}:evidence:{t}")\n@marshall_x("missing_evidence")\n'
                   f"forbid ({head}) unless {{ context has evidence_types && "
                   f"context.evidence_types.contains({json.dumps(t)}) }};")
    for kind in KINDS:
        for rule in getattr(policy, kind):
            before = len(gen.unsupported)
            tree = ast.parse(rule.when.strip(), mode="eval").body
            cond = gen.expr(tree, strict=(kind == "allow_if"))
            if len(gen.unsupported) > before:
                cond = "false" if kind == "allow_if" else "true"  # fail closed
            effect = "permit" if kind == "allow_if" else "forbid"
            desc = f'\n@description({json.dumps(rule.description)})' if rule.description else ""
            out.append(f'@id("{policy.policy_id}:{rule.id}")\n@marshall_x("{_SHORT[kind]}"){desc}\n'
                       f"{effect} ({head}) when {{ {cond} }};")
    return "\n\n".join(out) + "\n", gen.unsupported


def cedar_context(ctx: dict[str, Any]) -> dict[str, Any]:
    """Context for a Cedar request: drop values Cedar cannot hold (floats that
    are not whole numbers, nulls, nested objects); a dropped field then reads
    as missing, which is the fail-closed side for every rule."""
    out: dict[str, Any] = {}
    for k, v in ctx.items():
        if isinstance(v, float):
            if v.is_integer():
                out[k] = int(v)
            continue
        if v is None or isinstance(v, dict):
            continue
        out[k] = v
    return out


# --- Import ---------------------------------------------------------------------

_TOKEN = re.compile(r"""\s*(?:(?P<num>-?\d+)|(?P<str>"(?:[^"\\]|\\.)*")|(?P<op>&&|\|\||==|!=|<=|>=|<|>|!|\(|\)|\[|\]|,|\.)|(?P<word>[A-Za-z_][A-Za-z0-9_]*))""")


def _cedar_tokens(text: str) -> list[str]:
    pos, out = 0, []
    text = text.strip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise InteropError(f"cannot read Cedar at: {text[pos:pos + 20]!r}")
        out.append(m.group(m.lastgroup))
        pos = m.end()
    return out


class _CedarParser:
    """Recursive descent for the Cedar subset Marshall X can represent."""

    def __init__(self, tokens: list[str]) -> None:
        self.t, self.i = tokens, 0

    def peek(self, k: int = 0) -> str | None:
        return self.t[self.i + k] if self.i + k < len(self.t) else None

    def take(self, want: str | None = None) -> str:
        tok = self.peek()
        if tok is None or (want is not None and tok != want):
            raise InteropError(f"expected {want!r}, got {tok!r}")
        self.i += 1
        return tok

    def parse(self) -> str:
        e = self.or_()
        if self.peek() is not None:
            raise InteropError(f"unexpected {self.peek()!r}")
        return e

    def or_(self) -> str:
        parts = [self.and_()]
        while self.peek() == "||":
            self.take()
            parts.append(self.and_())
        return parts[0] if len(parts) == 1 else "(" + " or ".join(parts) + ")"

    def and_(self) -> str:
        parts = [self.unary()]
        while self.peek() == "&&":
            self.take()
            parts.append(self.unary())
        return parts[0] if len(parts) == 1 else "(" + " and ".join(parts) + ")"

    def unary(self) -> str:
        if self.peek() == "!":
            self.take()
            return f"(not {self.unary()})"
        return self.cmp()

    def cmp(self) -> str:
        left = self.primary()
        if self.peek() in ("==", "!=", "<", "<=", ">", ">="):
            op = self.take()
            right = self.primary()
            return f"{left} {op} {right}"
        return left

    def primary(self) -> str:
        tok = self.peek()
        if tok == "(":
            self.take()
            e = self.or_()
            self.take(")")
            return f"({e})"
        if tok == "[":
            items = self.list_()
            self.take(".")
            if self.take() != "contains":
                raise InteropError("only .contains() is supported on sets")
            self.take("(")
            x = self.or_()
            self.take(")")
            return f"({x} in [{', '.join(items)}])"
        if tok == "if":
            # if context has X then context.X else D  ->  X (Marshall X reads a missing field leniently)
            self.take()
            self.take("context")
            self.take("has")
            name = self.take()
            self.take("then")
            self.take("context")
            self.take(".")
            if self.take() != name:
                raise InteropError("if-then-else must read the field it tests")
            self.take("else")
            self.primary()
            return name
        if tok == "context":
            self.take()
            if self.peek() == "has":
                self.take()
                raise InteropError("`has` outside if-then-else is not supported")
            self.take(".")
            return self.take()
        if tok in ("true", "false"):
            self.take()
            return "True" if tok == "true" else "False"
        if tok is not None and (tok.lstrip("-").isdigit() or tok.startswith('"')):
            self.take()
            return tok
        raise InteropError(f"unsupported Cedar term {tok!r}")

    def list_(self) -> list[str]:
        self.take("[")
        items = []
        while self.peek() != "]":
            items.append(self.primary())
            if self.peek() == ",":
                self.take()
        self.take("]")
        return items


_CEDAR_STMT = re.compile(
    r"(?P<ann>(?:@\w+\(\s*\"[^\"]*\"\s*\)\s*)*)(?P<eff>permit|forbid)\s*\((?P<head>[^)]*)\)\s*"
    r"(?:(?P<kw>when|unless)\s*\{(?P<cond>.*?)\})?\s*;", re.S)


def from_cedar(text: str, policy_id: str, *, escalate_to: str = "", default: str = "escalate") -> dict[str, Any]:
    """Cedar → Marshall X policy dict (YAML-ready). Raises on what it cannot represent."""
    text = re.sub(r"//[^\n]*", "", text)
    intents: list[str] = []
    rules: dict[str, list[dict[str, str]]] = {k: [] for k in KINDS}
    required: list[str] = []
    n = 0
    for m in _CEDAR_STMT.finditer(text):
        anns = dict(re.findall(r"@(\w+)\(\s*\"([^\"]*)\"\s*\)", m.group("ann")))
        for a in re.findall(r'Action::"([^"]+)"', m.group("head")):
            if a not in intents and a != "__none__":
                intents.append(a)
        role = anns.get("marshall_x")
        if role == "missing_evidence":
            ev = re.search(r'contains\("([^"]+)"\)', m.group("cond") or "")
            if ev:
                required.append(ev.group(1))
            continue
        n += 1
        cond = (m.group("cond") or "true").strip()
        expr = _CedarParser(_cedar_tokens(cond)).parse()
        if m.group("kw") == "unless":
            expr = f"not ({expr})"
        ast.parse(expr, mode="eval")  # must be a valid Marshall X expression
        rid = (anns.get("id", "").split(":")[-1] or f"R{n}")
        kind = "allow_if" if m.group("eff") == "permit" else {
            "steer": "steer_if", "confirm": "confirm_if"}.get(role or "", "deny_if")
        rules[kind].append({"id": rid, "when": expr, "description": anns.get("description", "")})
    if not any(rules.values()):
        raise InteropError("no permit or forbid statement found")
    pol: dict[str, Any] = {"policy": policy_id, "version": 1, "intents": intents,
                           "required_evidence": required, "escalate_to": escalate_to, "default": default}
    pol.update({k: v for k, v in rules.items() if v})
    Policy(**pol)  # validates the shape
    return pol


_REGO_RULE = re.compile(r"^(?P<head>deny|steer|confirm|allow|_[a-z0-9_]+_h\d+)\s*(?:contains\s+\"(?P<id>[^\"]+)\"\s+)?if\s*\{(?P<body>.*?)\n\}",
                        re.S | re.M)
_REGO_LINE = re.compile(
    r"^(?P<neg>not\s+)?(?:(?P<helper>_[a-z0-9_]+_h\d+)|(?P<truthy>_truthy\((?P<tref>.+)\))|"
    r"(?P<left>.+?)\s+(?P<op>==|!=|<=|>=|<|>|in)\s+(?P<right>.+))$")


def _rego_operand(s: str) -> str:
    s = s.strip()
    m = re.fullmatch(r'object\.get\(input,\s*"([A-Za-z0-9_]+)",\s*.+\)', s) or \
        re.fullmatch(r'input\["([A-Za-z0-9_]+)"\]', s) or re.fullmatch(r"input\.([A-Za-z0-9_]+)", s)
    if m:
        return m.group(1)
    try:
        v = json.loads(s)
    except json.JSONDecodeError:
        raise InteropError(f"unsupported Rego operand {s!r}") from None
    return repr(v) if not isinstance(v, bool) else ("True" if v else "False")


def from_rego(text: str, policy_id: str, *, escalate_to: str = "", default: str = "escalate") -> dict[str, Any]:
    """Rego (the subset Marshall X exports: deny/steer/confirm/allow ``contains "ID" if {…}``
    over ``input`` fields) → Marshall X policy dict."""
    text = re.sub(r"(?m)^\s*#[^\n]*\n", "", text)
    helpers: dict[str, list[str]] = {}
    found: list[tuple[str, str, str]] = []

    def body_expr(body: str) -> str:
        parts = []
        for raw in body.strip().splitlines():
            line = raw.strip()
            if not line or line.startswith("is_number(") or line.endswith("in object.keys(input)"):
                continue  # is_number: the type guard the exporter adds; the Governor enforces it itself
            m = _REGO_LINE.match(line)
            if not m:
                raise InteropError(f"unsupported Rego line {line!r}")
            if m.group("helper"):
                h = m.group("helper")
                if h not in helpers:
                    raise InteropError(f"unknown helper {h}")
                e = "(" + " or ".join(helpers[h]) + ")"
            elif m.group("truthy"):
                e = _rego_operand(m.group("tref"))
            else:
                e = f"{_rego_operand(m.group('left'))} {m.group('op')} {_rego_operand(m.group('right'))}"
            parts.append(f"(not {e})" if m.group("neg") else e)
        return " and ".join(parts) if parts else "True"

    matches = list(_REGO_RULE.finditer(text))
    for m in matches:  # helpers first: they may be used before they are defined
        if m.group("head").startswith("_"):
            helpers.setdefault(m.group("head"), [])
    for _ in range(len(matches) + 1):  # resolve helpers that use helpers
        changed = False
        for m in matches:
            h = m.group("head")
            if h.startswith("_"):
                try:
                    e = "(" + body_expr(m.group("body")) + ")"
                except InteropError:
                    continue
                if e not in helpers[h]:
                    helpers[h].append(e)
                    changed = True
        if not changed:
            break
    for m in matches:
        if not m.group("head").startswith("_") and m.group("id"):
            found.append((m.group("head"), m.group("id"), body_expr(m.group("body"))))
    if not found:
        raise InteropError("no deny/steer/confirm/allow rule found")
    rules: dict[str, dict[str, list[str]]] = {k: {} for k in KINDS}
    for head, rid, e in found:
        rules[head + "_if"].setdefault(rid, []).append(e)
    pol: dict[str, Any] = {"policy": policy_id, "version": 1, "escalate_to": escalate_to, "default": default}
    m = re.search(r"^intents\s*:=\s*(\[.*\])", text, re.M)
    pol["intents"] = json.loads(m.group(1)) if m else []
    m = re.search(r"^required_evidence\s*:=\s*(\[.*\])", text, re.M)
    pol["required_evidence"] = json.loads(m.group(1)) if m else []
    for kind, by_id in rules.items():
        if by_id:
            pol[kind] = [{"id": rid, "when": " or ".join(f"({e})" for e in es) if len(es) > 1 else es[0]}
                         for rid, es in by_id.items()]
            for r in pol[kind]:
                ast.parse(r["when"], mode="eval")
    Policy(**pol)
    return pol


def policy_from_dict(d: dict[str, Any]) -> Policy:
    return Policy(**{**d, **{k: [PolicyRule(**r) for r in d.get(k, [])] for k in KINDS}})

"""Version-aware structured argument grammars for branching directive syntax."""

from __future__ import annotations

from pathlib import Path
from typing import Any, get_args

from .metadata_contract import ArgumentGrammarNode, ArgumentValueKind
from .schema import HaproxySchema

NODE_TYPES = {
    "sequence",
    "choice",
    "optional",
    "repeat",
    "literal",
    "value",
    "unordered",
    "condition",
}
VALUE_KINDS = set(get_args(ArgumentValueKind))
MAX_DEPTH = 24
MAX_NODES = 256

SEND_OPTIONS = ("meth", "uri", "uri-lf", "ver", "hdr", "body", "body-lf", "comment")
EXPECT_MODIFIERS = (
    "min-recv",
    "comment",
    "ok-status",
    "error-status",
    "tout-status",
    "on-success",
    "on-error",
    "status-code",
)
EXPECT_MATCHERS = ("status", "rstatus", "string", "rstring", "string-lf", "hdr", "fhdr")
OK_STATUS = ("L7OK", "L7OKC", "L6OK", "L4OK")
ERROR_STATUS = ("L7OKC", "L7RSP", "L7STS", "L6RSP", "L4CON")
TOUT_STATUS = ("L7TOUT", "L6TOUT", "L4TOUT")
HDR_MATCH_METHODS = ("str", "beg", "end", "sub", "reg")


class GrammarError(ValueError):
    """Raised when a grammar node is malformed."""


def _literal(text: str) -> ArgumentGrammarNode:
    return {"type": "literal", "text": text}


def _value(name: str, value_kind: ArgumentValueKind, role: str | None = None) -> ArgumentGrammarNode:
    node: ArgumentGrammarNode = {"type": "value", "name": name, "value_kind": value_kind}
    if role:
        node["role"] = role
    return node


def _sequence(*items: ArgumentGrammarNode) -> ArgumentGrammarNode:
    return {"type": "sequence", "items": list(items)}


def _choice(*branches: ArgumentGrammarNode) -> ArgumentGrammarNode:
    return {"type": "choice", "branches": list(branches)}


def _optional(item: ArgumentGrammarNode) -> ArgumentGrammarNode:
    return {"type": "optional", "item": item}


def _repeat(item: ArgumentGrammarNode, minimum: int = 0, maximum: int | None = None) -> ArgumentGrammarNode:
    node: ArgumentGrammarNode = {"type": "repeat", "item": item, "min": minimum}
    if maximum is not None:
        node["max"] = maximum
    return node


def send_grammar() -> ArgumentGrammarNode:
    """Free-order send options. Required values are consumed even when they look like keywords."""
    return _repeat(
        _choice(
            _sequence(_literal("meth"), _value("method", "generic", "http-method")),
            _sequence(_literal("uri"), _value("uri", "generic", "uri")),
            _sequence(_literal("uri-lf"), _value("fmt", "log-format")),
            _sequence(_literal("ver"), _value("version", "generic")),
            _sequence(
                _literal("hdr"),
                _value("name", "header-name"),
                _value("fmt", "log-format"),
            ),
            _sequence(_literal("body"), _value("body", "generic")),
            _sequence(_literal("body-lf"), _value("fmt", "log-format")),
            _sequence(_literal("comment"), _value("msg", "generic")),
        )
    )


def _hdr_matcher(keyword: str) -> ArgumentGrammarNode:
    match_method = _optional(_sequence(_literal("-m"), _value("method", "generic", "hdr-match")))
    name_pattern = _choice(
        _sequence(_literal("name"), match_method, _value("name", "generic", "header-name")),
        _sequence(_literal("name-lf"), match_method, _value("name", "log-format")),
    )
    value_pattern = _optional(
        _choice(
            _sequence(_literal("value"), match_method, _value("value", "generic")),
            _sequence(_literal("value-lf"), match_method, _value("value", "log-format")),
        )
    )
    return _sequence(_literal(keyword), name_pattern, value_pattern)


def expect_grammar() -> ArgumentGrammarNode:
    """Modifiers may surround exactly one matcher. Inversion is handled by the parser."""
    matcher = _choice(
        _sequence(_literal("status"), _value("pattern", "generic", "status-list")),
        _sequence(_literal("rstatus"), _value("pattern", "regex")),
        _sequence(_literal("string"), _value("pattern", "generic")),
        _sequence(_literal("rstring"), _value("pattern", "regex")),
        _sequence(_literal("string-lf"), _value("pattern", "log-format")),
        _hdr_matcher("hdr"),
        _hdr_matcher("fhdr"),
    )
    inverted = _sequence(_optional(_literal("!")), matcher)
    modifier = _choice(
        _sequence(_literal("min-recv"), _value("count", "integer", "min-recv")),
        _sequence(_literal("comment"), _value("msg", "generic")),
        _sequence(_literal("ok-status"), _value("status", "generic", "ok-status")),
        _sequence(_literal("error-status"), _value("status", "generic", "error-status")),
        _sequence(_literal("tout-status"), _value("status", "generic", "tout-status")),
        _sequence(_literal("on-success"), _value("fmt", "log-format")),
        _sequence(_literal("on-error"), _value("fmt", "log-format")),
        _sequence(_literal("status-code"), _value("expr", "sample-expression")),
    )
    return {
        "type": "unordered",
        "items": [
            _repeat(modifier),
            inverted,
            _repeat(modifier),
        ],
    }


def _source_supports_send(text: str) -> bool:
    return "parse_tcpcheck_send_http" in text and all(f'"{option}"' in text for option in SEND_OPTIONS)


def _source_supports_expect(text: str) -> bool:
    return "parse_tcpcheck_expect" in text and all(f'"{matcher}"' in text for matcher in EXPECT_MATCHERS)


def build_argument_grammars(
    schema: HaproxySchema,
    version: str,
    haproxy_root: Path | None,
) -> dict[str, ArgumentGrammarNode] | None:
    """Attach grammars only when the directive and release parser both support them."""
    del version  # Release differences currently live in parser evidence, not the grammar shape.
    if haproxy_root is None:
        return None
    source = haproxy_root / "src" / "tcpcheck.c"
    if not source.is_file():
        return None
    text = source.read_text(encoding="utf-8", errors="replace")
    grammars: dict[str, ArgumentGrammarNode] = {}
    if "http-check send" in schema.keywords and _source_supports_send(text):
        grammars["http-check send"] = send_grammar()
    if "http-check expect" in schema.keywords and _source_supports_expect(text):
        grammars["http-check expect"] = expect_grammar()
    for key, grammar in grammars.items():
        validate_argument_grammar(grammar, f"{schema.version}:{key}")
    return grammars or None


def _fail(path: str, message: str) -> None:
    raise GrammarError(f"{path}: {message}")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_argument_grammar(
    node: Any,
    path: str,
    *,
    depth: int = 0,
    counter: list[int] | None = None,
    allow_condition: bool = True,
) -> None:
    """Reject unknown kinds, invalid field combinations and unbounded growth."""
    if counter is None:
        counter = [0]
    counter[0] += 1
    if depth > MAX_DEPTH:
        _fail(path, "grammar exceeds maximum depth")
    if counter[0] > MAX_NODES:
        _fail(path, "grammar exceeds maximum size")
    if not isinstance(node, dict):
        _fail(path, "node must be an object")
    kind = node.get("type")
    if kind not in NODE_TYPES:
        _fail(path, f"unknown node type {kind!r}")
    allowed = {
        "sequence": {"type", "items"},
        "choice": {"type", "branches"},
        "optional": {"type", "item"},
        "repeat": {"type", "item", "min", "max"},
        "literal": {"type", "text"},
        "value": {"type", "name", "value_kind", "role"},
        "unordered": {"type", "items"},
        "condition": {"type"},
    }[kind]
    extra = set(node) - allowed
    if extra:
        _fail(path, f"unexpected fields {sorted(extra)}")

    if kind == "sequence":
        items = node.get("items")
        if not isinstance(items, list) or not items:
            _fail(path, "sequence requires a non-empty items list")
        for index, child in enumerate(items):
            validate_argument_grammar(
                child, f"{path}.items[{index}]", depth=depth + 1, counter=counter, allow_condition=allow_condition
            )
            if child.get("type") == "condition" and index != len(items) - 1:
                _fail(f"{path}.items[{index}]", "condition is only valid at a terminal boundary")
        return

    if kind == "choice":
        branches = node.get("branches")
        if not isinstance(branches, list) or not branches:
            _fail(path, "choice requires a non-empty branches list")
        seen: set[str] = set()
        for index, child in enumerate(branches):
            validate_argument_grammar(
                child,
                f"{path}.branches[{index}]",
                depth=depth + 1,
                counter=counter,
                allow_condition=allow_condition,
            )
            key = _unambiguous_key(child)
            if key is not None:
                if key in seen:
                    _fail(path, f"duplicate unambiguous alternative {key!r}")
                seen.add(key)
        return

    if kind in {"optional", "repeat"}:
        item = node.get("item")
        if item is None:
            _fail(path, f"{kind} requires item")
        validate_argument_grammar(
            item, f"{path}.item", depth=depth + 1, counter=counter, allow_condition=allow_condition
        )
        if kind == "repeat":
            minimum = node.get("min", 0)
            maximum = node.get("max")
            if not _is_int(minimum) or minimum < 0:
                _fail(path, "repeat min must be a non-negative integer")
            if maximum is not None and (not _is_int(maximum) or maximum < minimum):
                _fail(path, "repeat max must be an integer >= min")
            if _nullable(item):
                _fail(path, "repeat of a possibly empty operand is not allowed")
        return

    if kind == "literal":
        text = node.get("text")
        if not isinstance(text, str) or not text:
            _fail(path, "literal requires a non-empty text")
        return

    if kind == "value":
        name = node.get("name")
        value_kind = node.get("value_kind")
        if not isinstance(name, str) or not name:
            _fail(path, "value requires a name")
        if value_kind not in VALUE_KINDS:
            _fail(path, f"unknown value_kind {value_kind!r}")
        role = node.get("role")
        if role is not None and (not isinstance(role, str) or not role):
            _fail(path, "role must be a non-empty string")
        return

    if kind == "unordered":
        items = node.get("items")
        if not isinstance(items, list) or not items:
            _fail(path, "unordered requires a non-empty items list")
        for index, child in enumerate(items):
            validate_argument_grammar(
                child, f"{path}.items[{index}]", depth=depth + 1, counter=counter, allow_condition=False
            )
        return

    if kind == "condition":
        if not allow_condition:
            _fail(path, "condition is not valid in this position")
        return


def _unambiguous_key(node: dict[str, Any]) -> str | None:
    kind = node.get("type")
    if kind == "literal":
        return f"literal:{node.get('text')}"
    if kind == "sequence":
        items = node.get("items") or []
        if items:
            return _unambiguous_key(items[0])
    return None


def _nullable(node: dict[str, Any]) -> bool:
    kind = node.get("type")
    if kind in {"optional", "condition"}:
        return True
    if kind == "repeat":
        return int(node.get("min", 0)) == 0 or _nullable(node["item"])
    if kind == "sequence":
        return all(_nullable(child) for child in node.get("items") or [])
    if kind == "choice":
        return any(_nullable(child) for child in node.get("branches") or [])
    if kind == "unordered":
        return all(_nullable(child) for child in node.get("items") or [])
    return False


def lower_argument_grammar(node: ArgumentGrammarNode) -> dict[str, Any]:
    """Lower optional and unordered nodes onto the parser's core operations."""
    kind = node["type"]
    if kind == "optional":
        return {"op": "optional", "item": lower_argument_grammar(node["item"])}
    if kind == "unordered":
        return {
            "op": "unordered",
            "items": [lower_argument_grammar(child) for child in node["items"]],
        }
    lowered: dict[str, Any] = {"op": kind}
    if "items" in node:
        lowered["items"] = [lower_argument_grammar(child) for child in node["items"]]
    if "branches" in node:
        lowered["branches"] = [lower_argument_grammar(child) for child in node["branches"]]
    if "item" in node:
        lowered["item"] = lower_argument_grammar(node["item"])
    for field in ("text", "name", "value_kind", "role", "min", "max"):
        if field in node:
            lowered[field] = node[field]
    return lowered

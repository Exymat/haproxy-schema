"""Translate documented action signatures into positional, typed arguments.

A group like [reason <str>] is optional as a whole. Inline arguments, such as
the variable in set-var(txn.x), never consume a separate configuration word.
Do not infer arity for free-form rules or branching option grammars.
"""
from __future__ import annotations

import re

from .action_parser import ActionDoc, lookup_action_doc
from .metadata_contract import ActionArguments, ArgumentSlot, ArgumentValueKind

_PREFIX = re.compile(r"^(?:(?:http-(?:request|response|after-response)|quic-initial)|tcp-(?:request|response) (?:connection|session|content))\s+")
_CONDITION = re.compile(r"\s*\[\s*\{\s*if\s*\|\s*unless\s*\}\s*<condition>\s*\]\s*$")
_WORD = re.compile(r"<[^<>]+>|\{[^{}]+\}|[a-zA-Z0-9_-]+")
_HEADERS = {"add-header", "set-header", "del-header", "replace-header", "replace-value", "early-hint"}
_TYPES: dict[str, ArgumentValueKind] = {
    "expr": "sample-expression", "sample": "sample-expression", "key": "sample-expression",
    "fmt": "log-format", "key fmt": "log-format", "value fmt": "log-format",
    "replace-fmt": "log-format", "match-regex": "regex", "var-name": "variable-name",
    "time": "duration", "timeout": "duration", "bytes": "size", "size": "size",
    "status": "integer", "int": "integer", "nice": "integer", "ttl": "integer",
    "length": "integer", "id": "integer", "table": "symbol-reference", "srv": "symbol-reference",
    "log_profile": "symbol-reference", "name": "name",
}


def _slot(action: str, word: str) -> ArgumentSlot | None:
    if word.startswith("<"):
        name = word[1:-1]
        kind = _TYPES.get(name, "generic")
        if name == "name" and action in _HEADERS:
            kind = "header-name"
        if name == "name" and action in {"cache-use", "cache-store"}:
            kind = "symbol-reference"
        slot: ArgumentSlot = {"label": word, "value_kind": kind}
        if action == "set-status" and name == "status":
            slot.update(minimum=100, maximum=999)
        return slot
    choices = [item.strip() for item in word.strip("{}").split("|")]
    if all(re.fullmatch(r"[\w-]+", item) for item in choices):
        return {"label": word, "value_kind": "enum", "enum": choices}
    if all(re.fullmatch(r"<[\w-]+>", item) for item in choices):
        # A literal OR an expression occupies one word. It cannot be checked
        # as just an integer or duration.
        return {"label": word, "value_kind": "generic"}
    return None


def _words(action: str, text: str) -> list[ArgumentSlot] | None:
    if _WORD.sub("", text).strip():
        return None
    slots = []
    for word in _WORD.findall(text):
        slot = _slot(action, word)
        if slot is None:
            return None
        slots.append(slot)
    return slots


def action_arguments(action: str, signature: str) -> ActionArguments | None:
    signature = _CONDITION.sub("", _PREFIX.sub("", " ".join(signature.split())))
    signature = re.sub(r"\s*\[\s*EXPERIMENTAL\s*\]$", "", signature.removesuffix(" (deprecated)"))
    # These signatures are shorthand for a nested grammar, or vary by ruleset.
    if action in {"redirect", "normalize-uri", "use-service", "capture", "deny", "return", "tarpit"}:
        return None
    match = re.fullmatch(r"([\w.-]+)(?:\(([^()]+)\))?(?: (.*))?", signature)
    if not match or match[1] != action:
        return None
    tail = match[3] or ""
    required, _, options = tail.partition("[")
    slots = _words(action, required)
    if slots is None:
        return None
    minimum = len(slots)
    if "[" in tail:
        for option in options.split("["):
            if not option.strip().endswith("]"):
                return None
            group = _words(action, option.strip()[:-1])
            if not group or len(group) > 2 or "enum" not in group[0]:
                return None
            if len(group) == 2:
                group[0]["requires_value"] = True
            for slot in group:
                slot["optional"] = True
            slots.extend(group)
    result: ActionArguments = {
        "signature": signature, "slots": slots, "min_args": minimum, "max_args": len(slots),
        "supports_condition": True,
    }
    if match[2]:
        kind: ArgumentValueKind = "generic"
        if match[2].startswith("<var"):
            kind = "variable-name"
        elif match[2] in {"<map-name>", "<file-name>"}:
            kind = "path"
        result["parenthesized"] = {"label": match[2], "value_kind": kind}
    return result


def build_action_arguments(
    docs: dict[str, ActionDoc], groups: dict[str, list[str]],
) -> dict[str, ActionArguments]:
    models = {}
    for name in sorted({name for names in groups.values() for name in names}):
        doc = lookup_action_doc(docs, name)
        if doc and (model := action_arguments(name, doc.signature)):
            models[name] = model
    return models

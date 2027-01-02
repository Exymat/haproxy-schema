"""Derive argument arity and positional enums from HAProxy keyword signatures."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import re
from typing import Protocol

from .dconv_bridge import extract_keyword_name
from .metadata_contract import ArgumentValueKind

_ENUM_RE = re.compile(r"^\{(.+)\}$")
_CONDITIONAL_TAIL = re.compile(r"^\[\s*\{\s*if\s*\|\s*unless\s*\}", re.I)
_VARIADIC_CATCHALLS = frozenset(
    {
        "param*",
        "params*",
        "arg*",
        "args*",
        "param...",
        "params...",
        "arg...",
        "args...",
    }
)
@dataclass
class ArgSlot:
    optional: bool = False
    variadic: bool = False
    enum: list[str] = field(default_factory=list)
    value_kind: ArgumentValueKind = "generic"
    comma_list: bool = False


@dataclass
class ArgumentModel:
    min_args: int = 0
    max_args: int | None = None
    slots: list[ArgSlot] = field(default_factory=list)

    def to_json_dict(self) -> dict:
        return asdict(self)


class _ValueDocLike(Protocol):
    name: str


class _ArgumentParamLike(Protocol):
    parameter: str
    values: list[_ValueDocLike]


class _KeywordLike(Protocol):
    signatures: list[str]
    arguments: list[_ArgumentParamLike]
    argument_model: object | None


def _find_matching(text: str, start: int, open_char: str, close_char: str) -> int:
    depth = 0
    for idx in range(start, len(text)):
        ch = text[idx]
        if ch == open_char:
            depth += 1
        elif ch == close_char:
            depth -= 1
            if depth == 0:
                return idx
    return -1


def _tokenize_signature_parts(signature: str) -> list[str]:
    out: list[str] = []
    current: list[str] = []
    stack: list[str] = []
    closing = {"<": ">", "[": "]", "{": "}", "(": ")"}
    for ch in signature.strip():
        if ch.isspace() and not stack:
            if current:
                out.append("".join(current))
                current = []
            continue
        current.append(ch)
        if ch in closing:
            stack.append(closing[ch])
            continue
        if stack and ch == stack[-1]:
            stack.pop()
    if current:
        out.append("".join(current))
    return out


def _split_top_level(text: str, delimiter: str) -> list[str]:
    out: list[str] = []
    current: list[str] = []
    stack: list[str] = []
    closing = {"<": ">", "[": "]", "{": "}", "(": ")"}
    for ch in text:
        if ch == delimiter and not stack:
            piece = "".join(current).strip()
            if piece:
                out.append(piece)
            current = []
            continue
        current.append(ch)
        if ch in closing:
            stack.append(closing[ch])
            continue
        if stack and ch == stack[-1]:
            stack.pop()
    piece = "".join(current).strip()
    if piece:
        out.append(piece)
    return out


def _explode_token(token: str) -> list[str]:
    out: list[str] = []
    idx = 0
    while idx < len(token):
        ch = token[idx]
        if ch.isspace():
            idx += 1
            continue
        if ch in "<[{(":
            close = { "<": ">", "[": "]", "{": "}", "(": ")" }[ch]
            end = _find_matching(token, idx, ch, close)
            if end < 0:
                out.append(token[idx:])
                break
            piece = token[idx : end + 1]
            idx = end + 1
            if ch == "[":
                while idx < len(token) and token[idx] in {"*", "."}:
                    if token.startswith("...", idx):
                        piece += "..."
                        idx += 3
                    elif token[idx] == "*":
                        piece += "*"
                        idx += 1
                    else:
                        idx += 1
            out.append(piece)
            continue
        start = idx
        while idx < len(token) and token[idx] not in "<[{(":
            idx += 1
        literal = token[start:idx].strip()
        if literal:
            out.append(literal)
    return out


_ENUM_LITERAL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.+-]*$")
_BIND_COMMA_SEPARATOR_RE = re.compile(r"^\[\s*,\s*\.\.\.\s*\]$")
_KEYWORD_VALUE_GROUP_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*\s+<")
_PLACEHOLDER_RE = re.compile(r"<[^>]+>")


def _has_list_separator(text: str) -> bool:
    # Commas in explanatory text (<timeout, in milliseconds>) and function
    # arguments are not lists. Keep documented forms such as <event[,...]>.
    depth = 0
    for index, ch in enumerate(text):
        if ch == "(":
            depth += 1
        elif ch == ")" and depth:
            depth -= 1
        elif ch == "," and not depth and text[index + 1:].lstrip().startswith(("<", "...", "[...")):
            return True
    return False


def _is_comma_list_part(part: str) -> bool:
    text = part.strip()
    if not text or not _has_list_separator(text):
        return False
    if _BIND_COMMA_SEPARATOR_RE.match(text) or text == ",":
        return False
    inner = text[1:-1].strip() if text.startswith("[") and text.endswith("]") else text
    return _KEYWORD_VALUE_GROUP_RE.match(inner) is None


def _comma_list_optional(part: str) -> bool:
    text = part.strip()
    if not text.startswith("["):
        return False
    end = _find_matching(text, 0, "[", "]")
    return end == len(text) - 1


def _comma_list_core(part: str) -> str:
    text = part.strip()
    if text.startswith("{"):
        end = _find_matching(text, 0, "{", "}")
        if end > 0:
            return text[1:end].strip()
    if text.startswith("[") and _comma_list_optional(text):
        end = _find_matching(text, 0, "[", "]")
        if end > 0:
            return text[1:end].strip()
    return text


def _comma_list_enums(core: str) -> tuple[list[str], bool]:
    enums: list[str] = []
    open_alt = False
    pieces = _split_top_level(core, "|") if "|" in core else [core]
    for piece in pieces:
        value = piece.strip()
        if not value:
            continue
        value = value.split(",", 1)[0].strip()
        if value.startswith("{") and value.endswith("}"):
            nested_enums, nested_open = _comma_list_enums(value[1:-1])
            enums.extend(nested_enums)
            open_alt = open_alt or nested_open
            continue
        if not _ENUM_LITERAL_RE.match(value):
            open_alt = True
            continue
        enums.append(value.lower())
    return enums, open_alt


def _comma_list_value_kind(core: str, enums: list[str], open_alt: bool) -> ArgumentValueKind:
    if enums and not open_alt:
        return "enum"
    placeholder = _PLACEHOLDER_RE.search(core)
    if placeholder and not enums:
        normalized = re.sub(r"\[,.*?\]", "", placeholder.group(0))
        return _value_kind_from_part(normalized)
    return "generic"


def _parse_comma_list_slot(part: str) -> ArgSlot:
    core = _comma_list_core(part)
    enums, open_alt = _comma_list_enums(core)
    return ArgSlot(
        optional=_comma_list_optional(part),
        variadic=False,
        enum=sorted(set(enums)),
        value_kind=_comma_list_value_kind(core, enums, open_alt),
        comma_list=True,
    )


def _parse_enum_values(part: str) -> list[str]:
    match = _ENUM_RE.match(part.strip())
    if not match:
        return []
    values: list[str] = []
    for piece in _split_top_level(match.group(1), "|"):
        value = piece.strip()
        if not value or value.startswith("<"):
            continue
        if any(ch in value for ch in "<>[]{}()"):
            continue
        values.append(value.lower())
    return values


def _brace_group_is_closed_enum(part: str) -> bool:
    """True when every alternative is a literal keyword, not a placeholder."""
    match = _ENUM_RE.match(part.strip())
    if not match:
        return False
    pieces = [piece.strip() for piece in _split_top_level(match.group(1), "|") if piece.strip()]
    if not pieces:
        return False
    return all(
        not piece.startswith("<") and not any(ch in piece for ch in "<>[]{}()")
        for piece in pieces
    )


_VALUE_TYPES: dict[str, ArgumentValueKind] = {
    **dict.fromkeys(("<timeout>", "<delay>", "<time>", "<delay in milliseconds>"), "duration"),
    **dict.fromkeys(("<number>", "<integer>", "<int>", "<count>", "<conns>"), "integer"),
    "<size>": "size", "<bytes>": "size", "<port>": "port",
    "<port_range>": "port-range", "<port-range>": "port-range",
    "<network>": "network", "<net>": "network", "<percentage>": "percentage",
    "<expr>": "sample-expression", "<sample>": "sample-expression",
    "<fmt>": "log-format", "<log-format>": "log-format", "<regex>": "regex",
    "<header-name>": "header-name", "<var-name>": "variable-name",
    "<backend>": "symbol-reference", "<frontend>": "symbol-reference",
    "<table>": "symbol-reference", "<userlist>": "symbol-reference",
}


def _value_kind_from_part(part: str) -> ArgumentValueKind:
    lower = part.lower()
    if lower == "<timeout, in milliseconds>":
        return "duration"
    if re.fullmatch(r"<0\.\.\d+, in percent>", lower):
        return "percentage"
    if part.startswith("{"):
        return "enum"
    if lower in {"<name>", "<server-name>", "<id>", "<param>", "<parameter>"}:
        return "name"
    if lower in {"<thread-group>", "<thread-set>"}:
        return "name"
    if "addr" in lower or lower in {"<address>", "<addr>"}:
        return "address"
    if "path" in lower or "file" in lower:
        return "path"
    return _VALUE_TYPES.get(lower, "generic")


def _literal_slot(part: str, *, optional: bool = False, variadic: bool = False) -> ArgSlot | None:
    cleaned = part.strip().strip(",").strip(":").strip("/")
    if not cleaned:
        return None
    if cleaned.startswith("(") and "<" in cleaned:
        return ArgSlot(optional=optional, variadic=variadic)
    if cleaned.lower() in _VARIADIC_CATCHALLS:
        return ArgSlot(optional=optional, variadic=True)
    if cleaned == "...":
        return ArgSlot(optional=optional, variadic=True)
    if (
        "|" in cleaned
        and "<" not in cleaned
        and "{" not in cleaned
        and "(" not in cleaned
        and "[" not in cleaned
    ):
        enum = [piece.strip().lower() for piece in _split_top_level(cleaned, "|") if piece.strip()]
        if len(enum) > 1:
            return ArgSlot(optional=optional, variadic=variadic, enum=enum, value_kind="enum")
    return ArgSlot(optional=optional, variadic=variadic, enum=[cleaned.lower()], value_kind="enum")


def _build_model_from_slots(slots: list[ArgSlot]) -> ArgumentModel | None:
    if not slots:
        return None
    if any(slot.variadic for slot in slots):
        required = sum(1 for slot in slots if not slot.optional and not slot.variadic)
        return ArgumentModel(min_args=required, max_args=None, slots=slots)
    required = sum(1 for slot in slots if not slot.optional)
    return ArgumentModel(min_args=required, max_args=len(slots), slots=slots)


def _argument_parts(token: str) -> list[str]:
    return [token] if _is_comma_list_part(token) else _explode_token(token)


def _parse_sequence(text: str) -> list[ArgSlot]:
    slots: list[ArgSlot] = []
    previous_part = ""
    for token in _tokenize_signature_parts(text):
        for part in _argument_parts(token):
            if _is_port_decoration(part, previous_part):
                previous_part = part
                continue
            if part == "...":
                if slots:
                    slots[-1].variadic = True
                previous_part = part
                continue
            for slot in _parse_slot(part):
                if slot is not None:
                    slots.append(slot)
            previous_part = part
    return slots


def _parse_slot(part: str) -> list[ArgSlot]:
    part = part.strip()
    if not part:
        return []
    if _CONDITIONAL_TAIL.match(part):
        return []
    if _is_comma_list_part(part):
        return [_parse_comma_list_slot(part)]

    if part.startswith("{"):
        enum = _parse_enum_values(part)
        if enum and _brace_group_is_closed_enum(part):
            return [ArgSlot(enum=enum, value_kind="enum")]
        models: list[ArgumentModel] = []
        for alternative in _split_top_level(part[1:-1].strip(), "|"):
            model = _build_model_from_slots(_parse_sequence(alternative))
            if model is not None:
                models.append(model)
        merged = merge_argument_models(models)
        return list(merged.slots) if merged is not None else [ArgSlot()]

    if part.startswith("<") and part.endswith(">"):
        inner = part[1:-1].strip()
        kind = _value_kind_from_part(part)
        if inner.endswith("...") or inner.endswith("*"):
            return [ArgSlot(variadic=True, value_kind=kind)]
        return [ArgSlot(value_kind=kind)]

    if part.startswith("["):
        variadic = False
        if part.endswith("..."):
            core = part[:-3]
            variadic = True
        elif part.endswith("*"):
            core = part[:-1]
            variadic = True
        else:
            core = part
        inner = core[1:-1].strip() if core.endswith("]") else core[1:].strip()
        if _CONDITIONAL_TAIL.match(part) or inner.startswith("{ if"):
            return []
        if inner.startswith("{"):
            enum = _parse_enum_values(inner)
            if enum and _brace_group_is_closed_enum(inner):
                return [ArgSlot(optional=True, variadic=variadic, enum=enum, value_kind="enum")]
            models: list[ArgumentModel] = []
            for alternative in _split_top_level(inner[1:-1].strip(), "|"):
                slots = _parse_sequence(alternative)
                for slot in slots:
                    slot.optional = True
                model = _build_model_from_slots(slots)
                if model is not None:
                    models.append(model)
            merged = merge_argument_models(models)
            if merged is not None:
                if variadic and merged.slots:
                    merged.slots[-1].variadic = True
                return list(merged.slots)
        if inner.lower() in _VARIADIC_CATCHALLS:
            return [ArgSlot(optional=True, variadic=True)]
        if (
            "|" in inner
            and "<" not in inner
            and "{" not in inner
            and "(" not in inner
            and not inner.startswith("[")
        ):
            enum = [piece.strip().lower() for piece in _split_top_level(inner, "|") if piece.strip()]
            if enum:
                return [ArgSlot(optional=True, variadic=variadic, enum=enum, value_kind="enum")]
        if (
            " " in inner
            and "<" not in inner
            and "{" not in inner
            and not inner.startswith("[")
        ):
            return [ArgSlot(optional=True)]
        slots: list[ArgSlot] = []
        for token in _tokenize_signature_parts(inner):
            for piece in _explode_token(token):
                child_slots = _parse_slot(piece)
                for slot in child_slots:
                    slot.optional = True
                    slots.append(slot)
        if variadic and slots:
            slots[-1].variadic = True
        if slots:
            return slots
        literal = _literal_slot(inner, optional=True, variadic=variadic)
        return [literal] if literal is not None else []

    if part in {",", "...", "(*)", "(deprecated)"} or part.startswith(","):
        return []

    literal = _literal_slot(part)
    return [literal] if literal is not None else []


def _signature_argument_parts(signature: str, keyword: str) -> list[str]:
    sig = re.sub(r"\s+\(deprecated\)$", "", signature.strip(), flags=re.I)
    if sig.lower().startswith(keyword.lower()):
        remainder = sig[len(keyword) :].strip()
        if remainder.startswith("("):
            end = _find_matching(remainder, 0, "(", ")")
            if end > 0:
                remainder = remainder[1:end] + remainder[end + 1 :]
        tokens = _tokenize_signature_parts(remainder)
    else:
        tokens = _tokenize_signature_parts(sig)
        prefix = keyword.split()
        if tokens[:len(prefix)] != prefix:
            inferred = extract_keyword_name(signature).split()
            if tokens[:len(inferred)] == inferred:
                prefix = inferred
        tokens = tokens[len(prefix):]
    return [part for token in tokens for part in _argument_parts(token)]


def _is_port_decoration(part: str, previous_part: str) -> bool:
    lower = part.strip().lower()
    prev = previous_part.strip().lower()
    if prev == ":" and lower.startswith("<port"):
        return True
    if lower.startswith("[") and "port" in lower and ":" in lower and "<" not in lower.split("port", 1)[0]:
        return True
    return False


def parse_signature_model(signature: str, keyword: str) -> ArgumentModel | None:
    # The optional qualifier and the server name occupy one configuration word.
    if keyword == "track" and signature.strip() in {
        "track [<backend>/]<server>", "track [<proxy>/]<server>", "track <backend>/<server>",
    }:
        return ArgumentModel(min_args=1, max_args=1, slots=[ArgSlot(value_kind="symbol-reference")])
    parts = _signature_argument_parts(signature, keyword)
    if not parts:
        return ArgumentModel(min_args=0, max_args=0, slots=[])

    slots = _parse_sequence(" ".join(parts))

    if not slots:
        return None
    return _build_model_from_slots(slots)


def merge_argument_models(models: list[ArgumentModel]) -> ArgumentModel | None:
    if not models:
        return None
    if len(models) == 1:
        return models[0]

    any_variadic = any(m.max_args is None for m in models)
    merged_max: int | None = None if any_variadic else max(m.max_args or 0 for m in models)
    merged_min = min(m.min_args for m in models)

    max_len = max(len(m.slots) for m in models)
    merged_slots: list[ArgSlot] = []
    for idx in range(max_len):
        optional = True
        variadic = False
        comma_list = False
        enums: set[str] = set()
        kinds: set[str] = set()
        seen = False
        missing = False
        for model in models:
            if idx >= len(model.slots):
                missing = True
                continue
            seen = True
            slot = model.slots[idx]
            optional = optional and slot.optional
            variadic = variadic or slot.variadic
            comma_list = comma_list or slot.comma_list
            enums.update(slot.enum)
            if slot.value_kind:
                kinds.add(slot.value_kind)
        if not seen:
            continue
        if missing:
            optional = True
        value_kind = "generic"
        open_kinds = {kind for kind in kinds if kind != "enum"}
        if enums and not open_kinds:
            value_kind = "enum"
        elif len(open_kinds) == 1:
            value_kind = next(iter(open_kinds))
        elif "address" in open_kinds:
            value_kind = "address"
        elif "name" in open_kinds:
            value_kind = "name"
        elif "path" in open_kinds:
            value_kind = "path"
        merged_slots.append(
            ArgSlot(
                optional=optional,
                variadic=variadic,
                enum=sorted(enums),
                value_kind=value_kind,
                comma_list=comma_list,
            )
        )

    return ArgumentModel(min_args=merged_min, max_args=merged_max, slots=merged_slots)


def build_argument_model(
    keyword: str,
    signatures: list[str],
    *,
    all_keywords: set[str] | None = None,
) -> ArgumentModel | None:
    filtered = list(signatures)
    if all_keywords and any(name != keyword and name.startswith(f"{keyword} ") for name in all_keywords):
        filtered = [sig for sig in filtered if sig.strip().lower() != keyword.lower()]

    models: list[ArgumentModel] = []
    for signature in filtered:
        model = parse_signature_model(signature, keyword)
        if model is not None:
            models.append(model)
    return merge_argument_models(models)


def _enrich_slots_from_doc_enums(
    model: ArgumentModel,
    enum_names: list[str],
    slot_index: int = 0,
    *,
    force: bool = False,
) -> None:
    if not enum_names or slot_index >= len(model.slots):
        return
    slot = model.slots[slot_index]
    if slot.enum:
        merged = sorted(set(slot.enum) | {name.lower() for name in enum_names})
        slot.enum = merged
        return
    if slot.comma_list and slot.value_kind != "enum":
        slot.enum = sorted({name.lower() for name in enum_names})
        return
    if slot.variadic:
        # Keep signature catch-alls such as [args...] open for later keyword/value pairs.
        return
    if not force and any(later.enum for later in model.slots[slot_index + 1 :]):
        # Keep explicit trailing enum slots (e.g. optional literal modifiers) untouched.
        return
    slot.enum = sorted({name.lower() for name in enum_names})
    slot.value_kind = "enum"


def _leading_param_token(parameter: str) -> str:
    stripped = parameter.strip()
    if not stripped:
        return ""
    return stripped.split()[0].lower()


def _doc_enum_names_for_param(param: _ArgumentParamLike) -> list[str]:
    parameter = getattr(param, "parameter", "").strip().lower()
    if parameter in {"", "<algorithm>", "<type>"}:
        names: list[str] = []
        for value in getattr(param, "values", []) or []:
            base = value.name.split("(", 1)[0]
            if base and "<" not in base and ">" not in base:
                names.append(base)
        return names
    key = _leading_param_token(parameter)
    if not key or key.startswith("<"):
        return []
    return [key]


def _slot_index_for_doc_param(
    model: ArgumentModel,
    parameter: str,
    argument_index: int,
    argument_count: int,
) -> int | None:
    normalized = parameter.strip().lower()
    if normalized in {"", "<algorithm>", "<type>"} and argument_index < len(model.slots):
        return argument_index
    if argument_count == 1 and len(model.slots) == 1:
        return 0
    key = _leading_param_token(normalized)
    if not key or key.startswith("<"):
        return None
    for idx, slot in enumerate(model.slots):
        if key in {name.lower() for name in slot.enum}:
            return idx
    return None


_SYSLOG_FACILITIES = (
    "kern",
    "user",
    "mail",
    "daemon",
    "auth",
    "syslog",
    "lpr",
    "news",
    "uucp",
    "cron",
    "auth2",
    "ftp",
    "ntp",
    "audit",
    "alert",
    "cron2",
    "local0",
    "local1",
    "local2",
    "local3",
    "local4",
    "local5",
    "local6",
    "local7",
)

_SYSLOG_LEVELS = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")

_REDIRECT_OPTIONS = ("drop-query", "append-slash", "ignore-empty", "set-cookie", "clear-cookie")


def _patch_log_argument_model(model: ArgumentModel) -> None:
    """Attach syslog facility/level enums to the trailing positional slots."""
    if len(model.slots) < 3:
        return
    for slot in model.slots:
        if slot.enum == ["profile"]:
            slot.optional = True
    tail_enums = (_SYSLOG_FACILITIES, _SYSLOG_LEVELS, _SYSLOG_LEVELS)
    start = len(model.slots) - len(tail_enums)
    for offset, enum_values in enumerate(tail_enums):
        slot = model.slots[start + offset]
        slot.enum = list(enum_values)
        slot.value_kind = "enum"


def _patch_redirect_argument_model(model: ArgumentModel) -> None:
    """Allow redirect option keywords and their arguments before the condition."""
    if not model.slots:
        return
    prefix_slot = model.slots[0]
    model.slots = [
        prefix_slot,
        ArgSlot(optional=True, enum=["code"], value_kind="enum"),
        ArgSlot(optional=True, value_kind="generic"),
        ArgSlot(optional=True, variadic=True, value_kind="generic"),
    ]
    model.min_args = 1
    model.max_args = None


def _patch_source_argument_model(model: ArgumentModel) -> None:
    """Collapse usesrc value alternatives into one trailing slot (address or keyword)."""
    for idx, slot in enumerate(model.slots):
        if "usesrc" not in slot.enum:
            continue
        if idx + 2 >= len(model.slots):
            return
        enum_slot = model.slots[idx + 1]
        tail_slot = model.slots[idx + 2]
        if not enum_slot.enum or tail_slot.enum:
            return
        model.slots[idx + 1] = ArgSlot(
            optional=True,
            enum=list(enum_slot.enum),
            value_kind="address" if tail_slot.value_kind in {"address", "generic"} else tail_slot.value_kind,
        )
        del model.slots[idx + 2]
        if isinstance(model.max_args, int):
            model.max_args = len(model.slots)
        return


def _patch_balance_url_param_argument_model(model: ArgumentModel) -> None:
    """Allow legacy ignored <max_wait> tokens after check_post (see backend.c)."""
    if len(model.slots) < 2:
        return
    model.slots.append(ArgSlot(optional=True, variadic=True, value_kind="generic"))
    model.max_args = None


def _patch_argument_model(keyword: str, model: ArgumentModel) -> None:
    lower = keyword.lower()
    if lower == "filter-config" and model.slots:
        # The class-specific parameter list occupies the rest of the line.
        model.slots[-1].variadic = True
        model.max_args = None
    elif lower == "filter-sequence" and model.slots:
        # An ordering expression (including the parenthesized target) is one word.
        model.slots = [model.slots[0], ArgSlot(value_kind="generic", optional=False, variadic=True)]
        model.min_args = 2
        model.max_args = None
    elif lower == "log":
        _patch_log_argument_model(model)
    elif lower == "balance url_param":
        _patch_balance_url_param_argument_model(model)
    elif lower.startswith("redirect "):
        _patch_redirect_argument_model(model)
    elif lower == "source":
        _patch_source_argument_model(model)


def _attach_argument_model_to_target(
    keyword: str,
    target: _KeywordLike,
    *,
    all_keywords: set[str],
) -> None:
    from .schema import ArgumentModel as SchemaArgumentModel

    signatures = getattr(target, "signatures", None) or []
    model = build_argument_model(keyword, signatures, all_keywords=all_keywords)
    if model is None:
        return
    _patch_argument_model(keyword, model)
    arguments = getattr(target, "arguments", None) or []
    for idx, param in enumerate(arguments):
        parameter = getattr(param, "parameter", "").strip().lower()
        doc_enums = _doc_enum_names_for_param(param)
        if not doc_enums:
            continue
        target_idx = _slot_index_for_doc_param(model, parameter, idx, len(arguments))
        if target_idx is not None:
            _enrich_slots_from_doc_enums(
                model,
                doc_enums,
                target_idx,
                force=parameter == "<type>",
            )
    target.argument_model = SchemaArgumentModel(
        min_args=model.min_args,
        max_args=model.max_args,
        slots=[
            {
                "optional": slot.optional,
                "variadic": slot.variadic,
                "enum": list(slot.enum),
                "value_kind": slot.value_kind,
                **({"comma_list": True} if slot.comma_list else {}),
            }
            for slot in model.slots
        ],
    )


def _preferred_keyword_variant(keyword: _KeywordLike) -> _KeywordLike | None:
    variants = getattr(keyword, "variants", None) or []
    if not variants:
        return keyword
    for chapter in ("4.2", "3.1", "3.2", "3.3"):
        for variant in variants:
            if getattr(variant, "chapter", "") == chapter:
                return variant
    return variants[0]


def attach_argument_models(keywords: dict[str, _KeywordLike]) -> None:
    """Mutate schema Keyword objects in place (expects .signatures list)."""
    names = set(keywords.keys())
    for keyword, kw in keywords.items():
        variants = getattr(kw, "variants", None) or []
        if variants:
            for variant in variants:
                _attach_argument_model_to_target(keyword, variant, all_keywords=names)
            preferred = _preferred_keyword_variant(kw)
            if preferred is not None:
                kw.argument_model = getattr(preferred, "argument_model", None)
                kw.arguments = list(getattr(preferred, "arguments", None) or [])
            continue
        _attach_argument_model_to_target(keyword, kw, all_keywords=names)

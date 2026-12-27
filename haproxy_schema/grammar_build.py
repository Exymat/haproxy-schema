"""Build a complete TextMate grammar from HaproxySchema (minimal hand-written rules)."""

from __future__ import annotations

import re
from typing import Any

from .grammar_util import (
    alt_pattern,
    canonical_pattern_words,
    collect_cache_keywords,
    collect_directive_keywords,
    is_directive_token,
    action_words,
)
from .schema import HaproxySchema, Keyword
from .tm_language_schema import TM_LANGUAGE_SCHEMA_REF, grammar_scope_name

_DIRECTIVE = "keyword.other.directive.haproxy"
_MODIFIER = "keyword.other.modifier.haproxy"
_OPTION = "keyword.other.option.haproxy"
_SECTION = "entity.name.type.section.haproxy"
# frontend/backend/listen/defaults profile and named section labels (Cursor Dark:
# entity.name.type.class → #87c3ff).
_PROXY_LABEL = "entity.name.type.class.proxy.haproxy"
# server / cookie / from target / other identifier-like names (Cursor Dark: entity.name.type → #efb080).
_PROXY = "entity.name.type.proxy.haproxy"
# ACL names (Cursor Dark: entity.other.attribute-name → #aaa0fa).
_ACL_NAME = "entity.other.attribute-name.acl.haproxy"
_STRING = "string.unquoted.haproxy"
_NUMBER = "constant.numeric.haproxy"
_STORAGE = "storage.type"
_COMMENT = "comment.line.number-sign.haproxy"
_PREPROCESSOR = "keyword.control.preprocessor.haproxy"
_CONDITION = "keyword.control.conditional.haproxy"
_LOGFORMAT = "variable.other.logformat.haproxy"
_BOOLEAN = "constant.language.boolean.haproxy"
_ACL_FLAG = "storage.modifier.acl.haproxy"
_COMPARISON = "keyword.operator.comparison.haproxy"

_TCP_PHASES = ("connection", "session", "content", "inspect-delay")

_RULE_KEYWORDS = (
    "http-request",
    "http-response",
    "http-after-response",
    "tcp-request",
    "tcp-response",
)

_HEADER_ACTIONS = ("add-header", "set-header", "del-header", "replace-header")

_EXPECT_TYPES = (
    "status",
    "binary",
    "string",
    "rstring",
    "lstring",
    "comment",
    "hdr",
    "unique-id-id",
    "unique-id-counters",
    "http-version",
    "ssl",
    "alpn",
    "npn",
    "proto",
    "method",
    "uri",
    "body",
    "header",
    "cookie",
    "var",
    "env",
    "proc",
    "sess",
    "be",
    "fe",
    "src",
    "dst",
    "bytes",
    "date",
    "rand",
    "uuid",
)

_BIND_TAIL_INCLUDES = [
    {"include": "#comments"},
    {"include": "#bind-param-pairs"},
    {"include": "#addresses"},
    {"include": "#strings"},
    {"include": "#numbers"},
]

_VALUE_OPTION_HINTS = (
    "-file",
    "-path",
    "-pass",
    "-list",
    "-addr",
    "-port",
    "-net",
    "-opts",
    "-prefer",
    "-name",
    "-tag",
    "-format",
    "-header",
    "-backend",
    "-server",
    "-conn",
    "-delay",
    "-limit",
    "-inter",
    "-key",
)

_VALUE_OPTION_EXACT = frozenset(
    {
        "crt",
        "name",
        "alpn",
        "ciphers",
        "ciphersuites",
        "curves",
        "npn",
        "proto",
        "verify",
        "verifyhost",
        "sni",
        "mss",
        "nbconn",
        "nice",
        "uid",
        "gid",
        "group",
        "interface",
        "namespace",
        "thread",
        "process",
        "shards",
        "sigalgs",
        "addr",
        "path",
        "command",
        "redir",
        "resolvers",
        "weight",
        "port",
        "mode",
        "level",
        "label",
        "id",
        "ws",
        "shard",
        "hash-key",
        "monitor",
        "description",
        "agent-port",
        "agent-inter",
        "agent-send",
        "pool-max-conn",
        "pool-low-conn",
        "pool-purge-delay",
        "pool-conn-name",
        "log-proto",
        "log-bufsize",
        "max-reuse",
        "slowstart",
        "maxqueue",
        "minconn",
        "maxconn",
        "quic-cc-algo",
        "severity-output",
        "tls-ticket-keys",
        "client-sigalgs",
        "proxy-v2-options",
        "send-proxy-v2",
        "default-crt",
        "ca-verify-file",
        "ca-sign-file",
        "ca-sign-pass",
        "crl-file",
        "crt-list",
        "crt-ignore-err",
        "ca-ignore-err",
    }
)

_REDIRECT_WORDS = (
    "code",
    "prefix",
    "drop-query",
    "set-cookie",
    "clear-cookie",
    "location",
    "scheme",
)

_BALANCE_ALGORITHMS = (
    "roundrobin",
    "leastconn",
    "first",
    "source",
    "uri",
    "url_param",
    "random",
    "static-rr",
    "hash",
)

_MODE_VALUES = ("http", "tcp", "health")


def _mode_values(schema: HaproxySchema) -> list[str]:
    runtime = schema.symbols.get("runtime_modes") if isinstance(schema.symbols, dict) else None
    if isinstance(runtime, list) and runtime:
        return [str(value) for value in runtime if value]
    return list(_MODE_VALUES)

_LOG_LEVELS = (
    "emerg",
    "alert",
    "crit",
    "err",
    "warning",
    "notice",
    "info",
    "debug",
    "local0",
    "local1",
    "local2",
    "local3",
    "local4",
    "local5",
    "local6",
    "local7",
)

_BOOLEAN_LITERALS = ("on", "off", "true", "false", "TRUE", "FALSE", "enabled", "disabled")
_COMPARISON_WORDS = ("eq", "ne", "lt", "le", "gt", "ge")


def _scope(name: str) -> dict[str, str]:
    return {"name": name}


def _captures(*scopes: str) -> dict[str, dict[str, str]]:
    return {str(i + 1): _scope(s) for i, s in enumerate(scopes)}


def _boundary_alt(words: list[str], limit: int = 5000) -> str:
    if not words:
        return "(?!)never-match"
    # Reject prefix matches before a hyphen so e.g. "cache" does not match inside
    # "cache-use" / "cache-store" (those are rule actions matched later).
    return rf"(?<![\w./:@$-])\b{alt_pattern(words, limit=limit)}(?!-)\b(?![\w./:@-])"


def _option_token(opt: str) -> str:
    if opt == "process":
        return "process(?!-)"
    return re.escape(opt)


def _options_with_values(options: list[str]) -> list[str]:
    out: list[str] = []
    for opt in options:
        if opt in _VALUE_OPTION_EXACT or any(h in opt for h in _VALUE_OPTION_HINTS):
            out.append(opt)
    return canonical_pattern_words(out)


def _statement_rule_keywords(schema: HaproxySchema) -> set[str]:
    return {rule.keyword for rule in schema.statement_rules if is_directive_token(rule.keyword)}


def _is_top_level_keyword(keyword: Keyword) -> bool:
    return bool(keyword.sections)


def _multiword_directive_prefixes(schema: HaproxySchema) -> set[str]:
    """Prefixes of documented top-level directives with a space (e.g. filter cache)."""
    prefixes: set[str] = set()
    for name, kw in schema.keywords.items():
        if not _is_top_level_keyword(kw) or " " not in name:
            continue
        prefixes.add(name.split(" ", 1)[0])
    return prefixes


def _group_multword_keywords(schema: HaproxySchema) -> dict[str, list[str]]:
    skip = _statement_rule_keywords(schema) - _multiword_directive_prefixes(schema)
    groups: dict[str, list[str]] = {}
    for name, kw in schema.keywords.items():
        if not _is_top_level_keyword(kw):
            continue
        if " " not in name:
            continue
        parts = name.split(" ", 1)
        prefix, suffix = parts
        if prefix in skip or not is_directive_token(prefix):
            continue
        if not is_directive_token(suffix.replace(" ", "-")):
            continue
        groups.setdefault(prefix, []).append(suffix)
    for prefix in groups:
        groups[prefix] = canonical_pattern_words(groups[prefix])
    return dict(sorted(groups.items()))


def _collect_check_steps(schema: HaproxySchema) -> dict[str, list[str]]:
    steps: dict[str, set[str]] = {"tcp-check": set(), "http-check": set()}
    for name, kw in schema.keywords.items():
        if not _is_top_level_keyword(kw):
            continue
        for prefix in steps:
            if name.startswith(f"{prefix} "):
                step = name[len(prefix) + 1 :]
                if step != "expect" and is_directive_token(step.replace(" ", "-")):
                    steps[prefix].add(step)
    return {k: canonical_pattern_words(v) for k, v in steps.items()}


def _collect_single_arg_directives(schema: HaproxySchema) -> list[str]:
    skip = _statement_rule_keywords(schema) | action_words(schema)
    words: list[str] = []
    for name, kw in schema.keywords.items():
        if not _is_top_level_keyword(kw) or name in skip or " " in name or not is_directive_token(name):
            continue
        model = kw.argument_model
        if model and model.min_args == 1 and (model.max_args == 1 or model.max_args is None):
            words.append(name)
    return canonical_pattern_words(words)


def _has_boolean_first_arg(keyword: Keyword) -> bool:
    if any("<on/off>" in sig for sig in keyword.signatures):
        return True
    model = keyword.argument_model
    if not model or model.min_args < 1 or not model.slots:
        return False
    slot = model.slots[0]
    if slot.get("value_kind") != "enum":
        return False
    enum_vals = {v for v in slot.get("enum") or [] if v}
    return bool(enum_vals) and enum_vals.issubset(set(_BOOLEAN_LITERALS))


def _collect_boolean_value_directives(schema: HaproxySchema) -> list[str]:
    words: list[str] = []
    for name, kw in schema.keywords.items():
        if not _is_top_level_keyword(kw) or " " in name or not is_directive_token(name):
            continue
        if _has_boolean_first_arg(kw):
            words.append(name)
    return canonical_pattern_words(words)


def _collect_enum_words(schema: HaproxySchema) -> list[str]:
    words: set[str] = set(schema.keyword_groups.get("options", []))
    words.update(_mode_values(schema))
    words.update(_BALANCE_ALGORITHMS)
    words.update(_LOG_LEVELS)
    words.update(_REDIRECT_WORDS)
    words.update(_EXPECT_TYPES)
    # Common bind/server flags referenced outside bind lines.
    for opt in schema.keyword_groups.get("bind_options", []):
        if opt in {"ssl", "check", "no-check", "no-backup", "backup"}:
            words.add(opt)
    for opt in ("accept-proxy", "send-proxy", "send-proxy-v2", "proxy-v2-options", "v4only", "v6only"):
        words.add(opt)
    return canonical_pattern_words(
        [w for w in words if is_directive_token(w) or w in {"if", "unless"}]
    )


def _collect_sample_words(schema: HaproxySchema) -> list[str]:
    words: set[str] = set()
    words.update(schema.keyword_groups.get("sample_fetches", []))
    words.update(schema.keyword_groups.get("sample_converters", []))
    out: list[str] = []
    for word in words:
        if re.fullmatch(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]+)*", word):
            out.append(word)
    return canonical_pattern_words(out)


def _build_sections(schema: HaproxySchema) -> dict[str, Any]:
    sections = sorted(schema.sections.keys())
    sec_alt = alt_pattern(sections)
    proxy_kinds = alt_pattern(["frontend", "backend", "listen"])
    named = alt_pattern(
        [s for s in sections if s not in {"global", "defaults", "frontend", "backend", "listen"}]
    )
    return {
        "patterns": [
            {
                "match": rf"(?m)^(?:\t| )*(defaults)\s+(\S+)(?:\s+(from)\s+(\S+))?",
                "captures": _captures(_SECTION, _PROXY_LABEL, _DIRECTIVE, _PROXY),
            },
            {
                "match": rf"(?m)^(?:\t| )*({proxy_kinds})\s+(\S+)(?:\s+(from)\s+(\S+))?",
                "captures": _captures(_SECTION, _PROXY_LABEL, _DIRECTIVE, _PROXY),
            },
            {
                "match": rf"(?m)^(?:\t| )*({named})\s+(\S+)",
                "captures": _captures(_SECTION, _PROXY_LABEL),
            },
            {
                "name": _SECTION,
                "match": rf"(?m)^(?:\t| )*({sec_alt})\b",
            },
        ]
    }


def _build_directives_with_values(schema: HaproxySchema) -> dict[str, Any]:
    patterns: list[dict[str, Any]] = []
    boolean_directives = _collect_boolean_value_directives(schema)
    if boolean_directives:
        patterns.append(
            {
                "match": (
                    rf"\b({alt_pattern(boolean_directives, limit=500)})"
                    rf"\s+({alt_pattern(list(_BOOLEAN_LITERALS), limit=50)})\b"
                ),
                "captures": _captures(_DIRECTIVE, _BOOLEAN),
            }
        )
    patterns.extend(
        [
        {
            "match": r"\b(bind)\s+(\S+)(?:\s+(.*))?$",
            "captures": {
                "1": _scope(_DIRECTIVE),
                "2": _scope(_STRING),
                "3": {"patterns": _BIND_TAIL_INCLUDES},
            },
        },
        {
            "match": r"\b(server)\s+(\S+)\s+(\S+)",
            "captures": _captures(_DIRECTIVE, _PROXY, _STRING),
        },
        {
            "match": r"\b(log)\s+(\S+)\s+(\S+)",
            "captures": _captures(_DIRECTIVE, _STRING, _STORAGE),
        },
        {
            "match": r"\b(acl)\s+(\S+)\s+([\w.-]+)",
            "captures": _captures(_DIRECTIVE, _ACL_NAME, "support.variable.fetch.haproxy"),
        },
        {
            "match": r"\b(cookie)\s+(\S+)",
            "captures": _captures(_DIRECTIVE, _PROXY),
        },
        {
            "match": r"\b(lua-load(?:-per-thread|-per-worker)?)\s+(\S+)",
            "captures": _captures(_DIRECTIVE, _STRING),
        },
        {
            "match": r"\b(redirect)\s+(location|prefix|scheme)\s+(\S+)",
            "captures": _captures(_DIRECTIVE, _DIRECTIVE, _STRING),
        },
        {
            "match": r"\b(option)\s+([\w-]+)",
            "captures": _captures(_DIRECTIVE, _STORAGE),
        },
        {
            "match": rf"\b(mode)\s+({alt_pattern(_mode_values(schema))})\b",
            "captures": _captures(_DIRECTIVE, _STORAGE),
        },
        {
            "match": rf"\b(balance)\s+({alt_pattern(list(_BALANCE_ALGORITHMS))})\b",
            "captures": _captures(_DIRECTIVE, _STORAGE),
        },
        {
            "match": r"\b(maxconn)\s+(\S+)",
            "captures": _captures(_DIRECTIVE, _NUMBER),
        },
        ]
    )
    return {"patterns": patterns}


def _build_directives_multiword(schema: HaproxySchema) -> dict[str, Any]:
    patterns: list[dict[str, Any]] = [
        {
            "match": r"\b(no)\s+(option)\b",
            "captures": _captures(_MODIFIER, _DIRECTIVE),
        },
    ]
    for prefix, suffixes in _group_multword_keywords(schema).items():
        if not suffixes:
            continue
        alt = alt_pattern(suffixes, limit=200)
        patterns.append(
            {
                "match": rf"\b({re.escape(prefix)})\s+({alt})\b",
                "captures": _captures(_DIRECTIVE, _DIRECTIVE),
            }
        )
    return {"patterns": patterns}


def _build_rule_actions(schema: HaproxySchema) -> dict[str, Any]:
    patterns: list[dict[str, Any]] = []

    filters = schema.keyword_groups.get("filters", [])
    if filters:
        patterns.append(
            {
                "match": rf"^[ \t]*\b(filter)\s+({alt_pattern(filters, limit=200)})\b",
                "captures": _captures(_DIRECTIVE, _DIRECTIVE),
            }
        )
    phase_alt = alt_pattern(list(_TCP_PHASES))

    for group_key, rule_kw in (
        ("http_request_actions", "http-request"),
        ("http_response_actions", "http-response"),
        ("http_after_response_actions", "http-after-response"),
    ):
        actions = schema.keyword_groups.get(group_key, [])
        if not actions:
            continue
        act_alt = alt_pattern(actions, limit=500)
        patterns.append(
            {
                "match": rf"^[ \t]*\b({re.escape(rule_kw)})\s+({act_alt})\b",
                "captures": _captures(_DIRECTIVE, _DIRECTIVE),
            }
        )

    quic_actions = schema.keyword_groups.get("quic_initial_actions", [])
    if quic_actions:
        act_alt = alt_pattern(quic_actions, limit=200)
        patterns.append(
            {
                "match": rf"^[ \t]*\b(quic-initial)\s+({act_alt})\b",
                "captures": _captures(_DIRECTIVE, _DIRECTIVE),
            }
        )

    for group_key, rule_kw in (
        ("tcp_request_actions", "tcp-request"),
        ("tcp_response_actions", "tcp-response"),
    ):
        actions = schema.keyword_groups.get(group_key, [])
        if not actions:
            continue
        act_alt = alt_pattern(actions, limit=200)
        patterns.append(
            {
                "match": rf"^[ \t]*\b({re.escape(rule_kw)})\s+({phase_alt})\s+({act_alt})\b",
                "captures": _captures(_DIRECTIVE, _DIRECTIVE, _DIRECTIVE),
            }
        )
        patterns.append(
            {
                "match": rf"^[ \t]*\b({re.escape(rule_kw)})\s+({phase_alt})\b",
                "captures": _captures(_DIRECTIVE, _DIRECTIVE),
            }
        )

    return {"patterns": patterns}


def _build_check_actions(schema: HaproxySchema) -> dict[str, Any]:
    patterns: list[dict[str, Any]] = []
    steps = _collect_check_steps(schema)
    expect_alt = alt_pattern(list(_EXPECT_TYPES))

    for check_kw, step_list in steps.items():
        if not step_list:
            continue
        step_alt = alt_pattern(step_list, limit=200)
        patterns.append(
            {
                "match": rf"^[ \t]*\b({re.escape(check_kw)})\s+({step_alt})\b",
                "captures": _captures(_DIRECTIVE, _DIRECTIVE),
            }
        )

    patterns.append(
        {
            "match": rf"^[ \t]*(http-check|tcp-check)\s+\b(expect)\s+(!)?\s*({expect_alt})\b",
            "captures": _captures(_DIRECTIVE, _DIRECTIVE, _MODIFIER, _DIRECTIVE),
        }
    )
    return {"patterns": patterns}


def _build_bind_param_pairs(schema: HaproxySchema) -> dict[str, Any]:
    bind_opts = schema.keyword_groups.get("bind_options", [])
    server_opts = schema.keyword_groups.get("server_options", [])
    all_opts = canonical_pattern_words(set(bind_opts) | set(server_opts))

    value_opts = _options_with_values(all_opts)
    patterns: list[dict[str, Any]] = []

    if value_opts:
        if "name" in value_opts:
            patterns.append(
                {
                    "match": r"\b(name)\s+(?!%\[|\[)(\S+)",
                    "captures": _captures(_OPTION, _STRING),
                }
            )
        generic_value_opts = [o for o in value_opts if o != "name"]
        if generic_value_opts:
            val_alt = "|".join(_option_token(o) for o in generic_value_opts)
            patterns.append(
                {
                    "match": rf"\b({val_alt})\s+(\S+)",
                    "captures": _captures(_OPTION, _STRING),
                }
            )

    proxy_flags = [o for o in all_opts if o in {"accept-proxy", "send-proxy", "send-proxy-v2", "proxy-v2-options"}]
    if proxy_flags:
        patterns.append(
            {
                "name": _OPTION,
                "match": rf"(?<=\s)(?:{'|'.join(re.escape(o) for o in proxy_flags)})\b",
            }
        )

    patterns.append(
        {
            "match": r"\b(mode)\s+(\d+)\b",
            "captures": _captures(_OPTION, _NUMBER),
        }
    )
    patterns.append(
        {
            "match": r"\b(level)\s+(admin|user|operator)\b",
            "captures": _captures(_OPTION, _STORAGE),
        }
    )

    flag_opts = [o for o in all_opts if o not in value_opts and o not in proxy_flags]
    if flag_opts:
        flag_alt = "|".join(_option_token(o) for o in flag_opts)
        patterns.append({"name": _OPTION, "match": rf"\b(?:{flag_alt})\b"})

    return {"patterns": patterns}


def _build_log_format_content(schema: HaproxySchema) -> dict[str, Any]:
    alias_names = sorted(
        {name.lstrip("%") for name in schema.logformat_aliases},
        key=len,
        reverse=True,
    )
    patterns: list[dict[str, Any]] = [
        {"include": "#sample-expressions"},
        {
            "name": _MODIFIER,
            "match": r"%(?:\([^)]*\))?\{[+\-][^}]+\}",
        },
        {
            "name": _MODIFIER,
            "match": r"%\([^)]*\)",
        },
    ]
    if alias_names:
        alias_pat = alt_pattern(alias_names, limit=200)
        patterns.append(
            {
                "name": _LOGFORMAT,
                "match": rf"%(?:{alias_pat})\b",
            }
        )
    patterns.append({"name": "constant.character.escape.haproxy", "match": r"%%"})
    return {"patterns": patterns}


def _build_log_format_prefix_patterns(schema: HaproxySchema) -> dict[str, Any]:
    prefixes = sorted(
        {
            str(slot["prefix"])
            for slot in schema.logformat_slots
            if slot.get("kind") == "prefix" and slot.get("prefix")
        },
        key=len,
        reverse=True,
    )
    if not prefixes:
        return {"patterns": []}
    prefix_pat = alt_pattern(prefixes, limit=50)
    return {
        "patterns": [
            {
                "match": rf"\b({prefix_pat})\s+(\S+)",
                "captures": {
                    "1": _scope(_OPTION),
                    "2": {
                        "name": _STRING,
                        "patterns": [{"include": "#log-format-content"}],
                    },
                },
            }
        ]
    }


def _build_log_line(schema: HaproxySchema) -> dict[str, Any]:
    fmt_directives = (
        "log-format-sd|log-format|error-log-format|unique-id-format|set-var-fmt"
    )
    return {
        "patterns": [
            {
                "match": r"\b(log)\s+(\S+)\s+(\S+)",
                "captures": _captures(_DIRECTIVE, _STRING, _STORAGE),
            },
            {
                "match": rf"\b({fmt_directives})\s+(.+)$",
                "captures": {
                    "1": _scope(_DIRECTIVE),
                    "2": {
                        "name": _STRING,
                        "patterns": [{"include": "#log-format-content"}],
                    },
                },
            },
        ]
    }


def build_repository(schema: HaproxySchema) -> dict[str, Any]:
    directives = collect_directive_keywords(schema)
    cache_words = collect_cache_keywords(schema)
    single_arg = _collect_single_arg_directives(schema)
    enums = _collect_enum_words(schema)
    single_arg_pat = (
        rf"\b({alt_pattern(single_arg, limit=1000)})\s+(\S+)"
        if single_arg
        else r"(?!)never-match"
    )

    return {
        "comments": {
            "patterns": [
                # A line whose first non-space character is # is entirely a comment.
                # Anchoring it at column 0 lets the tokenizer stop before any other rule.
                {"name": _COMMENT, "match": r"^[ \t]*#.*$"},
                {"name": _COMMENT, "match": r"(?<!\\)#.*$"},
            ]
        },
        "environment-variables": {
            "patterns": [{"name": "variable.other.environment.haproxy",
                          "match": r"\$(?:\{[A-Za-z_]\w*[^}]*\}|[A-Za-z_]\w*)"}]
        },
        "escapes": {"patterns": [{"name": "constant.character.escape.haproxy", "match": r"\\."}]},
        "preprocessor-directives": {
            "patterns": [
                {
                    "begin": r"^\s*(\.(?:if|elif))\b",
                    "beginCaptures": {"1": {"name": _PREPROCESSOR}},
                    "end": r"(?=$)",
                    "patterns": [
                        {"include": "#comments"},
                        {"include": "#strings"},
                        {"include": "#environment-variables"},
                        {"name": "support.function.builtin.haproxy",
                         "match": r"\b(?:defined|feature|streq|strneq|strstr|version_atleast|version_before|enabled)(?=\()"},
                        {"name": "keyword.operator.logical.haproxy", "match": r"&&|\|\||!"},
                        {"include": "#numbers"},
                    ],
                },
                {
                    "name": _PREPROCESSOR,
                    "match": r"^\s*\.(?:if|elif|else|endif|diag|notice|warning|alert)\b",
                }
            ]
        },
        "strings": {
            "patterns": [
                {
                    "name": "string.quoted.double.haproxy",
                    "begin": '"',
                    "end": r'("|$)',
                    "patterns": [
                        {"include": "#escapes"},
                        {"include": "#environment-variables"},
                        {"include": "#log-format-content"},
                    ],
                },
                {
                    "name": "string.quoted.single.haproxy",
                    "begin": "'",
                    "end": r"('|$)",
                    "patterns": [
                        {"include": "#log-format-content"},
                    ],
                },
            ]
        },
        "sections": _build_sections(schema),
        "cache-keywords": _line_rules({
            "patterns": [{"name": _DIRECTIVE, "match": _boundary_alt(cache_words, limit=100)}]
        }),
        "schema-directives": _line_rules({
            "patterns": [{"name": _DIRECTIVE, "match": _boundary_alt(directives, limit=5000)}]
        }),
        "directives-with-values": _line_rules(_build_directives_with_values(schema)),
        "directives-multiword": _line_rules(_build_directives_multiword(schema)),
        "rule-actions": _statement_arguments(_build_rule_actions(schema), "#rule-arguments"),
        "check-actions": _statement_arguments(_build_check_actions(schema), "#rule-arguments"),
        "log-format-content": _build_log_format_content(schema),
        "log-format-prefixes": _build_log_format_prefix_patterns(schema),
        "log-line": _line_rules(_build_log_line(schema)),
        "single-arg-directives": _line_rules({
            "patterns": [
                {
                    "match": single_arg_pat,
                    "captures": {"1": _scope(_DIRECTIVE), "2": _scope(_STRING)},
                }
            ]
        }),
        "rule-arguments": {"patterns": [
            {"include": "#comments"}, {"include": "#escapes"}, {"include": "#strings"},
            {"include": "#sample-expressions"}, {"include": "#sample-function-calls"},
            {"include": "#acl-expressions"}, {"include": "#condition-keywords"},
            {"include": "#redirect-keywords"}, {"include": "#addresses"}, {"include": "#acl-flags"},
            {"include": "#comparison-operators"}, {"include": "#numbers"},
            {"include": "#punctuation"}, {"include": "#identifiers"},
        ]},
        "server-statement": {"patterns": [{
            "begin": r"^[ \t]*(server|server-template)\s+(\S+)\s+(\S+)",
            "beginCaptures": _captures(_DIRECTIVE, _PROXY, _STRING),
            "end": r"$", "patterns": _BIND_TAIL_INCLUDES + [{"include": "#punctuation"}, {"include": "#identifiers"}],
        }]},
        "redirect-keywords": {
            "patterns": [{"name": _DIRECTIVE, "match": _boundary_alt(list(_REDIRECT_WORDS), limit=50)}]
        },
        "bind-param-pairs": _build_bind_param_pairs(schema),
        "addresses": {
            "patterns": [
                {"name": _STRING, "match": r"\*(?::[0-9]+(?:-[0-9]+)?)?"},
                {
                    "name": _STRING,
                    "match": r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[+:-]?[0-9]+(?:-[0-9]+)?)?\b",
                },
                {"name": _STRING, "match": r"\b::[\d.a-fA-F:+-]+\b"},
                {"name": _STRING, "match": r"\b[0-9a-fA-F:]*::[\d.a-fA-F:+-]+\b"},
                {"name": _STRING, "match": r":[0-9]+(?:\.[0-9]+)?(?:\.[0-9]+)?(?:\.[0-9]+)?(?:\.[0-9]+)?"},
                {"name": _STRING, "match": r"\b[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+\b"},
                {"name": _STRING, "match": r"/(?:[\w./_$-]|\$\{[^}]+\})*"},
                {"name": _STRING, "match": r"\b(?:localhost|127\.0\.0\.1|::1|0\.0\.0\.0)\b"},
            ]
        },
        "http-methods": {
            "patterns": [
                {
                    "name": _STORAGE,
                    "match": r"\b(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT|HTTP|TCP)\b",
                }
            ]
        },
        "versions": {
            "patterns": [{"name": _NUMBER, "match": r"\b\d+\.\d+(?:-\d+\.\d+)?\b"}]
        },
        "sample-fetches": {"patterns": [
            {"name": "support.variable.fetch.haproxy", "match": _boundary_alt(list(schema.sample_fetches))},
        ]},
        "sample-function-calls": {"patterns": [
            {"include": "#converters"},
            {"name": "meta.function-call.haproxy",
             "begin": rf"(?<![\w./:@$-])({alt_pattern(list(schema.sample_fetches), limit=5000)})(\()",
             "beginCaptures": {"1": _scope("support.variable.fetch.haproxy"), "2": _scope(_MODIFIER)},
             "end": r"\)|$", "patterns": [{"include": "#call-arguments"}]},
        ]},
        "converters": {"patterns": [
            {"name": "meta.function-call.converter.haproxy",
             "begin": rf"(?<=[\w)\]])(,)({alt_pattern(list(schema.sample_converters), limit=5000)})(\()",
             "beginCaptures": {"1": _scope(_MODIFIER), "2": _scope("support.function.converter.haproxy"), "3": _scope(_MODIFIER)},
             "end": r"\)|$", "patterns": [{"include": "#call-arguments"}]},
            {"match": rf"(?<=[\w)\]])(,)({alt_pattern(list(schema.sample_converters), limit=5000)})(?![\w.(])",
             "captures": {"1": _scope(_MODIFIER), "2": _scope("support.function.converter.haproxy")}},
        ]},
        "call-arguments": {"patterns": [
            {"include": "#escapes"}, {"include": "#strings"},
            {"include": "#sample-function-calls"},
            {"name": "variable.other.haproxy", "match": r"\b(?:proc|sess|txn|req|res|check)\.[\w.-]+"},
            {"include": "#numbers"}, {"include": "#punctuation"},
            {"include": "#identifiers"},
        ]},
        "numbers": {
            "patterns": [
                {"name": _NUMBER, "match": r"\b[0-9A-Fa-f]*[0-9][0-9A-Fa-f]*\b"},
                {"name": _NUMBER, "match": r"\b[0-9]+(?:\.[0-9]+)?(?:ms|s|m|h|d|k|%)?\b"},
            ]
        },
        "acl-flags": {
            "patterns": [{"name": _ACL_FLAG, "match": r"(?<!\S)--?[A-Za-z][\w-]*\b"}]
        },
        "comparison-operators": {
            "patterns": [{"name": _COMPARISON, "match": _boundary_alt(list(_COMPARISON_WORDS), limit=50)}]
        },
        "acl-expressions": {
            "patterns": [
                {
                    "name": "meta.group.expression.haproxy",
                    "begin": r"\{",
                    "beginCaptures": {"0": _scope(_MODIFIER)},
                    "end": r"(\}|$)",
                    "endCaptures": {"0": _scope(_MODIFIER)},
                    "patterns": [
                        {"include": "#strings"},
                        {"include": "#sample-function-calls"},
                        {"include": "#sample-fetches"},
                        {"include": "#acl-flags"},
                        {"include": "#comparison-operators"},
                        {"include": "#condition-keywords"},
                        {"include": "#boolean-literals"},
                        {"include": "#numbers"},
                        {"include": "#enums"},
                        {"include": "#modifiers"},
                        {"include": "#filenames"},
                        {"include": "#punctuation"},
                        {"include": "#identifiers"},
                    ],
                }
            ]
        },
        "sample-expressions": {
            "patterns": [
                {
                    "name": "meta.embedded.sample-expression.haproxy",
                    "begin": r"%\[",
                    "beginCaptures": {"0": _scope(_MODIFIER)},
                    "end": r"(\]|$)",
                    "endCaptures": {"0": _scope(_MODIFIER)},
                    "patterns": [
                        {"include": "#sample-expressions"},
                        {"include": "#strings"},
                        {"include": "#sample-function-calls"},
                        {"include": "#sample-fetches"},
                        {"include": "#acl-flags"},
                        {"include": "#comparison-operators"},
                        {"include": "#condition-keywords"},
                        {"include": "#boolean-literals"},
                        {"include": "#numbers"},
                        {"include": "#enums"},
                        {"include": "#filenames"},
                        {"include": "#punctuation"},
                        {"include": "#identifiers"},
                    ],
                },
                {
                    "name": "meta.embedded.sample-expression.haproxy",
                    "begin": r"\[",
                    "beginCaptures": {"0": _scope(_MODIFIER)},
                    "end": r"(\]|$)",
                    "endCaptures": {"0": _scope(_MODIFIER)},
                    "patterns": [
                        {"include": "#sample-expressions"},
                        {"include": "#strings"},
                        {"include": "#sample-function-calls"},
                        {"include": "#sample-fetches"},
                        {"include": "#acl-flags"},
                        {"include": "#comparison-operators"},
                        {"include": "#condition-keywords"},
                        {"include": "#boolean-literals"},
                        {"include": "#numbers"},
                        {"include": "#enums"},
                        {"include": "#filenames"},
                        {"include": "#punctuation"},
                        {"include": "#identifiers"},
                    ],
                },
            ]
        },
        "condition-keywords": {
            "patterns": [{"name": _CONDITION, "match": r"\b(?:if|unless)\b"}]
        },
        "boolean-literals": {
            "patterns": [{"name": _BOOLEAN, "match": _boundary_alt(list(_BOOLEAN_LITERALS), limit=50)}]
        },
        "enums": {"patterns": [{"name": _STORAGE, "match": _boundary_alt(enums, limit=2000)}]},
        "modifiers": {
            "patterns": [{"name": _MODIFIER, "match": r"\b(?:no|(?<!from )default|!\s*)\b"}]
        },
        "expressions": {
            "patterns": [
                {"name": "constant.character.escape.haproxy", "match": r'\\[\s"\\]'},
            ]
        },
        "filenames": {
            "patterns": [
                {
                    "name": _STRING,
                    # `[\w.-]+\.` backtracks on dotted names and delays trailing comments.
                    "match": (
                        r"(?<![\w.-])[\w-]+(?:\.[\w-]+){0,6}\."
                        r"(?:lua|pem|crt|key|cfg|txt|json|xml|html|so|bin)(?![\w.-])"
                    ),
                }
            ]
        },
        "punctuation": {
            "patterns": [{"name": _MODIFIER, "match": r"[=,:+\-!|&()\[\]{}^]"}]
        },
        "identifiers": {
            "patterns": [
                {
                    "name": "variable.other.readwrite.haproxy",
                    "match": r"\b[A-Za-z_][\w.-]*\b",
                }
            ]
        },
    }


def _walk_grammar_rules(node: Any, path: str, violations: list[str]) -> None:
    """Collect begin/end rules whose end pattern does not terminate at end-of-line."""
    if isinstance(node, dict):
        begin = node.get("begin")
        end = node.get("end")
        if isinstance(begin, str) and isinstance(end, str) and "$" not in end:
            violations.append(f"{path}: end pattern {end!r} must include $ for line isolation")
        for key, value in node.items():
            child_path = f"{path}.{key}" if path else key
            _walk_grammar_rules(value, child_path, violations)
    elif isinstance(node, list):
        for index, item in enumerate(node):
            _walk_grammar_rules(item, f"{path}[{index}]", violations)


def validate_line_isolated_grammar(grammar: dict[str, Any]) -> None:
    """HAProxy highlighting is line-oriented: no begin/end rule may carry state past EOL."""
    violations: list[str] = []
    _walk_grammar_rules(grammar, "", violations)
    if violations:
        raise ValueError("Grammar is not line-isolated:\n" + "\n".join(violations))


def _statement_arguments(group: dict[str, Any], include: str) -> dict[str, Any]:
    """Retokenize a statement's tail using only its argument vocabulary."""
    for rule in group["patterns"]:
        pattern = rule["match"]
        tail = str(re.compile(pattern).groups + 1)
        rule["match"] = pattern + r"(?:\s+(.*))?$"
        rule.setdefault("captures", {})[tail] = {"patterns": [{"include": include}]}
    return group


def _line_rules(group: dict[str, Any]) -> dict[str, Any]:
    """Build statement-head rules without changing capture numbering."""
    for rule in group["patterns"]:
        field = "match" if "match" in rule else "begin"
        pattern = rule[field]
        if "name" in rule and field == "match":
            rule["captures"] = {"1": _scope(rule.pop("name"))}
            pattern = "(" + pattern + ")"
        rule[field] = r"^[ \t]*(?:(?:no|default)\s+)?" + pattern
    return group


def build_tm_language(schema: HaproxySchema) -> dict[str, Any]:
    grammar = {
        "$schema": TM_LANGUAGE_SCHEMA_REF,
        "name": f"HAProxy {schema.version}",
        "scopeName": grammar_scope_name(schema.version),
        "patterns": [
            {"include": "#comments"},
            {"include": "#preprocessor-directives"},
            {"include": "#escapes"},
            {"include": "#strings"},
            {"include": "#sections"},
            {"include": "#sample-function-calls"},
            {"include": "#rule-actions"},
            {"include": "#check-actions"},
            {"include": "#server-statement"},
            {"include": "#directives-with-values"},
            {"include": "#directives-multiword"},
            {"include": "#cache-keywords"},
            {"include": "#schema-directives"},
            {"include": "#sample-fetches"},
            {"include": "#acl-expressions"},
            {"include": "#sample-expressions"},
            {"include": "#log-format-prefixes"},
            {"include": "#log-line"},
            {"include": "#single-arg-directives"},
            {"include": "#addresses"},
            {"include": "#http-methods"},
            {"include": "#versions"},
            {"include": "#numbers"},
            {"include": "#acl-flags"},
            {"include": "#comparison-operators"},
            {"include": "#condition-keywords"},
            {"include": "#boolean-literals"},
            {"include": "#enums"},
            {"include": "#modifiers"},
            {"include": "#expressions"},
            {"include": "#filenames"},
            {"include": "#punctuation"},
            {"include": "#identifiers"},
        ],
        "repository": build_repository(schema),
    }
    validate_line_isolated_grammar(grammar)
    return grammar

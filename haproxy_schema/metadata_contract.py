"""Authoritative metadata shapes shared with the editor's generated TypeScript contract."""

from typing import Literal, NotRequired, TypedDict

ARTIFACT_FORMAT = 3
SCHEMA_VARIANT_FIELDS = (
    "sections",
    "signatures",
    "contexts",
    "argument_model",
    "arguments",
)
LANGUAGE_VARIANT_FIELDS = (
    "sections",
    "signatures",
    "description",
    "docsUrl",
    "arguments",
    "examples",
)


class FetchReference(TypedDict):
    reference_kind: str
    argument_index: NotRequired[int]
    scope: NotRequired[str]
    proxy_capability: NotRequired[Literal["frontend", "backend"]]
    qualification: NotRequired[Literal["backend/server", "peers/table"]]


class SelfReference(TypedDict):
    reference_kind: str
    token_index: NotRequired[int]
    scope: NotRequired[str]


class UseService(TypedDict):
    action: str
    allow_prefixes: list[str]
    rule_kinds: list[str]
    service_group: str


class SkipPattern(TypedDict):
    match_tokens: list[str]


class SpecialArgumentRule(TypedDict, total=False):
    modes: list[str]
    values: list[str]
    variant_algorithms: dict[str, str]
    forbidden_first_arg_by_min_version: dict[str, list[str]]


class SchemaSymbols(TypedDict, total=False):
    acl_condition_operators: list[str]
    bind_detect_keywords: list[str]
    conventional_defaults_profile_names: list[str]
    defaults_section_name: str
    duplicate_section_kinds: list[str]
    entry_point_labels: dict[str, str]
    entry_point_sections: list[str]
    named_sections: list[str]
    proxy_sections: list[str]
    runtime_mode_context_values: list[str]
    runtime_modes: list[str]
    sample_fetch_references: dict[str, FetchReference]
    sample_converter_references: dict[str, FetchReference]
    scoped_symbol_kinds: list[str]
    section_definition_kinds: dict[str, str]
    self_reference_keywords: dict[str, SelfReference]
    symbol_kind_labels: dict[str, str]
    unused_symbol_section_block_kinds: list[str]
    unused_symbol_skipped_kinds: list[str]


class SchemaSemanticGroups(TypedDict, total=False):
    sample_checkpoints: list[str]
    acl_criterion_groups: list[str]
    acl_ref_groups: list[str]
    action_groups: list[str]
    common_language_groups: dict[str, str]
    completion_kind_to_action_group: dict[str, str]
    deprecated_action_groups: list[str]
    dynamic_action_prefixes: list[str]
    line_option_group_for_kind: dict[str, str]
    log_format_groups: dict[str, str]
    sample_expression_group_for_kind: dict[str, str]
    use_service: UseService


class Replacement(TypedDict):
    keyword: str
    preserve_arguments: bool


class Lifecycle(TypedDict, total=False):
    introduced_since: str
    first_seen: str
    deprecated: bool
    deprecated_since: str
    removed_since: str
    experimental_since: str
    stable_since: str
    required_flags: list[str]
    enterprise_only: bool
    sections: list[str]
    message: str
    replacement: Replacement


class OptionConstraint(TypedDict):
    kind: Literal[
        "requires_all", "requires_any", "conflicts_with", "mutually_exclusive"
    ]
    options: list[str]
    severity: Literal["error", "warning"]
    message: str


class OptionConstraints(TypedDict):
    inherits_from: NotRequired[str]
    rules: list[OptionConstraint]
    effective_rules: NotRequired[list[OptionConstraint]]
    value_options: NotRequired[list[str]]
    resets: NotRequired[dict[str, str]]
    inactive_values: NotRequired[dict[str, str]]


class CheckDependencies(TypedDict):
    selectors: list[str]
    forbidden_modifiers: NotRequired[list[str]]
    requires: dict[str, str]
    excluded: list[str]
    clear_pending: Literal["all", "matching"]


class SchemaValidationRules(TypedDict, total=False):
    check_dependencies: CheckDependencies
    option_constraints: dict[str, OptionConstraints]
    argument_grammars: dict[str, "ArgumentGrammarNode"]
    lifecycle: dict[str, dict[str, Lifecycle]]
    action_arguments: dict[str, ActionArguments]
    address_directives: dict[str, str]
    argument_model_skip_keywords: list[str]
    converter_min_args: dict[str, int]
    entry_point_no_bind_message: str
    fetch_min_args: dict[str, int]
    log_address_skip: list[str]
    logformat_stop_tokens: list[str]
    nested_diagnostic_keywords: list[str]
    nested_keyword_skip_patterns: list[SkipPattern]
    server_address_option_policies: dict[str, str]
    special_argument_rules: dict[str, SpecialArgumentRule]
    statement_rule_keywords: list[str]
    unused_symbol_codes: dict[str, str]
    unused_symbol_messages: dict[str, str]


ArgumentValueKind = Literal[
    "generic",
    "enum",
    "name",
    "address",
    "path",
    "duration",
    "size",
    "integer",
    "percentage",
    "port",
    "port-range",
    "network",
    "sample-expression",
    "log-format",
    "regex",
    "header-name",
    "variable-name",
    "symbol-reference",
]

ArgumentGrammarNodeType = Literal[
    "sequence", "choice", "optional", "repeat", "literal", "value", "unordered", "condition",
]


class ArgumentGrammarNode(TypedDict):
    type: ArgumentGrammarNodeType
    items: NotRequired[list["ArgumentGrammarNode"]]
    branches: NotRequired[list["ArgumentGrammarNode"]]
    item: NotRequired["ArgumentGrammarNode"]
    text: NotRequired[str]
    name: NotRequired[str]
    value_kind: NotRequired[ArgumentValueKind]
    role: NotRequired[str]
    min: NotRequired[int]
    max: NotRequired[int]

ArgumentSlot = TypedDict(
    "ArgumentSlot",
    {
        "optional": bool,
        "variadic": bool,
        "enum": list[str],
        "value_kind": ArgumentValueKind,
        "comma_list": bool,
        "element_kind": Literal["enum", "integer", "ip"],
        "exclusive_values": list[str],
        "max_ip_literals": int,
        "max_items": int,
        "ignore_empty": bool,
        "allow_trailing_comma": bool,
        "minimum": int,
        "maximum": int,
        "label": str,
        "requires_value": bool,
    },
    total=False,
)


class ActionArguments(TypedDict):
    signature: str
    supports_condition: bool
    min_args: int
    max_args: int
    slots: list[ArgumentSlot]
    parenthesized: NotRequired[ArgumentSlot]

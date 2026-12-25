from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote
import json

from .action_parser import ActionDoc, lookup_action_doc, parse_actions
from .dkall_parser import DkallParseResult, parse_dkall
from .dkall_supplement import supplement_missing_tls_options
from .doc_parser import DocParseResult, SECTIONS_MATRIX, parse_configuration
from .enterprise_overlays import enterprise_module_docs_url
from .merge import build_action_groups, unregistered_compile_time_doc_keywords
from .sample_doc_parser import is_sample_name


@dataclass
class LanguageExample:
    title: str = ""
    code: str = ""


@dataclass
class GroupItem:
    name: str
    description: str = ""
    signature: str = ""
    rulesets: list[str] = field(default_factory=list)
    docsUrl: str = ""
    examples: list[LanguageExample] = field(default_factory=list)


@dataclass
class LanguageArgumentValue:
    name: str
    description: str = ""


@dataclass
class LanguageArgumentParam:
    parameter: str
    description: str = ""
    values: list[LanguageArgumentValue] = field(default_factory=list)


@dataclass
class LanguageKeywordVariant:
    chapter: str
    sections: list[str]
    signatures: list[str]
    description: str
    docsUrl: str
    arguments: list[LanguageArgumentParam] = field(default_factory=list)
    contexts: list[str] = field(default_factory=list)
    examples: list[LanguageExample] = field(default_factory=list)


@dataclass
class LanguageKeyword:
    name: str
    sections: list[str]
    signatures: list[str]
    description: str
    docsUrl: str
    arguments: list[LanguageArgumentParam] = field(default_factory=list)
    variants: list[LanguageKeywordVariant] = field(default_factory=list)
    examples: list[LanguageExample] = field(default_factory=list)


@dataclass
class ConditionalDirective:
    name: str
    signature: str
    description: str
    docsChapter: str = "2.4"


CONDITIONAL_DIRECTIVES: list[ConditionalDirective] = [
    ConditionalDirective(
        ".if",
        ".if <condition>",
        "Start a nested conditional block. The following lines are included only when the expression is true.",
    ),
    ConditionalDirective(
        ".elif",
        ".elif <condition>",
        "Alternate branch at the same nesting level as the preceding .if or .elif.",
    ),
    ConditionalDirective(
        ".else",
        ".else",
        "Final alternate branch for the current .if block (at most one .else per .if).",
    ),
    ConditionalDirective(
        ".endif",
        ".endif",
        "Close one nesting level opened by .if.",
    ),
    ConditionalDirective(
        ".diag",
        '.diag "message"',
        "Emit a message only when HAProxy runs in diagnostic mode (-dD).",
    ),
    ConditionalDirective(
        ".notice",
        '.notice "message"',
        "Emit a message at log level NOTICE during configuration parsing.",
    ),
    ConditionalDirective(
        ".warning",
        '.warning "message"',
        "Emit a message at log level WARNING during parsing (may fail startup when zero-warning is enabled).",
    ),
    ConditionalDirective(
        ".alert",
        '.alert "message"',
        "Emit a message at log level ALERT during parsing (always causes a fatal error).",
    ),
]


@dataclass
class HaproxyLanguageData:
    version: str
    docsBaseUrl: str
    keywords: dict[str, LanguageKeyword] = field(default_factory=dict)
    groups: dict[str, list[GroupItem]] = field(default_factory=dict)
    conditionalDirectives: list[ConditionalDirective] = field(default_factory=list)

    def to_json_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_json_dict(), indent=indent, sort_keys=True)

    def write(self, path: Path) -> None:
        from .io_util import write_text_lf

        write_text_lf(path, self.to_json() + "\n")


def docs_anchor(keyword: str, chapter: str = "") -> str:
    """Build a documentation fragment id matching haproxy-dconv anchor rules.

    Configuration keywords use ``{chapter}-{keyword}`` (KeyWordParser href).
    Sample fetches/converters and non-conflicting cross-links use the bare
    ``keyword`` when no chapter is set.
    """
    anchor = f"{chapter}-{keyword}" if chapter else keyword
    return quote(anchor, safe="")


def docs_url(version: str, keyword: str, chapter: str = "", *, base: str | None = None) -> str:
    resolved = (base or f"https://docs.haproxy.org/{version}/configuration.html").rstrip("/")
    return f"{resolved}#{docs_anchor(keyword, chapter)}"


def action_docs_url(
    version: str,
    action: ActionDoc | None,
    default_name: str,
    default_chapter: str = "",
    *,
    base: str | None = None,
) -> str:
    if action is None:
        if not default_chapter:
            return ""
        return docs_url(version, default_name, default_chapter, base=base)
    keyword = action.docs_keyword or action.name or default_name
    chapter = action.chapter or default_chapter
    if not keyword or not chapter:
        return ""
    return docs_url(version, keyword, chapter, base=base)


def _acl_group_items(mapping: dict[str, str], signature_fmt: str = "") -> list[GroupItem]:
    return [
        GroupItem(
            name=name,
            description=desc,
            signature=signature_fmt.format(name=name) if signature_fmt else name,
        )
        for name, desc in sorted(mapping.items())
    ]


def _logformat_alias_description(item: object) -> str:
    field_name = getattr(item, "field_name", "") or ""
    sample_fetch = getattr(item, "sample_fetch", "") or ""
    alias_type = getattr(item, "type", "") or ""
    restrictions = getattr(item, "restrictions", "") or ""
    parts = [field_name]
    if sample_fetch:
        parts.append(f"Equivalent: {sample_fetch}")
    if alias_type:
        parts.append(f"Type: {alias_type}")
    if restrictions:
        parts.append(f"Restrictions: {restrictions}")
    return " — ".join(part for part in parts if part)


def _sample_signature(item: object) -> str:
    signature = getattr(item, "signature", "") or ""
    if getattr(item, "deprecated", False) and signature and "(deprecated)" not in signature.lower():
        return f"{signature} (deprecated)"
    return signature


def _language_examples(examples: list[Any]) -> list[LanguageExample]:
    return [
        LanguageExample(title=getattr(example, "title", "") or "", code=getattr(example, "code", "") or "")
        for example in examples
        if getattr(example, "code", "")
    ]


def build_language_data(
    version: str,
    doc: DocParseResult,
    dkall: DkallParseResult,
    actions: dict[str, ActionDoc],
    *,
    docs_base: str | None = None,
    include_doc_only_samples: bool = False,
    edition: Literal["oss", "hapee"] = "oss",
) -> HaproxyLanguageData:
    resolved_docs_base = (docs_base or f"https://docs.haproxy.org/{version}/configuration.html").rstrip("/")
    data = HaproxyLanguageData(version=version, docsBaseUrl=resolved_docs_base)

    def href(keyword: str, chapter: str = "") -> str:
        if chapter == "enterprise-module":
            module_url = enterprise_module_docs_url(keyword)
            if module_url:
                return module_url
        return docs_url(version, keyword, chapter, base=resolved_docs_base)

    def language_arguments(arguments: list[Any]) -> list[LanguageArgumentParam]:
        return [
            LanguageArgumentParam(
                parameter=param.parameter,
                description=param.description,
                values=[
                    LanguageArgumentValue(name=value.name, description=value.description)
                    for value in param.values
                ],
            )
            for param in arguments
        ]

    unavailable = set()
    if edition == "oss":
        unavailable = unregistered_compile_time_doc_keywords(
            (name for name in doc.keyword_docs if name.startswith("51degrees-")),
            dkall,
        )
    for name, kdoc in sorted(doc.keyword_docs.items()):
        if name in unavailable:
            continue
        sections = list(kdoc.sections)
        signatures = kdoc.signatures or [name]
        chapter = kdoc.chapter or (
            "4.2" if any(name in doc.matrix_keywords.get(s, set()) for s in SECTIONS_MATRIX) else "3.1"
        )
        variants = [
            LanguageKeywordVariant(
                chapter=variant.chapter,
                sections=list(variant.sections),
                signatures=list(variant.signatures) or [name],
                description=variant.description,
                docsUrl=href(name, variant.chapter),
                arguments=language_arguments(variant.arguments),
                contexts=list(variant.contexts),
                examples=_language_examples(variant.examples),
            )
            for variant in kdoc.variants
        ]
        data.keywords[name] = LanguageKeyword(
            name=name,
            sections=sections,
            signatures=signatures,
            description=kdoc.description,
            docsUrl=href(name, chapter),
            arguments=language_arguments(kdoc.arguments),
            variants=variants,
            examples=_language_examples(kdoc.examples),
        )

    def group_items(
        names: list[str],
        descriptions: dict[str, str],
        signatures: dict[str, str],
        *,
        examples: dict[str, list[LanguageExample]] | None = None,
        docs_chapter: str | None = None,
    ) -> list[GroupItem]:
        items: list[GroupItem] = []
        for name in names:
            action = lookup_action_doc(actions, name)
            module_url = enterprise_module_docs_url(name)
            doc_url = module_url or (href(name, docs_chapter or "") if docs_chapter is not None else "")
            items.append(
                GroupItem(
                    name=name,
                    description=descriptions.get(name, action.description if action else ""),
                    signature=signatures.get(name, action.signature if action else ""),
                    rulesets=list(action.rulesets) if action else [],
                    docsUrl=doc_url,
                    examples=list(examples.get(name, [])) if examples else [],
                )
            )
        return items

    def action_group_items(names: list[str]) -> list[GroupItem]:
        items: list[GroupItem] = []
        for name in names:
            action = lookup_action_doc(actions, name)
            items.append(
                GroupItem(
                    name=name,
                    description=action.description if action else "",
                    signature=action.signature if action else "",
                    rulesets=list(action.rulesets) if action else [],
                    docsUrl=(
                        enterprise_module_docs_url(name)
                        if action and action.chapter == "enterprise-module"
                        else action_docs_url(version, action, name, "4.4", base=resolved_docs_base)
                    ),
                    examples=_language_examples(action.examples) if action else [],
                )
            )
        return items

    action_groups = build_action_groups(doc, dkall)

    acl_criteria_desc: dict[str, str] = {}
    acl_criteria_sigs: dict[str, str] = {}
    for name in dkall.acl_criteria:
        fetch = doc.sample_reference.fetches.get(name)
        if fetch is None and "_" in name:
            base = name.rsplit("_", 1)[0]
            fetch = doc.sample_reference.fetches.get(base)
        if fetch is None:
            continue
        if fetch.description:
            acl_criteria_desc[name] = fetch.description
        if fetch.signature:
            acl_criteria_sigs[name] = fetch.signature if fetch.name == name else f"{name} ..."

    option_desc = {
        name: doc.description for name, doc in doc.bind_option_docs.items() if doc.description
    }
    option_sigs = {
        name: doc.signatures[0]
        for name, doc in doc.bind_option_docs.items()
        if doc.signatures
    }
    option_examples = {
        name: _language_examples(doc.examples)
        for name, doc in doc.bind_option_docs.items()
        if doc.examples
    }
    server_desc = {
        name: doc.description for name, doc in doc.server_option_docs.items() if doc.description
    }
    server_sigs = {
        name: doc.signatures[0]
        for name, doc in doc.server_option_docs.items()
        if doc.signatures
    }
    server_examples = {
        name: _language_examples(doc.examples)
        for name, doc in doc.server_option_docs.items()
        if doc.examples
    }
    sample_fetch_examples = {
        name: _language_examples(item.examples)
        for name, item in doc.sample_reference.fetches.items()
        if item.examples
    }
    sample_converter_examples = {
        name: _language_examples(item.examples)
        for name, item in doc.sample_reference.converters.items()
        if item.examples
    }

    data.groups = {
        "options": group_items(sorted(set(dkall.options) | _collect_doc_options(doc)), {}, {}),
        "bind_options": group_items(
            sorted(dkall.bind_options),
            option_desc,
            option_sigs,
            examples=option_examples,
            docs_chapter="5.1",
        ),
        "server_options": group_items(
            sorted(dkall.server_options),
            server_desc,
            server_sigs,
            examples=server_examples,
            docs_chapter="5.2",
        ),
        "http_request_actions": action_group_items(action_groups["http_request_actions"]),
        "http_response_actions": action_group_items(action_groups["http_response_actions"]),
        "http_after_response_actions": action_group_items(action_groups["http_after_response_actions"]),
        "services": group_items(sorted(dkall.services), {}, {}),
        "tcp_request_actions": action_group_items(action_groups["tcp_request_actions"]),
        "tcp_response_actions": action_group_items(action_groups["tcp_response_actions"]),
        "quic_initial_actions": action_group_items(action_groups["quic_initial_actions"]),
        "acl_criteria": group_items(
            sorted(dkall.acl_criteria),
            acl_criteria_desc,
            acl_criteria_sigs,
            docs_chapter="7.3.2",
        ),
        "sample_fetches": group_items(
            sorted(_sample_group_names(
                dkall.sample_fetches,
                doc.sample_reference.fetches,
                include_doc_only=include_doc_only_samples,
            )),
            {name: item.description for name, item in doc.sample_reference.fetches.items() if item.description},
            {name: _sample_signature(item) for name, item in doc.sample_reference.fetches.items() if item.signature},
            examples=sample_fetch_examples,
            docs_chapter="",
        ),
        "sample_converters": group_items(
            sorted(_sample_group_names(
                dkall.sample_converters,
                doc.sample_reference.converters,
                include_doc_only=include_doc_only_samples,
            )),
            {name: item.description for name, item in doc.sample_reference.converters.items() if item.description},
            {name: _sample_signature(item) for name, item in doc.sample_reference.converters.items() if item.signature},
            examples=sample_converter_examples,
            docs_chapter="",
        ),
        "filters": group_items(
            sorted(dkall.filters),
            {
                name: doc.keyword_docs[name].description
                for name in dkall.filters
                if name in doc.keyword_docs and doc.keyword_docs[name].description
            },
            {
                name: doc.keyword_docs[name].signatures[0]
                for name in dkall.filters
                if name in doc.keyword_docs and doc.keyword_docs[name].signatures
            },
        ),
        "acl_flags": _acl_group_items(doc.acl_reference.flags),
        "acl_match_methods": _acl_group_items(doc.acl_reference.match_methods, '-m {name}'),
        "acl_int_operators": _acl_group_items(doc.acl_reference.int_operators),
        "acl_string_match_methods": _acl_group_items(
            doc.acl_reference.string_match_methods, "-m {name}"
        ),
        "acl_predefined": _acl_group_items(doc.acl_reference.predefined_acls),
        "logformat_flags": _acl_group_items(doc.logformat_reference.flags),
        "logformat_aliases": [
            GroupItem(
                name=item.name,
                description=_logformat_alias_description(item),
                signature=item.name,
                docsUrl=href(item.name.lstrip("%"), "8.2.6"),
            )
            for item in sorted(
                doc.logformat_reference.aliases.values(),
                key=lambda alias: alias.name,
            )
        ],
    }

    data.conditionalDirectives = list(CONDITIONAL_DIRECTIVES)

    return data


def _sample_group_names(
    registered: set[str],
    documented: dict[str, Any],
    *,
    include_doc_only: bool,
) -> set[str]:
    """Hover names follow registered fetches and converters.

    Community builds stay on the dkall set so example tables and optional modules
    that the binary did not register cannot show up as sample hover targets.
    HAPEE builds also keep documented samples that have a real description.
    """
    names = set(registered)
    if not include_doc_only:
        return names
    for name, item in documented.items():
        if getattr(item, "description", "") and is_sample_name(name):
            names.add(name)
    return names


def _collect_doc_options(doc: DocParseResult) -> set[str]:
    options: set[str] = set()
    for keywords in doc.matrix_keywords.values():
        for keyword in keywords:
            if keyword.startswith("option "):
                options.add(keyword[len("option ") :])
    for keyword in doc.signatures:
        if keyword.startswith("option "):
            options.add(keyword[len("option ") :])
    return options


def build_from_paths(
    doc_path: Path,
    dkall_path: Path,
    version: str,
) -> HaproxyLanguageData:
    doc = parse_configuration(doc_path)
    dkall = parse_dkall(dkall_path)
    supplement_missing_tls_options(dkall, dkall_path.parent)
    actions = parse_actions(doc_path)
    return build_language_data(version, doc, dkall, actions)

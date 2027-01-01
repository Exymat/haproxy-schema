"""Version-local facts and sparse hints about unavailable HAProxy syntax."""
from __future__ import annotations

from functools import cache
from pathlib import Path
import json
import re

from .action_parser import lookup_action_doc
from .doc_parser import DocParseResult
from .metadata_contract import Lifecycle, Replacement
from .schema import HaproxySchema
from .versions import version_tuple

CATALOG = Path(__file__).with_name("lifecycle_catalog.json")
PROXY = ["defaults", "frontend", "backend", "listen"]
EXPERIMENTAL = "expose-experimental-directives"
_DEPRECATED = re.compile(r"\(deprecated\)", re.I)
_EXPERIMENTAL = re.compile(r"\[\s*experimental\s*\]", re.I)


@cache
def catalog() -> dict:
    return json.loads(CATALOG.read_bytes())


def replacement(keyword: str) -> Replacement:
    return {"keyword": keyword, "preserve_arguments": True}


def _history() -> dict[str, Lifecycle]:
    # The consolidated C table covers historical proxy removals. Hints are
    # explanatory only unless explicitly audited as token-for-token rewrites.
    history: dict[str, Lifecycle] = {
        name: {**item, "sections": PROXY} for name, item in catalog()["removed"].items()
    }
    history["block"]["replacement"] = replacement("http-request deny")
    history["bind-process"].update(deprecated_since="2.5", message="Process binding has no effect.")
    # cfgparse-global.c, cfgparse-listen.c and the legacy timeout parsers.
    history["nbproc"] = {"removed_since": "2.5", "message": "HAProxy automatically uses threads when available."}
    history["tune.chksize"] = {"removed_since": "2.5", "replacement": replacement("tune.bufsize")}
    history["dispatch"] = {"removed_since": "3.5", "sections": PROXY,
                           "message": "Configure a server with the same address."}
    for old, new in (("clitimeout", "client"), ("contimeout", "connect"), ("srvtimeout", "server")):
        history[old] = {"removed_since": "2.1", "replacement": replacement(f"timeout {new}")}
    # CHANGELOG entries for 2.5-dev5, 2.8-dev1, 3.1-dev10, 3.2-dev11,
    # 3.3 and 3.4-dev14. These are confirmed dates, unlike first_seen.
    history["tune.ssl.capture-cipherlist-size"] = {"deprecated_since": "2.5"}
    history["tune.stick-counters"] = {"introduced_since": "2.8"}
    history["force-cfg-parser-pause"] = {"introduced_since": "3.1", "experimental_since": "3.1"}
    history["acme"] = {"introduced_since": "3.2", "experimental_since": "3.2"}
    history["shm-stats-file"] = {"introduced_since": "3.3", "experimental_since": "3.3", "stable_since": "3.4"}
    return history


def _markers(signatures: list[str]) -> Lifecycle:
    info: Lifecycle = {}
    if any(_DEPRECATED.search(sig) for sig in signatures):
        info["deprecated"] = True
    if any(_EXPERIMENTAL.search(sig) for sig in signatures):
        info["required_flags"] = [EXPERIMENTAL]
    return info


def build_lifecycle(schema: HaproxySchema, doc: DocParseResult) -> dict[str, dict[str, Lifecycle]]:
    version = schema.version.removesuffix("r1")
    release = version_tuple(version)
    groups: dict[str, dict[str, Lifecycle]] = {}

    def add(group: str, name: str, info: Lifecycle) -> None:
        if info:
            groups.setdefault(group, {}).setdefault(name, {}).update(info)

    for name, item in schema.keywords.items():
        add("keywords", name, _markers(item.signatures))
    for name, item in doc.keyword_docs.items():
        add("keywords", name, _markers(item.signatures))
    for option in schema.keyword_groups.get("options", []):
        add("options", option, groups.get("keywords", {}).get("option " + option, {}))
    for name, info in _history().items():
        since = info.get("deprecated_since")
        removed = info.get("removed_since")
        if since and release >= version_tuple(since) and not (removed and release >= version_tuple(removed)):
            info["deprecated"] = True
        experimental = info.get("experimental_since")
        stable = info.get("stable_since")
        if experimental and release >= version_tuple(experimental) and not (stable and release >= version_tuple(stable)):
            info["required_flags"] = [EXPERIMENTAL]
        add("keywords", name, info)

    add("bind_options", "process", {"removed_since": "2.7", "replacement": replacement("thread")})
    for group, docs in (("bind_options", doc.bind_option_docs), ("server_options", doc.server_option_docs)):
        for name, option in docs.items():
            add(group, name, _markers(option.signatures))
    for group, names in schema.keyword_groups.items():
        if not group.endswith("_actions"):
            continue
        for name in names:
            action = lookup_action_doc(doc.action_reference, name)
            if not action:
                continue
            info = _markers([action.signature])
            if name == "normalize-uri":
                info.update(introduced_since="2.4", experimental_since="2.4", required_flags=[EXPERIMENTAL])
            if info.get("deprecated") and name in ("set-mark", "set-tos"):
                alias = name.replace("set-", "set-fc-")
                if alias in names and alias in action.description:
                    info["replacement"] = replacement(alias)
            add(group, name, info)
    for group, samples in (("sample_fetches", schema.sample_fetches), ("sample_converters", schema.sample_converters)):
        for name, sample in samples.items():
            if sample.deprecated or _DEPRECATED.search(sample.signature):
                add(group, name, {"deprecated": True})

    # First observations are hints only for missing syntax. Never infer removal
    # or reject a backport already present in the selected edition.
    for group, entries in catalog()["first_seen"].items():
        active = schema.keywords if group == "keywords" else (
            schema.sections if group == "sections" else set(schema.keyword_groups.get(group, [])))
        for name, first in entries.items():
            if release < version_tuple(first) and name not in active and name not in groups.get(group, {}):
                add(group, name, {"first_seen": first})
    for group, entries in catalog()["enterprise"].items():
        for name, versions in entries.items():
            if version in versions:
                add(group, name, {"enterprise_only": True})
    return groups

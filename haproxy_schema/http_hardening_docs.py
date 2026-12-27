"""Parse the check list of the "HTTP hardening" chapter (HAProxy 3.5 and later).

The manual documents the section grammar once, as ``<keyword> { on | off }``, then
lists the checks as bullets instead of regular keyword headings.
"""

from __future__ import annotations

import re

from .dconv_bridge import ArgumentParamDoc, ArgumentValueDoc, KeywordDoc, KeywordVariantDoc

_LIST_HEADING = "Supported http-hardening checks and descriptions:"
_CHECK_RE = re.compile(r"^  - ([a-z][a-z0-9-]*)(?:\s+\(([^)]*)\))?\s*$")


def parse_http_hardening_checks(lines: list[str], start: int, end: int, chapter: str) -> dict[str, KeywordDoc]:
    """Return one keyword doc per check listed between ``start`` and ``end``."""
    first = next((idx + 1 for idx in range(start, end) if lines[idx].strip() == _LIST_HEADING), None)
    if first is None:
        raise ValueError(f"Chapter {chapter} has no http-hardening check list")

    checks: dict[str, tuple[str, list[str]]] = {}
    body: list[str] | None = None
    for line in lines[first:end]:
        match = _CHECK_RE.match(line)
        if match:
            body = []
            checks[match.group(1)] = (match.group(2) or "", body)
        elif line.strip() and not line.startswith("        "):
            body = None
        elif body is not None:
            body.append(line.strip())

    return {name: _check_doc(name, scope, body, chapter) for name, (scope, body) in checks.items()}


def _check_doc(name: str, scope: str, body: list[str], chapter: str) -> KeywordDoc:
    description = "\n".join(body).strip()
    if scope:
        description = f"Applies to: {scope}.\n\n{description}"
    return KeywordDoc(
        name=name,
        variants=[
            KeywordVariantDoc(
                chapter=chapter,
                signatures=[f"{name} {{ on | off }}"],
                description=description,
                arguments=[
                    ArgumentParamDoc(
                        parameter="{ on | off }",
                        values=[
                            ArgumentValueDoc(name="on", description="Enable the check in this profile."),
                            ArgumentValueDoc(name="off", description="Disable the check in this profile."),
                        ],
                    )
                ],
            )
        ],
    )

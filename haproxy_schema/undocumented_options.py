"""Add proxy options that a release still accepts but no longer documents."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .dconv_bridge import KeywordDoc, KeywordVariantDoc

if TYPE_CHECKING:
    from .doc_parser import DocParseResult

_PROXY_SECTIONS = ("defaults", "frontend", "listen", "backend")

# Both only cause a deprecation warning in 2.4 and are fatal errors from 2.5.
_OPTIONS = {
    "2.4": {
        "forceclose": 'Deprecated name of "option httpclose". HAProxy 2.5 rejects it.',
        "http-tunnel": "Deprecated and ignored. HAProxy 2.5 rejects it.",
    },
}


def supplement_undocumented_options(version: str, doc: DocParseResult) -> None:
    """Register the options in ``doc`` as deprecated keywords of every proxy section."""
    for option, description in _OPTIONS.get(version.removesuffix("r1"), {}).items():
        keyword = f"option {option}"
        signature = f"{keyword} (deprecated)"
        doc.keyword_docs[keyword] = KeywordDoc(
            name=keyword,
            variants=[
                KeywordVariantDoc(
                    chapter="4.2",
                    sections=list(_PROXY_SECTIONS),
                    signatures=[signature],
                    description=description,
                )
            ],
        )
        doc.signatures[keyword] = [signature]
        doc.proxy_keywords.add(keyword)
        doc.no_prefix_keywords.add(keyword)
        for section in _PROXY_SECTIONS:
            doc.matrix_keywords.setdefault(section, set()).add(keyword)

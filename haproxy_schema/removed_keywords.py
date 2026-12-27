"""Find keywords HAProxy registers only to report that they were removed.

Since 3.5 the proxy parser registers long-gone directives such as ``reqadd`` so it
can name the replacement. ``-dKcfg`` lists them like any other keyword.
"""

from __future__ import annotations

from pathlib import Path
import re

_REMOVED_RE = re.compile(r'\{\s*CFG_\w+\s*,\s*"([^"]+)"\s*,\s*\w*_removed_kw\s*[,}]')


def extract_removed_keywords(haproxy_root: Path | None) -> frozenset[str]:
    """Return keywords whose registered parser only rejects them."""
    if haproxy_root is None:
        return frozenset()
    source_dir = haproxy_root / "src"
    if not source_dir.is_dir():
        return frozenset()
    return frozenset(
        keyword
        for source in sorted(source_dir.glob("cfgparse*.c"))
        for keyword in _REMOVED_RE.findall(source.read_text(encoding="utf-8", errors="replace"))
    )

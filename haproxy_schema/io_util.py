from __future__ import annotations

import json
from pathlib import Path


def write_text_lf(path: Path, text: str) -> None:
    """Write UTF-8 text with LF line endings regardless of platform."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def write_compact_json(path: Path, data: object, *, sort_keys: bool = True) -> None:
    """Emit UTF-8 JSON with a single trailing newline and no layout whitespace."""
    write_text_lf(path, json.dumps(data, ensure_ascii=False, sort_keys=sort_keys, separators=(",", ":")) + "\n")

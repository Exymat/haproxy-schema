"""Session caches for expensive HAProxy source parses and schema merges."""

from __future__ import annotations

import hashlib
import sys
from copy import deepcopy
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

_CACHE_STAMP = "_haproxy_schema_test_cache_key"
_PARSE_DOC_CACHE: dict[tuple[str, int, int], Any] = {}
_PARSE_DKALL_CACHE: dict[tuple[str, int, int], Any] = {}
_PARSE_HTML_CACHE: dict[tuple[Any, ...], Any] = {}
_MERGE_CACHE: dict[tuple[Any, ...], Any] = {}


def _file_key(path: Path) -> tuple[str, int, int] | None:
    try:
        resolved = path.resolve()
        stat = resolved.stat()
    except OSError:
        return None
    return (str(resolved), stat.st_mtime_ns, stat.st_size)


def _optional_path_key(path: Path | None) -> tuple[str, int, int] | str | None:
    if path is None:
        return None
    return _file_key(path) or str(path)


def _stamp(obj: Any, key: Any) -> Any:
    setattr(obj, _CACHE_STAMP, key)
    return obj


def _rebind(original: Any, replacement: Any) -> None:
    for module in list(sys.modules.values()):
        if not isinstance(module, ModuleType):
            continue
        for attr, value in list(vars(module).items()):
            if value is original:
                setattr(module, attr, replacement)


def pytest_configure(config: pytest.Config) -> None:
    from haproxy_schema import dkall_parser, doc_parser, html_doc_parser, merge

    original_parse_configuration = doc_parser.parse_configuration
    original_parse_dkall = dkall_parser.parse_dkall
    original_parse_html = html_doc_parser.parse_configuration_html
    original_merge_schema = merge.merge_schema

    def parse_configuration(path: Path) -> Any:
        key = _file_key(Path(path))
        if key is None:
            return original_parse_configuration(path)
        cached = _PARSE_DOC_CACHE.get(key)
        if cached is None:
            cached = original_parse_configuration(path)
            _PARSE_DOC_CACHE[key] = cached
        return _stamp(deepcopy(cached), ("doc", key))

    def parse_dkall(path: Path) -> Any:
        key = _file_key(Path(path))
        if key is None:
            return original_parse_dkall(path)
        cached = _PARSE_DKALL_CACHE.get(key)
        if cached is None:
            cached = original_parse_dkall(path)
            _PARSE_DKALL_CACHE[key] = cached
        return _stamp(deepcopy(cached), ("dkall", key))

    def parse_configuration_html(
        html: str,
        *,
        release: Any,
        oss_reference_doc: Path | None = None,
    ) -> Any:
        key = (
            release.version,
            hashlib.sha256(html.encode("utf-8", errors="replace")).hexdigest(),
            _optional_path_key(oss_reference_doc),
        )
        cached = _PARSE_HTML_CACHE.get(key)
        if cached is None:
            cached = original_parse_html(
                html, release=release, oss_reference_doc=oss_reference_doc
            )
            _PARSE_HTML_CACHE[key] = cached
        return deepcopy(cached)

    def merge_schema(
        version: str,
        doc: Any,
        dkall: Any,
        *,
        dkall_package_dir: Path | None = None,
        haproxy_root: Path | None = None,
        edition: str = "oss",
    ) -> Any:
        doc_key = getattr(doc, _CACHE_STAMP, None)
        dkall_key = getattr(dkall, _CACHE_STAMP, None)
        if doc_key is None or dkall_key is None:
            return original_merge_schema(
                version,
                doc,
                dkall,
                dkall_package_dir=dkall_package_dir,
                haproxy_root=haproxy_root,
                edition=edition,
            )
        key = (
            version,
            doc_key,
            dkall_key,
            _optional_path_key(dkall_package_dir),
            _optional_path_key(haproxy_root),
            edition,
        )
        cached = _MERGE_CACHE.get(key)
        if cached is None:
            cached = original_merge_schema(
                version,
                doc,
                dkall,
                dkall_package_dir=dkall_package_dir,
                haproxy_root=haproxy_root,
                edition=edition,
            )
            _MERGE_CACHE[key] = cached
        return deepcopy(cached)

    _rebind(original_parse_configuration, parse_configuration)
    _rebind(original_parse_dkall, parse_dkall)
    _rebind(original_parse_html, parse_configuration_html)
    _rebind(original_merge_schema, merge_schema)

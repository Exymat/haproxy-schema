"""Resolve repo roots for tests (standalone haproxy-schema or monorepo layout)."""

from __future__ import annotations

from pathlib import Path

from haproxy_schema.hapee_versions import HAPEE_OSS_BASES
from haproxy_schema.versions import ALL_VERSIONS, extension_for, version_tuple

_SCHEMA_REPO = Path(__file__).resolve().parents[2]

# HAProxy releases this package builds schemas for (see README).
SUPPORTED_VERSIONS: tuple[str, ...] = ALL_VERSIONS

HAPEE_VERSIONS: tuple[str, ...] = tuple(f"{base}r1" for base in HAPEE_OSS_BASES)

# 2.9 moved rule actions from the proxy keywords to their own §4.3/§4.4 reference.
LEGACY_DOC_VERSIONS: frozenset[str] = frozenset(v for v in ALL_VERSIONS if version_tuple(v) < (2, 9))
MODERN_DOC_VERSIONS: frozenset[str] = frozenset(ALL_VERSIONS) - LEGACY_DOC_VERSIONS


def schema_repo_root() -> Path:
    return _SCHEMA_REPO


def monorepo_root() -> Path | None:
    parent = _SCHEMA_REPO.parent
    return parent if (parent / "haproxy_git").is_dir() else None


def haproxy_vscode_root() -> Path:
    mono = monorepo_root()
    if mono is not None:
        return mono / "haproxy-vscode"
    sibling = _SCHEMA_REPO.parent / "haproxy-vscode"
    return sibling


def extension_root(artifact_id: str) -> Path:
    """Checkout that ships an artifact: the core extension or the Extra Versions pack."""
    return _SCHEMA_REPO.parent / extension_for(artifact_id)


def built_schema(artifact_id: str) -> Path:
    return extension_root(artifact_id) / "schemas" / f"haproxy-{artifact_id}.schema.json"


def hapee_root() -> Path | None:
    path = _SCHEMA_REPO.parent / "HAPEE"
    return path if path.is_dir() else None


def hapee_schema(version: str) -> Path:
    release = version if version.endswith("r1") else f"{version}r1"
    return built_schema(release)


def hapee_language(version: str) -> Path:
    release = version if version.endswith("r1") else f"{version}r1"
    return extension_root(release) / "schemas" / f"haproxy-{release}.language.json"


def dkall_dump(version: str) -> Path:
    return _SCHEMA_REPO / "haproxy_schema" / f"dkall-{version}.txt"


def haproxy_configuration_txt(version: str) -> Path:
    root = monorepo_root() or _SCHEMA_REPO.parent
    return root / "haproxy_git" / f"haproxy-{version}" / "doc" / "configuration.txt"

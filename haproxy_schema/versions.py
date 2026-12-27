"""Catalog of HAProxy releases and the VS Code extension that ships each one.

The core extension (``haproxy-vscode``) ships supported LTS releases. The
Extra Versions pack (``haproxy-extra-versions``) ships everything else since
2.4: odd stable releases, end-of-life LTS releases, and the development branch.
"""

from __future__ import annotations

CORE_VERSIONS: tuple[str, ...] = ("2.6", "2.8", "3.0", "3.2", "3.4")
EXTRA_VERSIONS: tuple[str, ...] = ("2.4", "2.5", "2.7", "2.9", "3.1", "3.3", "3.5", "3.6-dev")
ALL_VERSIONS: tuple[str, ...] = CORE_VERSIONS + EXTRA_VERSIONS

CORE_HAPEE_BASES: tuple[str, ...] = CORE_VERSIONS
# HAProxy Enterprise has no 3.5r1 release and never publishes development manuals.
EXTRA_HAPEE_BASES: tuple[str, ...] = ("2.4", "2.5", "2.7", "2.9", "3.1", "3.3")

CORE_EXTENSION = "haproxy-vscode"
EXTRA_EXTENSION = "haproxy-extra-versions"

DEV_SUFFIX = "-dev"


def extension_for(artifact_id: str) -> str:
    """Return the repository that ships an artifact such as ``3.5`` or ``3.3r1``."""
    version = artifact_id.removesuffix("r1")
    if version in CORE_VERSIONS:
        return CORE_EXTENSION
    if version in EXTRA_VERSIONS:
        return EXTRA_EXTENSION
    raise ValueError(f"Unknown HAProxy version {artifact_id!r}")


def version_tuple(artifact_id: str) -> tuple[int, int]:
    """Return ``(major, minor)`` for ``3.5``, ``3.3r1``, or ``3.6-dev``."""
    major, minor = artifact_id.removesuffix("r1").removesuffix(DEV_SUFFIX).split(".")
    return int(major), int(minor)


def docs_base_url(version: str) -> str:
    """Return the docs.haproxy.org manual for a release.

    The development manual is only published under the rolling ``dev`` path.
    """
    segment = "dev" if version.endswith(DEV_SUFFIX) else version
    return f"https://docs.haproxy.org/{segment}/configuration.html"

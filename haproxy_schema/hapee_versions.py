"""HAPEE release metadata: mapping r1 documentation to OSS LTS base versions."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path

_HAPEE_DOC_BASE = "https://www.haproxy.com/documentation/haproxy-configuration-manual"

HAPEE_OSS_BASES: tuple[str, ...] = ("2.6", "2.8", "3.0", "3.2", "3.4")


@dataclass(frozen=True)
class HapeeRelease:
    version: str
    oss_base: str
    doc_slug: str
    source_sha256: str
    # HAPEE "Modules" (module-load / module-path) is not at a fixed chapter:
    # 2.6/2.8 → 3.11, 3.0 → 3.13, 3.2/3.4 → 3.5. OSS 3.5 is Peers on older docs.
    extra_global_chapters: tuple[str, ...] = ()

    @property
    def doc_url(self) -> str:
        return f"{_HAPEE_DOC_BASE}/{self.doc_slug}/"


HAPEE_RELEASES: dict[str, HapeeRelease] = {
    "2.6r1": HapeeRelease(
        version="2.6r1",
        oss_base="2.6",
        doc_slug="2-6r1",
        source_sha256="19565862b304aa09a0e92da47b255fc957c7ae48d56a636de305836d6461cb76",
        extra_global_chapters=("3.11",),
    ),
    "2.8r1": HapeeRelease(
        version="2.8r1",
        oss_base="2.8",
        doc_slug="2-8r1",
        source_sha256="512cfa668343912c45dbebdedb7c24d532f6370a91da0b6ddaebe29e70c55492",
        extra_global_chapters=("3.11",),
    ),
    "3.0r1": HapeeRelease(
        version="3.0r1",
        oss_base="3.0",
        doc_slug="3-0r1",
        source_sha256="1e01487ddd27c0a60328a079e3211668d8dffbd48ac0c976c184d37d1263213a",
        extra_global_chapters=("3.13",),
    ),
    "3.2r1": HapeeRelease(
        version="3.2r1",
        oss_base="3.2",
        doc_slug="3-2r1",
        source_sha256="d1bf9fe54dd1ea3e08921cb10cd6ca76fa6beb7944828fe88d7f4fcbdc5e68d5",
        extra_global_chapters=("3.5",),
    ),
    "3.4r1": HapeeRelease(
        version="3.4r1",
        oss_base="3.4",
        doc_slug="3-4r1",
        source_sha256="f8c19b01036f32656cfc285e2f690feaccf3e97a7ac64be519d2d8ca74af5e5f",
        extra_global_chapters=("3.5",),
    ),
}

HAPEE_RELEASE_BY_OSS_BASE: dict[str, HapeeRelease] = {
    release.oss_base: release for release in HAPEE_RELEASES.values()
}


def hapee_release(version: str) -> HapeeRelease:
    release = HAPEE_RELEASES.get(version)
    if release is None:
        supported = ", ".join(sorted(HAPEE_RELEASES))
        raise ValueError(f"Unsupported HAPEE version {version!r}; supported: {supported}")
    return release


def hapee_release_for_oss_base(oss_base: str) -> HapeeRelease | None:
    return HAPEE_RELEASE_BY_OSS_BASE.get(oss_base)


def hapee_source_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def normalized_hapee_source(html: str) -> str:
    return html.replace("\r\n", "\n").replace("\r", "\n")


def verify_hapee_source_text(html: str, release: HapeeRelease) -> str:
    normalized = normalized_hapee_source(html)
    actual = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    if actual != release.source_sha256:
        raise ValueError(
            f"HAPEE {release.version} source checksum changed: expected "
            f"{release.source_sha256}, got {actual}. Review the upstream manual and "
            "update the pinned checksum deliberately before regenerating artifacts."
        )
    return normalized


def verify_hapee_source(path: Path, release: HapeeRelease) -> None:
    actual = hapee_source_sha256(path)
    if actual != release.source_sha256:
        raise ValueError(
            f"HAPEE {release.version} source checksum changed: expected "
            f"{release.source_sha256}, got {actual}. Review the upstream manual and "
            "update the pinned checksum deliberately before regenerating artifacts."
        )


def default_hapee_html_fixture(version: str) -> Path:
    package_dir = Path(__file__).resolve().parent
    return package_dir / "fixtures" / "hapee" / f"hapee-{version}.html"


def default_oss_configuration_txt(oss_base: str, *, monorepo_root: Path | None = None) -> Path:
    root = monorepo_root or infer_monorepo_root()
    if root is None:
        raise FileNotFoundError(f"Cannot locate haproxy_git for OSS base {oss_base}")
    return root / "haproxy_git" / f"haproxy-{oss_base}" / "doc" / "configuration.txt"


def infer_monorepo_root() -> Path | None:
    for ancestor in Path(__file__).resolve().parents:
        if (ancestor / "haproxy_git").is_dir():
            return ancestor
    return None

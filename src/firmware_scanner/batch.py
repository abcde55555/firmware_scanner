"""Safe multi-image batch orchestration and bundle assembly."""

from __future__ import annotations

import json
import re
import tarfile
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from .core.config import AnalysisConfig
from .sbom.merge import (
    merge_cyclonedx_boms,
    merge_spdx3_documents,
    write_json,
)

_IMAGE_SUFFIXES = {".img", ".image", ".bin"}
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


class UnsafeArchiveError(ValueError):
    """Raised when a tar member can escape the batch work directory."""


def _is_image_name(name: str) -> bool:
    return Path(name).suffix.lower() in _IMAGE_SUFFIXES


def _partition_labels(names: list[str]) -> list[str]:
    counts: dict[str, int] = {}
    labels: list[str] = []
    for name in names:
        base = Path(name).stem or "image"
        counts[base] = counts.get(base, 0) + 1
        labels.append(base if counts[base] == 1 else f"{base}_{counts[base]}")
    return labels


def _safe_member_parts(name: str) -> tuple[str, ...]:
    if not name or "\0" in name or "\\" in name:
        raise UnsafeArchiveError(f"Unsafe tar member name: {name!r}")
    if name in {".", "./"}:
        return ()
    path = Path(name)
    if path.is_absolute() or name.startswith("/"):
        raise UnsafeArchiveError(f"Absolute tar member path rejected: {name!r}")
    parts = tuple(part for part in name.split("/") if part not in {"", "."})
    if any(part == ".." for part in parts):
        raise UnsafeArchiveError(f"Path traversal tar member rejected: {name!r}")
    if not parts:
        raise UnsafeArchiveError(f"Empty tar member path rejected: {name!r}")
    if re.match(r"^[A-Za-z]:", parts[0]):
        raise UnsafeArchiveError(f"Drive-qualified tar member rejected: {name!r}")
    return parts


def iter_safe_batch_images(
    source: Path,
    work_dir: Path,
    *,
    max_member_size: int = 4 * 1024 * 1024 * 1024,
) -> Iterator[tuple[str, Path]]:
    """Yield (partition label, path) one image at a time from a directory or tar."""
    if source.is_dir():
        candidates = sorted(
            path
            for path in source.rglob("*")
            if path.is_file() and not path.is_symlink() and _is_image_name(path.name)
        )
        labels = _partition_labels([path.name for path in candidates])
        for label, path in zip(labels, candidates):
            yield label, path
        return

    if not source.is_file() or not tarfile.is_tarfile(source):
        raise ValueError(f"Batch input must be a directory or tar archive: {source}")

    work_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(source, "r:*") as archive:
        members = archive.getmembers()
        valid_members: list[tarfile.TarInfo] = []
        for member in members:
            parts = _safe_member_parts(member.name)
            if member.issym() or member.islnk():
                raise UnsafeArchiveError(f"Link tar member rejected: {member.name!r}")
            if not (member.isfile() or member.isdir()):
                raise UnsafeArchiveError(f"Special tar member rejected: {member.name!r}")
            if member.isdir():
                continue
            if member.isfile():
                if not parts:
                    raise UnsafeArchiveError(f"File member has an empty path: {member.name!r}")
                if member.size > max_member_size:
                    raise UnsafeArchiveError(f"Tar image exceeds size limit: {member.name!r}")
                valid_members.append(member)

        image_members = [member for member in valid_members if _is_image_name(member.name)]
        labels = _partition_labels([Path(member.name).name for member in image_members])
        for index, (label, member) in enumerate(zip(labels, image_members)):
            member_dir = work_dir / f"{index:04d}"
            member_dir.mkdir(parents=True, exist_ok=True)
            destination = member_dir / Path(member.name).name
            stream = archive.extractfile(member)
            if stream is None:
                raise UnsafeArchiveError(f"Cannot read tar image member: {member.name!r}")
            try:
                with destination.open("wb") as handle:
                    while chunk := stream.read(1024 * 1024):
                        handle.write(chunk)
            finally:
                stream.close()
            try:
                yield label, destination
            finally:
                destination.unlink(missing_ok=True)


def _safe_output_component(label: str) -> str:
    cleaned = _SAFE_NAME.sub("_", label).strip("._-")
    return cleaned or "image"


def run_batch(
    source: Path,
    output_dir: Path,
    config: AnalysisConfig,
    *,
    analyze_fn: Callable[..., Any] | None = None,
    export_fn: Callable[..., Any] | None = None,
    deep_scan: bool = True,
    max_image_bytes: int = 4 * 1024 * 1024 * 1024,
) -> dict[str, Any]:
    """Analyze images sequentially and write per-image and merged BOMs."""
    if analyze_fn is None or export_fn is None:
        from .cli.app import _export_results, _run_analysis

        analyze_fn = analyze_fn or _run_analysis
        export_fn = export_fn or _export_results

    input_kind = "directory" if source.is_dir() else "tar"
    output_dir.mkdir(parents=True, exist_ok=True)
    cdx_documents: list[dict[str, Any]] = []
    spdx_documents: list[dict[str, Any]] = []
    partitions: list[str] = []
    sources: list[dict[str, Any]] = []
    image_summaries: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="firmware-scanner-batch-") as temporary:
        for partition, image_path in iter_safe_batch_images(
            source,
            Path(temporary),
            max_member_size=max_image_bytes,
        ):
            safe_partition = _safe_output_component(partition)
            image_output_dir = output_dir / "images" / safe_partition
            image_output_dir.mkdir(parents=True, exist_ok=True)
            context = analyze_fn(image_path, config, deep_scan=deep_scan)
            export_fn(
                context,
                ["sbom", "spdx", "json"],
                image_output_dir,
                image_path,
            )
            stem = image_path.stem
            cdx_path = image_output_dir / f"{stem}_cyclonedx_1.6.json"
            spdx_path = image_output_dir / f"{stem}_spdx_3.0.1.json"
            analysis_path = image_output_dir / f"{stem}_analysis.json"
            cdx_document = json.loads(cdx_path.read_text(encoding="utf-8"))
            spdx_document = json.loads(spdx_path.read_text(encoding="utf-8"))
            cdx_documents.append(cdx_document)
            spdx_documents.append(spdx_document)
            partitions.append(partition)
            sources.append(
                {
                    "partition": partition,
                    "input": image_path.name,
                    "image_sha256": getattr(context, "file_hash_sha256", ""),
                    "component_count": len(getattr(context, "components", [])),
                }
            )
            image_summaries.append(
                {
                    "partition": partition,
                    "input": image_path.name,
                    "sha256": getattr(context, "file_hash_sha256", ""),
                    "component_count": len(getattr(context, "components", [])),
                    "outputs": {
                        "cyclonedx_1_6": str(cdx_path),
                        "spdx_3_0_1": str(spdx_path),
                        "analysis_json": str(analysis_path),
                    },
                }
            )

    if not image_summaries:
        raise ValueError(f"No supported image files found in: {source}")

    firmware_name = source.stem if source.is_file() else source.name
    merged_cdx = merge_cyclonedx_boms(
        cdx_documents,
        partitions=partitions,
        firmware_name=firmware_name,
        sources=sources,
    )
    merged_spdx = merge_spdx3_documents(
        spdx_documents,
        partitions=partitions,
        firmware_name=firmware_name,
    )
    merged_cdx_path = output_dir / "bundle_cyclonedx_1.6.json"
    merged_spdx_path = output_dir / "bundle_spdx_3.0.1.json"
    write_json(merged_cdx_path, merged_cdx)
    write_json(merged_spdx_path, merged_spdx)

    summary = {
        "schema_version": 1,
        "input_kind": input_kind,
        "source": str(source.resolve()),
        "firmware_name": firmware_name,
        "image_count": len(image_summaries),
        "images": image_summaries,
        "merged": {
            "cyclonedx": str(merged_cdx_path),
            "spdx": str(merged_spdx_path),
            "component_count": len(merged_cdx.get("components", [])),
        },
    }
    write_json(output_dir / "batch-summary.json", summary)
    return summary

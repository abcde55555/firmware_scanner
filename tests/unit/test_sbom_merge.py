"""SPDX 3 fidelity, partition-aware merge, and safe batch regressions."""

from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from firmware_scanner.batch import (
    UnsafeArchiveError,
    iter_safe_batch_images,
    run_batch,
)
from firmware_scanner.cli import app as cli_app
from firmware_scanner.core.config import AnalysisConfig
from firmware_scanner.core.context import AnalysisContext
from firmware_scanner.extraction.models import (
    Component,
    VersionConfidence,
)
from firmware_scanner.sbom.cyclonedx import CycloneDXGenerator
from firmware_scanner.sbom.merge import (
    merge_cyclonedx_boms,
    merge_spdx3_documents,
)
from firmware_scanner.sbom.spdx3 import SPDX3Generator


def _component(
    name: str,
    version: str = "1.0.0",
    *,
    location: str = "",
    licenses: list[str] | None = None,
    properties: list[dict[str, str]] | None = None,
) -> Component:
    props = list(properties or [])
    if location:
        props.append({"name": "firmware:evidence:location", "value": location})
    return Component(
        name=name,
        component_type="library",
        resolved_version=version,
        purl=f"pkg:generic/{name}@{version}" if version else f"pkg:generic/{name}",
        licenses=licenses or [],
        versions=[VersionConfidence(version=version, confidence=0.95)],
        properties=props,
    )


def test_spdx3_emits_files_hashes_licenses_and_deterministic_ids():
    component = _component(
        "libdemo.so",
        location="/system/lib64/libdemo.so",
        licenses=["MIT"],
        properties=[
            {
                "name": "firmware:binary:sha256",
                "value": "a" * 64,
            },
            {
                "name": "firmware:binary:sha1",
                "value": "b" * 40,
            },
            {
                "name": "firmware:evidence:source",
                "value": "unit-test",
            },
        ],
    )
    generator = SPDX3Generator()
    first = generator.generate(
        [component],
        firmware_path="system.img",
        firmware_hash_sha256="c" * 64,
    )
    second = generator.generate(
        [component],
        firmware_path="system.img",
        firmware_hash_sha256="c" * 64,
    )

    graph = first["@graph"]
    packages = [item for item in graph if item.get("type") == "software_Package"]
    files = [item for item in graph if item.get("type") == "software_File"]
    relationships = [item for item in graph if item.get("type") == "Relationship"]
    licenses = [item for item in graph if item.get("type") == "simplelicensing_LicenseExpression"]

    component_package = next(item for item in packages if item.get("name") == "libdemo.so")
    assert len(files) == 1
    file_element = files[0]
    assert file_element["name"] == "/system/lib64/libdemo.so"
    algorithms = {
        item["algorithm"]: item["hashValue"] for item in file_element.get("verifiedUsing", [])
    }
    assert algorithms == {"sha256": "a" * 64, "sha1": "b" * 40}
    assert any(
        rel["relationshipType"] == "contains"
        and rel["from"] == component_package["spdxId"]
        and file_element["spdxId"] in rel["to"]
        for rel in relationships
    )
    assert licenses == [
        {
            "type": "simplelicensing_LicenseExpression",
            "spdxId": licenses[0]["spdxId"],
            "creationInfo": licenses[0]["creationInfo"],
            "simplelicensing_licenseExpression": "MIT",
        }
    ]
    assert any(
        rel["relationshipType"] == "hasDeclaredLicense"
        and rel["from"] == component_package["spdxId"]
        and licenses[0]["spdxId"] in rel["to"]
        for rel in relationships
    )
    evidence = json.loads(component_package["comment"])
    assert evidence["scan_properties"] == component.properties
    assert evidence["evidence_location_missing"] is False
    assert evidence["binary_hashes_missing"] is False

    first_ids = {item.get("spdxId") for item in graph if item.get("spdxId")}
    second_ids = {item.get("spdxId") for item in second["@graph"] if item.get("spdxId")}
    assert first_ids == second_ids
    assert len(first_ids) == len([item for item in graph if item.get("spdxId")])


def test_spdx3_marks_missing_and_ambiguous_file_evidence_without_inventing():
    no_evidence = Component(name="mystery", resolved_version="")
    ambiguous = _component(
        "libcopy.so",
        location="/system/lib64/libcopy.so",
        properties=[
            {"name": "firmware:evidence:location", "value": "/vendor/lib64/libcopy.so"},
            {"name": "firmware:binary:sha256", "value": "1" * 64},
            {"name": "firmware:binary:sha256", "value": "2" * 64},
            {"name": "firmware:binary:sha1", "value": "3" * 40},
            {"name": "firmware:binary:sha1", "value": "4" * 40},
        ],
    )

    result = SPDX3Generator().generate(
        [no_evidence, ambiguous],
        firmware_path="system.img",
        firmware_hash_sha256="c" * 64,
    )
    graph = result["@graph"]
    packages = {item["name"]: item for item in graph if item.get("type") == "software_Package"}
    files = {item["name"]: item for item in graph if item.get("type") == "software_File"}

    missing = json.loads(packages["mystery"]["comment"])
    assert missing["evidence_location_missing"] is True
    assert missing["binary_hashes_missing"] is True
    assert set(files) == {
        "/system/lib64/libcopy.so",
        "/vendor/lib64/libcopy.so",
    }
    for file_element in files.values():
        assert "verifiedUsing" not in file_element
        assert "ambiguous" in file_element["comment"].lower()


def _bom(partition: str) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"name": partition, "type": "firmware"}},
        "components": [
            {
                "bom-ref": f"pkg:generic/{partition}-lib@1.0.0",
                "type": "library",
                "name": f"{partition}-lib",
                "version": "1.0.0",
                "purl": f"pkg:generic/{partition}-lib@1.0.0",
                "licenses": [{"license": {"id": "MIT"}}],
                "properties": [
                    {"name": "firmware:evidence:location", "value": f"/{partition}/lib.so"}
                ],
            },
            {
                "bom-ref": f"pkg:generic/{partition}-tool@2.0.0",
                "type": "application",
                "name": f"{partition}-tool",
                "version": "2.0.0",
                "purl": f"pkg:generic/{partition}-tool@2.0.0",
            },
        ],
        "dependencies": [
            {
                "ref": f"pkg:generic/{partition}-tool@2.0.0",
                "dependsOn": [f"pkg:generic/{partition}-lib@1.0.0"],
            }
        ],
    }


def test_merge_cyclonedx_preserves_partitions_records_licenses_and_edges():
    merged = merge_cyclonedx_boms(
        [_bom("system"), _bom("vendor")],
        firmware_name="firetv-bundle",
        sources=[
            {"partition": "system", "path": "system_a.img"},
            {"partition": "vendor", "path": "vendor_a.img"},
        ],
    )

    assert merged["bomFormat"] == "CycloneDX"
    assert merged["specVersion"] == "1.6"
    refs = {component["bom-ref"] for component in merged["components"]}
    assert refs == {
        "system::pkg:generic/system-lib@1.0.0",
        "system::pkg:generic/system-tool@2.0.0",
        "vendor::pkg:generic/vendor-lib@1.0.0",
        "vendor::pkg:generic/vendor-tool@2.0.0",
    }
    assert len(merged["components"]) == 4
    assert next(
        component for component in merged["components"] if component["name"] == "system-lib"
    )["licenses"] == [{"license": {"id": "MIT"}}]
    assert merged["dependencies"] == [
        {
            "ref": "system::pkg:generic/system-tool@2.0.0",
            "dependsOn": ["system::pkg:generic/system-lib@1.0.0"],
        },
        {
            "ref": "vendor::pkg:generic/vendor-tool@2.0.0",
            "dependsOn": ["vendor::pkg:generic/vendor-lib@1.0.0"],
        },
    ]
    assert {
        prop["value"]
        for component in merged["components"]
        for prop in component["properties"]
        if prop["name"] == "firmware:partition"
    } == {"system", "vendor"}


def test_merge_cyclonedx_keeps_same_component_version_in_two_partitions():
    system = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"name": "shared"}},
        "components": [
            {
                "bom-ref": "pkg:generic/libz.so@1.2.13",
                "name": "libz.so",
                "version": "1.2.13",
                "type": "library",
            }
        ],
    }
    vendor = json.loads(json.dumps(system))

    merged = merge_cyclonedx_boms(
        [system, vendor],
        partitions=["shared", "shared"],
    )

    assert len(merged["components"]) == 2
    refs = [component["bom-ref"] for component in merged["components"]]
    assert len(set(refs)) == 2


def test_merge_spdx3_documents_preserves_partition_roots_files_and_relationships():
    component = _component(
        "libdemo.so",
        location="/system/lib64/libdemo.so",
        licenses=["MIT"],
        properties=[
            {"name": "firmware:binary:sha256", "value": "a" * 64},
        ],
    )
    generator = SPDX3Generator()
    system = generator.generate(
        [component], firmware_path="system.img", firmware_hash_sha256="1" * 64
    )
    vendor = generator.generate(
        [component], firmware_path="vendor.img", firmware_hash_sha256="2" * 64
    )

    merged = merge_spdx3_documents(
        [system, vendor],
        partitions=["system", "vendor"],
        firmware_name="firetv-bundle",
    )

    graph = merged["@graph"]
    assert len([item for item in graph if item.get("type") == "SpdxDocument"]) == 1
    assert len([item for item in graph if item.get("type") == "software_File"]) == 2
    assert (
        len([item for item in graph if item.get("type") == "simplelicensing_LicenseExpression"])
        == 1
    )
    package_ids = {item["spdxId"] for item in graph if item.get("type") == "software_Package"}
    assert len(package_ids) == len(
        [item for item in graph if item.get("type") == "software_Package"]
    )
    ids = {item["spdxId"] for item in graph if item.get("spdxId")}
    for relationship in (item for item in graph if item.get("type") == "Relationship"):
        assert relationship["from"] in ids
        assert set(relationship["to"]) <= ids
    assert any(
        "system" in item.get("comment", "") or item.get("name", "").endswith("system")
        for item in graph
        if item.get("type") == "software_Package"
    )


def test_merge_preserves_apk_dependency_edges_in_cyclonedx_and_spdx3():
    app = Component(
        name="com.example.app",
        component_type="application",
        resolved_version="1.0",
        purl="pkg:apk/com.example.app@1.0",
        properties=[
            {
                "name": "firmware:evidence:location",
                "value": "/priv-app/App/App.apk",
            }
        ],
    )
    library = Component(
        name="libfoo.so",
        component_type="library",
        resolved_version="1.0",
        purl="pkg:generic/libfoo.so@1.0",
        properties=[
            {
                "name": "firmware:evidence:location",
                "value": "/priv-app/App/App.apk!/lib/arm64-v8a/libfoo.so",
            }
        ],
    )

    cdx_generator = CycloneDXGenerator()
    system_cdx = cdx_generator.generate(
        [app, library],
        firmware_path="product.img",
        firmware_hash_sha256="1" * 64,
        spec_version="1.6",
    )
    vendor_cdx = cdx_generator.generate(
        [],
        firmware_path="vendor.img",
        firmware_hash_sha256="2" * 64,
        spec_version="1.6",
    )
    merged_cdx = merge_cyclonedx_boms(
        [system_cdx, vendor_cdx],
        partitions=["product", "vendor"],
    )
    assert merged_cdx["dependencies"] == [
        {
            "ref": "product::pkg:apk/com.example.app@1.0",
            "dependsOn": ["product::pkg:generic/libfoo.so@1.0"],
        }
    ]

    spdx_generator = SPDX3Generator()
    system_spdx = spdx_generator.generate(
        [app, library],
        firmware_path="product.img",
        firmware_hash_sha256="1" * 64,
    )
    vendor_spdx = spdx_generator.generate(
        [],
        firmware_path="vendor.img",
        firmware_hash_sha256="2" * 64,
    )
    merged_spdx = merge_spdx3_documents(
        [system_spdx, vendor_spdx],
        partitions=["product", "vendor"],
    )
    graph = merged_spdx["@graph"]
    package_ids = {
        item["name"]: item["spdxId"] for item in graph if item.get("type") == "software_Package"
    }
    assert any(
        item.get("type") == "Relationship"
        and item.get("relationshipType") == "dependsOn"
        and item.get("from") == package_ids["com.example.app"]
        and item.get("to") == [package_ids["libfoo.so"]]
        for item in graph
    )


def test_merge_cyclonedx_preserves_edges_for_disambiguated_duplicate_refs():
    components = [
        Component(
            name="com.example.one",
            component_type="application",
            resolved_version="1.0",
            purl="pkg:apk/com.example.one@1.0",
            properties=[
                {
                    "name": "firmware:evidence:location",
                    "value": "/priv-app/One/One.apk",
                }
            ],
        ),
        Component(
            name="com.example.two",
            component_type="application",
            resolved_version="2.0",
            purl="pkg:apk/com.example.two@2.0",
            properties=[
                {
                    "name": "firmware:evidence:location",
                    "value": "/priv-app/Two/Two.apk",
                }
            ],
        ),
        *[
            Component(
                name="libduplicate.so",
                component_type="library",
                resolved_version="1.0",
                purl="pkg:generic/libduplicate.so@1.0",
                properties=[
                    {
                        "name": "firmware:evidence:location",
                        "value": f"/priv-app/{name}/{name}.apk!/lib/arm64-v8a/libduplicate.so",
                    }
                ],
            )
            for name in ("One", "Two")
        ],
    ]
    product = CycloneDXGenerator().generate(
        components,
        firmware_path="product.img",
        firmware_hash_sha256="1" * 64,
        spec_version="1.6",
    )

    merged = merge_cyclonedx_boms([product], partitions=["product"])

    assert merged["dependencies"] == [
        {
            "ref": "product::pkg:apk/com.example.one@1.0",
            "dependsOn": ["product::pkg:generic/libduplicate.so@1.0"],
        },
        {
            "ref": "product::pkg:apk/com.example.two@2.0",
            "dependsOn": ["product::pkg:generic/libduplicate.so@1.0#2"],
        },
    ]


def _fake_context(path: Path) -> AnalysisContext:
    return AnalysisContext(
        firmware_path=path,
        file_hash_sha256="d" * 64,
        components=[
            _component(
                "shared-lib",
                location=f"/{path.stem}/shared-lib.so",
                licenses=["MIT"],
            )
        ],
    )


def _fake_analyze(firmware: Path, config: AnalysisConfig, **kwargs):
    return _fake_context(firmware)


def test_batch_directory_emits_per_image_and_merged_bundle(tmp_path):
    source = tmp_path / "images"
    source.mkdir()
    (source / "system_a.img").write_bytes(b"system")
    (source / "vendor_a.img").write_bytes(b"vendor")
    output = tmp_path / "output"

    summary = run_batch(
        source,
        output,
        AnalysisConfig(),
        analyze_fn=_fake_analyze,
        deep_scan=False,
    )

    assert summary["image_count"] == 2
    assert (output / "batch-summary.json").is_file()
    assert (output / "bundle_cyclonedx_1.6.json").is_file()
    assert (output / "bundle_spdx_3.0.1.json").is_file()
    system_cdx = json.loads(
        (output / "images" / "system_a" / "system_a_cyclonedx_1.6.json").read_text()
    )
    assert system_cdx["components"][0]["name"] == "shared-lib"
    bundle = json.loads((output / "bundle_cyclonedx_1.6.json").read_text())
    assert len(bundle["components"]) == 2
    assert {component["bom-ref"] for component in bundle["components"]} == {
        "system_a::pkg:generic/shared-lib@1.0.0",
        "vendor_a::pkg:generic/shared-lib@1.0.0",
    }


def _make_tar(path: Path, members: list[tuple[str, bytes, str]]) -> None:
    with tarfile.open(path, "w") as archive:
        for name, data, kind in members:
            info = tarfile.TarInfo(name)
            if kind == "file":
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                archive.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = "images/system.img"
                archive.addfile(info)
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                archive.addfile(info)


def test_batch_tar_scans_images_and_ignores_manifest(tmp_path):
    archive = tmp_path / "bundle.tar"
    _make_tar(
        archive,
        [
            (".", b"", "dir"),
            ("images", b"", "dir"),
            ("images/system.img", b"system", "file"),
            ("images/vendor.img", b"vendor", "file"),
            ("sha256sums.txt", b"checksums", "file"),
        ],
    )
    output = tmp_path / "output"

    summary = run_batch(
        archive,
        output,
        AnalysisConfig(),
        analyze_fn=_fake_analyze,
        deep_scan=False,
    )

    assert summary["image_count"] == 2
    assert summary["input_kind"] == "tar"
    assert (output / "bundle_spdx_3.0.1.json").is_file()


@pytest.mark.parametrize(
    "name,kind",
    [
        ("../escape.img", "file"),
        ("/absolute.img", "file"),
        ("images/link.img", "symlink"),
        ("images/hard.img", "hardlink"),
    ],
)
def test_batch_rejects_unsafe_tar_members_before_scanning(tmp_path, name, kind):
    archive = tmp_path / "unsafe.tar"
    _make_tar(archive, [(name, b"payload", kind)])
    work = tmp_path / "work"
    work.mkdir()
    calls: list[Path] = []

    with pytest.raises(UnsafeArchiveError):
        list(iter_safe_batch_images(archive, work))
    with pytest.raises(UnsafeArchiveError):
        run_batch(
            archive,
            tmp_path / "output",
            AnalysisConfig(),
            analyze_fn=lambda firmware, config, **kwargs: calls.append(firmware),
        )
    assert calls == []


def test_cli_batch_command_runs_directory_workflow(tmp_path, monkeypatch):
    source = tmp_path / "images"
    source.mkdir()
    (source / "system.img").write_bytes(b"system")
    output = tmp_path / "output"

    monkeypatch.setattr(cli_app, "_run_analysis", _fake_analyze)
    result = CliRunner().invoke(
        cli_app.app,
        [
            "batch",
            str(source),
            "--output",
            str(output),
            "--no-deep",
            "--no-log",
        ],
    )

    assert result.exit_code == 0, result.output
    assert (output / "bundle_cyclonedx_1.6.json").is_file()

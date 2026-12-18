"""Unit tests for SBOM generators (CycloneDX 1.6 and SPDX 3.0.1)."""

import json
from pathlib import Path

from firmware_scanner.core.context import AnalysisContext
from firmware_scanner.extraction.models import Component, ExtractionMethod, VersionConfidence
from firmware_scanner.sbom.cyclonedx import CycloneDXGenerator
from firmware_scanner.sbom.generator import SBOMGenerator
from firmware_scanner.sbom.spdx3 import SPDX3Generator
from firmware_scanner.vuln.matcher import _is_scannable
from firmware_scanner.vuln.sbom_parser import is_sbom_file, parse_sbom_to_components


def _create_sample_context() -> AnalysisContext:
    comp1 = Component(
        name="busybox",
        vendor="BusyBox",
        resolved_version="1.35.0",
        component_type="application",
        purl="pkg:generic/busybox@1.35.0",
        cpe="cpe:2.3:a:busybox:busybox:1.35.0:*:*:*:*:*:*:*",
        licenses=["GPL-2.0-only"],
        description="BusyBox utilities",
    )
    comp1.versions.append(
        VersionConfidence(
            version="1.35.0",
            confidence=0.9,
            method=ExtractionMethod.STRING_PATTERN,
            evidence="BusyBox v1.35.0 multi-call binary",
        )
    )

    comp2 = Component(
        name="libsqlite.so",
        vendor="SQLite",
        resolved_version="3.40.1",
        component_type="library",
        purl="pkg:generic/libsqlite.so@3.40.1",
        properties=[
            {
                "name": "firmware:version:resolution-state",
                "value": "exact",
            },
            {
                "name": "firmware:blintdb:identity-confirmed",
                "value": '{"components": ["sqlite3"], "projects": []}',
            },
        ],
    )

    context = AnalysisContext(
        firmware_path=Path("/tmp/sample_firmware.img"),
        file_hash_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        file_hash_md5="d41d8cd98f00b204e9800998ecf8427e",
        detected_rtos="Linux",
        components=[comp1, comp2],
    )
    return context


def test_cyclonedx_1_6_generation():
    """Verify CycloneDX 1.6 SBOM format compliance."""
    context = _create_sample_context()
    gen = CycloneDXGenerator()
    data = gen.generate(
        components=context.components,
        firmware_path=str(context.firmware_path),
        firmware_hash_sha256=context.file_hash_sha256,
        firmware_hash_md5=context.file_hash_md5,
        detected_rtos=context.detected_rtos,
    )

    assert data["bomFormat"] == "CycloneDX"
    assert data["specVersion"] == "1.6"
    assert "urn:uuid:" in data["serialNumber"]
    assert {"name", "version", "type"}.isdisjoint(data["metadata"])
    assert data["metadata"]["component"]["type"] == "firmware"
    assert len(data["components"]) == 2
    assert data["components"][0]["name"] == "busybox"
    assert data["components"][0]["version"] == "1.35.0"
    assert data["components"][0]["purl"] == "pkg:generic/busybox@1.35.0"


def test_source_revision_is_not_serialized_as_a_release_version():
    component = Component(
        name="libaconfig_device_paths.dylib.so",
        resolved_version="git:7ef2e61de22de800fec8a734bc4019a26448e8b1",
        purl="pkg:generic/libaconfig_device_paths.dylib.so",
        properties=[
            {
                "name": "firmware:version:resolution-state",
                "value": "estimated-source-revision",
            },
            {
                "name": "firmware:version:scope",
                "value": "source-project-build-revision",
            },
            {
                "name": "firmware:source:project",
                "value": "packages/modules/ConfigInfrastructure",
            },
            {
                "name": "firmware:source:revision",
                "value": "7ef2e61de22de800fec8a734bc4019a26448e8b1",
            },
        ],
    )
    generator = CycloneDXGenerator()

    bom_16 = generator.generate(
        components=[component],
        firmware_path="firmware.img",
        firmware_hash_sha256="a" * 64,
        spec_version="1.6",
    )
    cdx_component = bom_16["components"][0]
    assert "version" not in cdx_component
    assert "git:" not in cdx_component["bom-ref"]
    properties = {item["name"]: item["value"] for item in cdx_component["properties"]}
    assert properties["firmware:source:revision"] == ("7ef2e61de22de800fec8a734bc4019a26448e8b1")
    assert properties["firmware:version:resolution-state"] == ("estimated-source-revision")

    bom_15 = generator.generate(
        components=[component],
        firmware_path="firmware.img",
        firmware_hash_sha256="a" * 64,
        spec_version="1.5",
    )
    assert bom_15["components"][0]["version"] == "unknown"

    spdx = SPDX3Generator().generate(
        components=[component],
        firmware_path="firmware.img",
        firmware_hash_sha256="a" * 64,
    )
    package = next(
        item
        for item in spdx["@graph"]
        if item.get("type") == "software_Package" and item.get("name") == component.name
    )
    assert "software_packageVersion" not in package
    assert package["software_packageUrl"] == component.purl


def test_detected_unknown_state_is_not_serialized_as_a_release_version():
    component = Component(
        name="FreeRTOS",
        resolved_version="detected (version unknown)",
        purl="pkg:generic/FreeRTOS",
    )
    generator = CycloneDXGenerator()

    bom_16 = generator.generate(
        components=[component],
        firmware_path="firmware.img",
        firmware_hash_sha256="a" * 64,
        spec_version="1.6",
    )
    assert "version" not in bom_16["components"][0]
    assert bom_16["components"][0]["bom-ref"] == "pkg:generic/FreeRTOS"

    bom_15 = generator.generate(
        components=[component],
        firmware_path="firmware.img",
        firmware_hash_sha256="a" * 64,
        spec_version="1.5",
    )
    assert bom_15["components"][0]["version"] == "unknown"


def test_cyclonedx_dependencies_only_emit_unambiguous_declared_needed_edges():
    generator = CycloneDXGenerator()
    provider = Component(
        name="libz.so",
        resolved_version="1.3.1",
        purl="pkg:generic/libz.so@1.3.1",
        properties=[{"name": "firmware:elf:soname", "value": "libz.so.1"}],
    )
    consumer = Component(
        name="tool",
        resolved_version="1.0",
        purl="pkg:generic/tool@1.0",
        properties=[{"name": "firmware:elf:needed", "value": "libz.so.1"}],
    )
    bom = generator.generate(
        [consumer, provider],
        firmware_path="firmware.img",
        firmware_hash_sha256="a" * 64,
    )
    assert bom["dependencies"] == [
        {
            "ref": "pkg:generic/tool@1.0",
            "dependsOn": ["pkg:generic/libz.so@1.3.1"],
        }
    ]


def test_cyclonedx_omits_dependency_when_soname_has_multiple_providers():
    generator = CycloneDXGenerator()
    providers = [
        Component(
            name=f"libz-{index}.so",
            resolved_version="1.3.1",
            purl=f"pkg:generic/libz-{index}.so@1.3.1",
            properties=[{"name": "firmware:elf:soname", "value": "libz.so.1"}],
        )
        for index in range(2)
    ]
    consumer = Component(
        name="tool",
        resolved_version="1.0",
        purl="pkg:generic/tool@1.0",
        properties=[{"name": "firmware:elf:needed", "value": "libz.so.1"}],
    )
    bom = generator.generate(
        [consumer, *providers],
        firmware_path="firmware.img",
        firmware_hash_sha256="a" * 64,
    )
    assert "dependencies" not in bom


def test_cyclonedx_preserves_dependencies_for_duplicate_consumer_refs():
    generator = CycloneDXGenerator()
    provider = Component(
        name="libz.so",
        resolved_version="1.3.1",
        purl="pkg:generic/libz.so@1.3.1",
        properties=[{"name": "firmware:elf:soname", "value": "libz.so.1"}],
    )
    consumers = [
        Component(
            name="tool",
            resolved_version="1.0",
            purl="pkg:generic/tool@1.0",
            properties=[{"name": "firmware:elf:needed", "value": "libz.so.1"}],
        )
        for _ in range(2)
    ]
    bom = generator.generate(
        [*consumers, provider],
        firmware_path="firmware.img",
        firmware_hash_sha256="a" * 64,
    )
    assert bom["dependencies"] == [
        {
            "ref": "pkg:generic/tool@1.0",
            "dependsOn": ["pkg:generic/libz.so@1.3.1"],
        },
        {
            "ref": "pkg:generic/tool@1.0#2",
            "dependsOn": ["pkg:generic/libz.so@1.3.1"],
        },
    ]


def _apk_dependency_components() -> list[Component]:
    apk_one = Component(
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
    )
    apk_two = Component(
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
    )
    native_lib = Component(
        name="libfoo.so",
        component_type="library",
        resolved_version="1.2",
        purl="pkg:generic/libfoo.so@1.2",
        properties=[
            {
                "name": "firmware:evidence:location",
                "value": "/priv-app/One/One.apk!/lib/arm64-v8a/libfoo.so",
            }
        ],
    )
    shared_sdk = Component(
        name="com.example:sdk",
        component_type="library",
        resolved_version="2.0",
        purl="pkg:maven/com.example/sdk@2.0",
        properties=[
            {
                "name": "firmware:evidence:location",
                "value": "/priv-app/One/One.apk!/META-INF/maven/com.example/sdk/pom.properties",
            },
            {
                "name": "firmware:evidence:location",
                "value": "/priv-app/Two/Two.apk!/META-INF/maven/com.example/sdk/pom.properties",
            },
        ],
    )
    unrelated = Component(
        name="libexternal.so",
        component_type="library",
        resolved_version="3.0",
        purl="pkg:generic/libexternal.so@3.0",
        properties=[
            {
                "name": "firmware:evidence:location",
                "value": "/vendor/lib64/libexternal.so",
            }
        ],
    )
    return [apk_one, apk_two, native_lib, shared_sdk, unrelated]


def test_cyclonedx_expands_apk_embedded_dependencies():
    bom = CycloneDXGenerator().generate(
        _apk_dependency_components(),
        firmware_path="product.img",
        firmware_hash_sha256="a" * 64,
        spec_version="1.6",
    )

    dependencies = {item["ref"]: set(item["dependsOn"]) for item in bom["dependencies"]}
    assert dependencies == {
        "pkg:apk/com.example.one@1.0": {
            "pkg:generic/libfoo.so@1.2",
            "pkg:maven/com.example/sdk@2.0",
        },
        "pkg:apk/com.example.two@2.0": {"pkg:maven/com.example/sdk@2.0"},
    }


def test_spdx3_expands_apk_embedded_dependencies():
    document = SPDX3Generator().generate(
        _apk_dependency_components(),
        firmware_path="product.img",
        firmware_hash_sha256="a" * 64,
    )

    graph = document["@graph"]
    package_ids = {
        item["name"]: item["spdxId"] for item in graph if item.get("type") == "software_Package"
    }
    dependencies = {
        (item["from"], tuple(item["to"]))
        for item in graph
        if item.get("type") == "Relationship" and item.get("relationshipType") == "dependsOn"
    }
    assert (package_ids["com.example.one"], (package_ids["libfoo.so"],)) in dependencies
    assert (package_ids["com.example.one"], (package_ids["com.example:sdk"],)) in dependencies
    assert (package_ids["com.example.two"], (package_ids["com.example:sdk"],)) in dependencies
    assert (package_ids["libexternal.so"], ()) not in dependencies


def test_cyclonedx_disambiguates_duplicate_refs_and_preserves_apk_edges():
    apk_one = Component(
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
    )
    apk_two = Component(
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
    )
    duplicate_libraries = [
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
    ]

    bom = CycloneDXGenerator().generate(
        [apk_one, apk_two, *duplicate_libraries],
        firmware_path="product.img",
        firmware_hash_sha256="a" * 64,
        spec_version="1.6",
    )

    refs = [component["bom-ref"] for component in bom["components"]]
    assert len(refs) == len(set(refs))
    assert {
        "pkg:generic/libduplicate.so@1.0",
        "pkg:generic/libduplicate.so@1.0#2",
    } <= set(refs)
    assert bom["dependencies"] == [
        {
            "ref": "pkg:apk/com.example.one@1.0",
            "dependsOn": ["pkg:generic/libduplicate.so@1.0"],
        },
        {
            "ref": "pkg:apk/com.example.two@2.0",
            "dependsOn": ["pkg:generic/libduplicate.so@1.0#2"],
        },
    ]


def test_cyclonedx_records_scan_analysis_stats_as_metadata():
    generator = CycloneDXGenerator()
    bom = generator.generate(
        [],
        firmware_path="firmware.img",
        firmware_hash_sha256="a" * 64,
        build_info={
            "analysis_stats": {
                "content_cache_hits": 12,
                "content_cache_entries": 40,
            },
        },
    )
    assert {
        "name": "firmware:analysis:stats",
        "value": '{"content_cache_entries": 40, "content_cache_hits": 12}',
    } in bom["metadata"]["properties"]


def test_cyclonedx_metadata_carries_database_provenance():
    generator = CycloneDXGenerator()
    provenance = {
        "schema_version": 1,
        "databases": [
            {
                "kind": "nsrl",
                "release": "2026.03.1",
                "database_sha256": "b" * 64,
            }
        ],
    }

    bom = generator.generate(
        [],
        firmware_path="firmware.img",
        firmware_hash_sha256="a" * 64,
        build_info={"database_provenance": provenance},
    )

    prop = next(
        item
        for item in bom["metadata"]["properties"]
        if item["name"] == "firmware:database:provenance"
    )
    assert json.loads(prop["value"]) == provenance


def test_sbom_generator_propagates_generic_database_stats_without_android_info():
    context = AnalysisContext(
        firmware_path=Path("firmware.bin"),
        file_hash_sha256="a" * 64,
        components=[],
        metadata={
            "database_stats": {
                "files_queried": 9,
                "database_provenance": {"databases": [{"kind": "nsrl"}]},
                "self_checks": {"nsrl-exact-file": {"passed": True}},
                "errors": [],
            },
            "database_provenance": {
                "schema_version": 1,
                "databases": [{"kind": "blintdb", "release": "v4"}],
            },
            "analysis_stats": {"content_cache_hits": 2},
            "family_provenance_stats": {
                "versions_inherited": 1,
                "rows": [{"name": "libexample.so", "version": "1.2.3"}],
            },
            "provenance_stats": {
                "framework_platform_build_versions_applied": 39,
                "platform_build_rows": [
                    {"name": f"framework/module-{index}"} for index in range(100)
                ],
                "parent_package_rows": [{"name": "libexample.so"}],
                "scope": "build provenance",
                "notice_license_attribution": {
                    "components_licensed": 2,
                    "existing_licenses_preserved": 1,
                    "notice_files_matched": 3,
                },
            },
            "license_stats": {"licensed_components": 2, "total_components": 3},
            "rules": {
                "release": "builtin-test",
                "lock_sha256": "b" * 64,
            },
        },
    )
    bom = json.loads(SBOMGenerator().generate_cyclonedx(context, spec_version="1.6"))
    properties = {item["name"]: item["value"] for item in bom["metadata"]["properties"]}
    assert properties["firmware:database:stats"] == '{"error_count": 0, "files_queried": 9}'
    assert json.loads(properties["firmware:database:provenance"]) == {
        "schema_version": 1,
        "databases": [{"kind": "blintdb", "release": "v4"}],
    }
    assert properties["firmware:analysis:stats"] == '{"content_cache_hits": 2}'
    assert properties["firmware:family-provenance:stats"] == '{"versions_inherited": 1}'
    provenance_stats = json.loads(properties["firmware:provenance:stats"])
    assert provenance_stats["framework_platform_build_versions_applied"] == 39
    assert provenance_stats["notice_license_attribution"] == {
        "components_licensed": 2,
        "existing_licenses_preserved": 1,
        "notice_files_matched": 3,
    }
    assert "platform_build_rows" not in provenance_stats
    assert "parent_package_rows" not in provenance_stats
    assert len(properties["firmware:provenance:stats"]) < 1000
    assert "rows" not in json.loads(properties["firmware:family-provenance:stats"])
    assert properties["firmware:license:stats"] == (
        '{"licensed_components": 2, "total_components": 3}'
    )
    assert properties["firmware:rules:release"] == "builtin-test"
    assert properties["firmware:rules:lock-sha256"] == "b" * 64


def test_spdx_3_0_1_generation():
    """Verify SPDX 3.0.1 JSON-LD SBOM format compliance."""
    context = _create_sample_context()
    gen = SPDX3Generator()
    data = gen.generate(
        components=context.components,
        firmware_path=str(context.firmware_path),
        firmware_hash_sha256=context.file_hash_sha256,
        firmware_hash_md5=context.file_hash_md5,
        detected_rtos=context.detected_rtos,
    )

    assert data["@context"] == "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
    assert "@graph" in data
    graph = data["@graph"]

    types = [elem.get("type") for elem in graph]
    assert "CreationInfo" in types
    assert "Tool" in types
    assert "SpdxDocument" in types
    assert "software_Package" in types
    assert "Relationship" in types

    creation_info = next(e for e in graph if e.get("type") == "CreationInfo")
    assert creation_info["specVersion"] == "3.0.1"

    spdx_doc = next(e for e in graph if e.get("type") == "SpdxDocument")
    assert "core" in spdx_doc["profileConformance"]
    assert "software" in spdx_doc["profileConformance"]

    packages = [e for e in graph if e.get("type") == "software_Package"]
    # 1 root firmware + 2 components
    assert len(packages) == 3
    busybox_pkg = next(p for p in packages if p.get("name") == "busybox")
    assert busybox_pkg["software_packageVersion"] == "1.35.0"
    assert busybox_pkg["software_packageUrl"] == "pkg:generic/busybox@1.35.0"

    relationships = [e for e in graph if e.get("type") == "Relationship"]
    assert any(r.get("relationshipType") == "describes" for r in relationships)
    assert any(r.get("relationshipType") == "contains" for r in relationships)


def test_sbom_parser_supports_cyclonedx_1_6_and_spdx_3_0_1(tmp_path):
    """Verify parser can ingest both CycloneDX 1.6 and SPDX 3.0.1 files."""
    context = _create_sample_context()
    sbom_gen = SBOMGenerator()

    # CycloneDX 1.6
    cdx_path = tmp_path / "test_cdx.json"
    cdx_path.write_text(sbom_gen.generate_cyclonedx(context), encoding="utf-8")
    assert is_sbom_file(cdx_path)
    cdx_comps, _cdx_meta = parse_sbom_to_components(cdx_path)
    assert len(cdx_comps) == 2
    assert cdx_comps[0].name == "busybox"
    assert cdx_comps[0].resolved_version == "1.35.0"
    assert cdx_comps[0].cpe == "cpe:2.3:a:busybox:busybox:1.35.0:*:*:*:*:*:*:*"
    sqlite_properties = {item["name"]: item["value"] for item in cdx_comps[1].properties}
    assert sqlite_properties["firmware:version:resolution-state"] == "exact"
    assert sqlite_properties["firmware:blintdb:identity-confirmed"] == (
        '{"components": ["sqlite3"], "projects": []}'
    )

    # SPDX 3.0.1
    spdx_path = tmp_path / "test_spdx.json"
    spdx_path.write_text(sbom_gen.generate_spdx(context), encoding="utf-8")
    assert is_sbom_file(spdx_path)
    spdx_comps, _spdx_meta = parse_sbom_to_components(spdx_path)
    assert len(spdx_comps) == 2
    assert any(c.name == "busybox" and c.resolved_version == "1.35.0" for c in spdx_comps)
    assert next(c for c in spdx_comps if c.name == "busybox").vendor == "BusyBox"
    assert any(c.name == "libsqlite.so" and c.resolved_version == "3.40.1" for c in spdx_comps)


def test_cyclonedx_round_trip_preserves_platform_build_scan_gate(tmp_path):
    framework = Component(
        name="framework/core",
        component_type="framework",
        resolved_version="16-BP2A.250805.005-1775195212",
        properties=[
            {
                "name": "firmware:version:resolution-state",
                "value": "estimated-platform-build",
            },
            {
                "name": "firmware:version:scope",
                "value": "platform-build-not-upstream-release",
            },
        ],
    )
    context = AnalysisContext(
        firmware_path=Path("firmware.img"),
        file_hash_sha256="a" * 64,
        components=[framework],
    )
    cdx_path = tmp_path / "framework.cdx.json"
    cdx_path.write_text(
        SBOMGenerator().generate_cyclonedx(context, spec_version="1.6"),
        encoding="utf-8",
    )

    components, _ = parse_sbom_to_components(cdx_path)

    assert len(components) == 1
    assert components[0].resolved_version == "16-BP2A.250805.005-1775195212"
    assert not _is_scannable(components[0])


def test_cyclonedx_round_trip_preserves_no_canonical_osv_package_gate(tmp_path):
    codec = Component(
        name="3GPP AMR-WB decoder",
        component_type="library",
        resolved_version="6.0.0",
        properties=[
            {
                "name": "firmware:version:resolution-state",
                "value": "exact",
            },
            {
                "name": "firmware:vulnerability:query",
                "value": "not-queryable-no-canonical-osv-package",
            },
        ],
    )
    context = AnalysisContext(
        firmware_path=Path("firmware.img"),
        file_hash_sha256="a" * 64,
        components=[codec],
    )
    cdx_path = tmp_path / "codec.cdx.json"
    cdx_path.write_text(
        SBOMGenerator().generate_cyclonedx(context, spec_version="1.6"),
        encoding="utf-8",
    )

    components, _ = parse_sbom_to_components(cdx_path)

    assert len(components) == 1
    assert components[0].resolved_version == "6.0.0"
    assert not _is_scannable(components[0])


def test_asrock_atv_sbom_metadata():
    """Verify that ATV-SBOM mandatory metadata fields and properties are generated."""
    context = _create_sample_context()
    gen = CycloneDXGenerator()
    data = gen.generate(
        components=context.components,
        firmware_path="/firmware/system.img",
        firmware_hash_sha256="abc12345",
        build_info={
            "chip_model": "x86_64",
            "build_date": "Fri Apr  3 05:46:52 UTC 2026",
            "build_id": "BP2A.250805.005",
            "target_product": "waydroid_tv_x86_64",
        },
        spec_version="1.5",
    )

    meta = data["metadata"]
    # 1. CycloneDX-compliant root component metadata
    assert {"name", "version", "type"}.isdisjoint(meta)
    assert meta["lifecycles"] == [{"phase": "build"}]
    assert meta["component"]["name"] == "waydroid_tv_x86_64"
    assert meta["component"]["version"] == "BP2A.250805.005"
    assert meta["component"]["type"] == "firmware"

    # 2. Mandatory ASRock properties
    props = {p["name"]: p["value"] for p in meta["properties"]}
    assert props["asrock:chip-model"] == "x86_64"
    assert props["asrock:build-date"] == "Fri Apr  3 05:46:52 UTC 2026"
    assert props["asrock:build-id"] == "BP2A.250805.005"
    assert props["asrock:target-product"] == "waydroid_tv_x86_64"

    # 3. Components have bom-ref and non-empty version in 1.5
    for c in data["components"]:
        assert "bom-ref" in c
        assert c.get("version")

    # 4. Strict CycloneDX 1.5 root compliance: no illegal additionalProperties at root
    assert "name" not in data
    assert "type" not in data
    assert "lifecycles" not in data
    assert "properties" not in data

    # 5. Metadata component contains properties and bom-ref
    assert "bom-ref" in meta["component"]
    comp_props = {p["name"]: p["value"] for p in meta["component"]["properties"]}
    assert comp_props["asrock:chip-model"] == "x86_64"
    assert comp_props["asrock:target-product"] == "waydroid_tv_x86_64"

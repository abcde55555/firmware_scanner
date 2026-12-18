"""Official-schema and ATV-SBOM metadata validation regressions."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from jsonschema import Draft7Validator, Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from firmware_scanner.extraction.models import Component, VersionConfidence
from firmware_scanner.sbom.cyclonedx import CycloneDXGenerator
from firmware_scanner.sbom.merge import (
    merge_cyclonedx_boms,
    merge_spdx3_documents,
)
from firmware_scanner.sbom.spdx3 import SPDX3Generator

SCHEMAS = Path(__file__).resolve().parents[1] / "schemas"
REQUIRED_ASROCK_PROPERTIES = {
    "asrock:chip-model",
    "asrock:build-date",
    "asrock:build-id",
    "asrock:target-product",
}


def _component(
    name: str,
    version: str,
    *,
    component_type: str = "library",
    vendor: str = "",
    licenses: list[str] | None = None,
    location: str = "",
    cpe: str = "",
) -> Component:
    properties = []
    if location:
        properties.extend(
            [
                {"name": "firmware:evidence:location", "value": location},
                {"name": "firmware:binary:sha256", "value": "a" * 64},
                {"name": "firmware:binary:sha1", "value": "b" * 40},
            ]
        )
    return Component(
        name=name,
        vendor=vendor,
        component_type=component_type,
        resolved_version=version,
        purl=f"pkg:generic/{name}@{version}" if version else f"pkg:generic/{name}",
        cpe=cpe,
        licenses=licenses or [],
        versions=[VersionConfidence(version=version, confidence=0.95)] if version else [],
        properties=properties,
    )


def _sample_components() -> list[Component]:
    return [
        _component(
            "libdemo.so",
            "1.2.3",
            vendor="Demo Project",
            licenses=["MIT"],
            location="/system/lib64/libdemo.so",
            cpe="cpe:2.3:a:demo_project:demo:1.2.3:*:*:*:*:*:*:*",
        ),
        _component(
            "demo-tool",
            "2.0.0",
            component_type="application",
            vendor="Demo Project",
            licenses=["Apache-2.0"],
            location="/system/bin/demo-tool",
        ),
        _component("unversioned-library", "", component_type="library"),
    ]


def _schema_registry() -> Registry:
    resources = []
    for path in sorted(SCHEMAS.rglob("*.json")):
        schema = json.loads(path.read_text(encoding="utf-8"))
        schema_id = schema.get("$id")
        if schema_id:
            resources.append((schema_id, Resource.from_contents(schema)))
    return Registry().with_resources(resources)


def _validate_with_schema(schema_path: Path, document: dict) -> None:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator_class = (
        Draft202012Validator
        if schema.get("$schema") == "https://json-schema.org/draft/2020-12/schema"
        else Draft7Validator
    )
    validator = validator_class(
        schema,
        registry=_schema_registry(),
        format_checker=FormatChecker(),
    )
    errors = sorted(validator.iter_errors(document), key=lambda error: list(error.path))
    assert not errors, "\n".join(
        f"{'/'.join(map(str, error.path)) or '<root>'}: {error.message}" for error in errors[:20]
    )


def _property_map(properties: list[dict]) -> dict[str, str]:
    return {
        str(item.get("name")): str(item.get("value"))
        for item in properties
        if isinstance(item, dict)
    }


def test_cyclonedx_15_and_16_validate_against_official_schemas():
    generator = CycloneDXGenerator()
    components = _sample_components()

    bom_15 = generator.generate(
        components,
        firmware_path="system.img",
        firmware_hash_sha256="c" * 64,
        spec_version="1.5",
    )
    bom_16 = generator.generate(
        components,
        firmware_path="system.img",
        firmware_hash_sha256="c" * 64,
        spec_version="1.6",
    )

    _validate_with_schema(SCHEMAS / "cyclonedx" / "bom-1.5.schema.json", bom_15)
    _validate_with_schema(SCHEMAS / "cyclonedx" / "bom-1.6.schema.json", bom_16)


def test_merged_cyclonedx_validates_and_has_atv_required_metadata():
    generator = CycloneDXGenerator()
    system = generator.generate(
        _sample_components(),
        firmware_path="system.img",
        firmware_hash_sha256="1" * 64,
        build_info={
            "chip_model": "armeabi-v7a",
            "build_date": "Tue Oct 27 01:35:20 UTC 2026",
            "build_id": "SLMAIN14",
            "target_product": "fountainhead_2k",
        },
        spec_version="1.6",
    )
    vendor = generator.generate(
        [_component("vendor-lib.so", "1.0.0")],
        firmware_path="vendor.img",
        firmware_hash_sha256="2" * 64,
        spec_version="1.6",
    )

    merged = merge_cyclonedx_boms(
        [system, vendor],
        partitions=["system_a", "vendor_a"],
        firmware_name="firetv-bundle",
    )

    _validate_with_schema(SCHEMAS / "cyclonedx" / "bom-1.6.schema.json", merged)
    metadata = merged["metadata"]
    root = metadata["component"]
    assert metadata["lifecycles"] == [{"phase": "build"}]
    assert root["name"] == "firetv-bundle"
    assert root["version"] == "SLMAIN14"
    assert root["type"] == "firmware"
    for properties in (metadata["properties"], root["properties"]):
        values = _property_map(properties)
        assert REQUIRED_ASROCK_PROPERTIES <= set(values)
        assert all(values[name] for name in REQUIRED_ASROCK_PROPERTIES)
    component_properties = _property_map(root["properties"])
    assert component_properties["asrock:chip-model"] == "armeabi-v7a"
    assert component_properties["asrock:build-date"] == "Tue Oct 27 01:35:20 UTC 2026"
    assert component_properties["asrock:build-id"] == "SLMAIN14"
    assert component_properties["asrock:target-product"] == "fountainhead_2k"


def test_merged_cyclonedx_fills_required_fields_for_minimal_source_boms():
    minimal_a = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"name": "part-a"}},
        "components": [],
    }
    minimal_b = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"name": "part-b"}},
        "components": [],
    }

    merged = merge_cyclonedx_boms(
        [minimal_a, minimal_b],
        partitions=["part-a", "part-b"],
        firmware_name="bundle",
    )

    _validate_with_schema(SCHEMAS / "cyclonedx" / "bom-1.6.schema.json", merged)
    metadata = merged["metadata"]
    root = metadata["component"]
    assert metadata["lifecycles"] == [{"phase": "build"}]
    assert root["name"]
    assert root["version"]
    assert root["type"] == "firmware"
    for properties in (metadata["properties"], root["properties"]):
        values = _property_map(properties)
        assert REQUIRED_ASROCK_PROPERTIES <= set(values)
        assert all(values[name] for name in REQUIRED_ASROCK_PROPERTIES)


def test_spdx3_generated_document_validates_against_official_schema():
    document = SPDX3Generator().generate(
        _sample_components(),
        firmware_path="system.img",
        firmware_hash_sha256="c" * 64,
    )

    _validate_with_schema(SCHEMAS / "spdx" / "spdx-3.0.1.schema.json", document)
    creation_info = next(
        element for element in document["@graph"] if element.get("type") == "CreationInfo"
    )
    assert "@id" in creation_info
    assert "spdxId" not in creation_info
    assert creation_info["created"].endswith("Z")
    tool = next(element for element in document["@graph"] if element.get("type") == "Tool")
    assert "software_packageVersion" not in tool
    library = next(
        element
        for element in document["@graph"]
        if element.get("type") == "software_Package" and element.get("name") == "libdemo.so"
    )
    assert "suppliedBy" not in library
    assert json.loads(library["comment"])["vendor"] == "Demo Project"


def test_merged_spdx3_validates_against_official_schema():
    generator = SPDX3Generator()
    system = generator.generate(
        _sample_components(),
        firmware_path="system.img",
        firmware_hash_sha256="1" * 64,
    )
    vendor = generator.generate(
        [_component("vendor-lib.so", "1.0.0", licenses=["MIT"])],
        firmware_path="vendor.img",
        firmware_hash_sha256="2" * 64,
    )

    merged = merge_spdx3_documents(
        [system, vendor],
        partitions=["system", "vendor"],
        firmware_name="firetv-bundle",
    )

    _validate_with_schema(SCHEMAS / "spdx" / "spdx-3.0.1.schema.json", merged)
    library = next(
        element
        for element in merged["@graph"]
        if element.get("type") == "software_Package" and element.get("name") == "libdemo.so"
    )
    assert json.loads(library["comment"])["vendor"] == "Demo Project"


def test_apk_dependency_graphs_validate_against_official_schemas():
    application = Component(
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
    native_library = Component(
        name="libexample.so",
        component_type="library",
        resolved_version="1.0",
        purl="pkg:generic/libexample.so@1.0",
        properties=[
            {
                "name": "firmware:evidence:location",
                "value": "/priv-app/App/App.apk!/lib/arm64-v8a/libexample.so",
            }
        ],
    )
    components = [application, native_library]

    cdx = CycloneDXGenerator().generate(
        components,
        firmware_path="product.img",
        firmware_hash_sha256="c" * 64,
        spec_version="1.6",
    )
    _validate_with_schema(SCHEMAS / "cyclonedx" / "bom-1.6.schema.json", cdx)
    assert cdx["dependencies"] == [
        {
            "ref": "pkg:apk/com.example.app@1.0",
            "dependsOn": ["pkg:generic/libexample.so@1.0"],
        }
    ]

    spdx = SPDX3Generator().generate(
        components,
        firmware_path="product.img",
        firmware_hash_sha256="c" * 64,
    )
    _validate_with_schema(SCHEMAS / "spdx" / "spdx-3.0.1.schema.json", spdx)


def test_spdx_2_3_schema_is_available_for_build_sbom_validation():
    document = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "minimal-build-sbom",
        "creationInfo": {
            "created": "2026-12-18T00:00:00Z",
            "creators": ["Tool: test"],
        },
    }

    _validate_with_schema(SCHEMAS / "spdx" / "spdx-2.3.schema.json", document)


def test_validation_tool_accepts_generated_documents_and_rejects_bad_metadata(
    tmp_path: Path,
):
    generator = CycloneDXGenerator()
    components = _sample_components()
    cdx_path = tmp_path / "scan.cdx.json"
    spdx_path = tmp_path / "scan.spdx3.json"
    cdx_path.write_text(
        json.dumps(
            generator.generate(
                components,
                firmware_path="system.img",
                firmware_hash_sha256="c" * 64,
                spec_version="1.6",
            )
        ),
        encoding="utf-8",
    )
    spdx_path.write_text(
        json.dumps(
            SPDX3Generator().generate(
                components,
                firmware_path="system.img",
                firmware_hash_sha256="c" * 64,
            )
        ),
        encoding="utf-8",
    )
    root = Path(__file__).resolve().parents[2]
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(root / "src")
    valid = subprocess.run(
        [sys.executable, "tools/validate_sbom.py", str(cdx_path), str(spdx_path)],
        cwd=root,
        env=environment,
        text=True,
        capture_output=True,
        check=False,
    )
    assert valid.returncode == 0, valid.stderr
    assert "OK" in valid.stdout

    invalid = json.loads(cdx_path.read_text(encoding="utf-8"))
    invalid["metadata"].pop("lifecycles")
    invalid["metadata"].pop("properties")
    invalid["metadata"]["component"].pop("version")
    invalid["metadata"]["component"].pop("properties")
    invalid_path = tmp_path / "invalid.cdx.json"
    invalid_path.write_text(json.dumps(invalid), encoding="utf-8")
    rejected = subprocess.run(
        [sys.executable, "tools/validate_sbom.py", str(invalid_path)],
        cwd=root,
        env=environment,
        text=True,
        capture_output=True,
        check=False,
    )
    assert rejected.returncode == 1
    assert "metadata.lifecycles" in rejected.stderr
    assert "metadata.component.version" in rejected.stderr
    assert "asrock:chip-model" in rejected.stderr

    invalid_spdx = json.loads(spdx_path.read_text(encoding="utf-8"))
    package = next(
        element
        for element in invalid_spdx["@graph"]
        if element.get("type") == "software_Package" and element.get("name") == "libdemo.so"
    )
    package["suppliedBy"] = "Demo Project"
    invalid_spdx_path = tmp_path / "invalid.spdx3.json"
    invalid_spdx_path.write_text(json.dumps(invalid_spdx), encoding="utf-8")
    rejected_spdx = subprocess.run(
        [sys.executable, "tools/validate_sbom.py", str(invalid_spdx_path)],
        cwd=root,
        env=environment,
        text=True,
        capture_output=True,
        check=False,
    )
    assert rejected_spdx.returncode == 1
    assert "suppliedBy" in rejected_spdx.stderr

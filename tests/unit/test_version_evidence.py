"""Canonical version-state and binary-hash evidence regressions."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile

import pytest

from firmware_scanner.android.system_scanner import AndroidSystemScanner
from firmware_scanner.cli.app import _deduplicate_components
from firmware_scanner.extraction.archive_metadata import extract_archive_metadata
from firmware_scanner.extraction.binary_inventory import BinaryInventory
from firmware_scanner.extraction.models import Component, VersionConfidence
from firmware_scanner.sbom.version_semantics import is_development_version


def _state_values(component: Component, name: str) -> list[str]:
    return [str(prop.get("value", "")) for prop in component.properties if prop.get("name") == name]


@pytest.mark.parametrize(
    "version,expected",
    [
        ("8.5.0-DEV", True),
        ("21400-GITv2.10.0-282-g5c804e556", True),
        ("2.11-devel", True),
        ("0.1.6226.0-com.amazon.device.telemetry.emitter", False),
        ("1.2.3", False),
    ],
)
def test_development_version_detection_requires_identifier_boundaries(version, expected):
    assert is_development_version(version) is expected


def test_dedup_keeps_one_canonical_state_and_records_observed_states():
    components = [
        Component(
            name="libdemo.so",
            component_type="library",
            resolved_version="14",
            versions=[VersionConfidence(version="14", confidence=0.9)],
            properties=[
                {
                    "name": "firmware:version:resolution-state",
                    "value": "estimated-parent-package",
                },
                {"name": "firmware:evidence:location", "value": "/system/lib64/libdemo.so"},
            ],
        ),
        Component(
            name="libdemo.so",
            component_type="library",
            resolved_version="14",
            versions=[VersionConfidence(version="14", confidence=0.5)],
            properties=[
                {
                    "name": "firmware:version:resolution-state",
                    "value": "unknown",
                },
                {"name": "firmware:evidence:location", "value": "/vendor/lib64/libdemo.so"},
            ],
        ),
    ]

    result = _deduplicate_components(components)

    assert len(result) == 1
    assert _state_values(result[0], "firmware:version:resolution-state") == [
        "estimated-parent-package"
    ]
    observed = json.loads(_state_values(result[0], "firmware:version:resolution-state:observed")[0])
    assert observed == ["estimated-parent-package", "unknown"]


def test_dedup_collapses_duplicate_resolution_states_without_merge():
    component = Component(
        name="libplain.so",
        resolved_version="1.2.3",
        versions=[VersionConfidence(version="1.2.3", confidence=0.9)],
        properties=[
            {"name": "firmware:version:resolution-state", "value": "exact"},
            {"name": "firmware:version:resolution-state", "value": "exact"},
        ],
    )

    result = _deduplicate_components([component])

    assert _state_values(result[0], "firmware:version:resolution-state") == ["exact"]
    assert not _state_values(result[0], "firmware:version:resolution-state:observed")


@pytest.mark.parametrize(
    "filename,payload,want",
    [
        ("curl", b"curl 8.5.0-DEV (aarch64-linux-android)\0", "8.5.0-DEV"),
        (
            "libxml2.so",
            b"21400-GITv2.10.0-282-g5c804e556\0",
            "21400-GITv2.10.0-282-g5c804e556",
        ),
    ],
)
def test_development_binary_versions_are_estimated_and_sha1_recorded(filename, payload, want):
    raw = b"\x7fELF" + b"\0" * 60 + payload
    components = BinaryInventory().extract(
        raw,
        filename,
        f"/system/lib64/{filename}",
        "application" if filename == "curl" else "library",
    )
    component = components[0]

    assert component.resolved_version == want
    assert _state_values(component, "firmware:version:resolution-state") == ["estimated"]
    assert _state_values(component, "firmware:version:kind") == ["development"]
    assert _state_values(component, "firmware:binary:sha256") == [hashlib.sha256(raw).hexdigest()]
    assert _state_values(component, "firmware:binary:sha1") == [hashlib.sha1(raw).hexdigest()]


def test_exact_binary_release_remains_exact_and_keeps_both_hashes():
    raw = b"\x7fELF" + b"\0" * 60 + b"curl 8.12.0\0"
    component = BinaryInventory().extract(raw, "curl", "/system/bin/curl", "application")[0]

    assert component.resolved_version == "8.12.0"
    assert _state_values(component, "firmware:version:resolution-state") == ["exact"]
    assert _state_values(component, "firmware:binary:sha256") == [hashlib.sha256(raw).hexdigest()]
    assert _state_values(component, "firmware:binary:sha1") == [hashlib.sha1(raw).hexdigest()]


@pytest.mark.parametrize(
    "version,want_state",
    [
        ("8.5.0-DEV", "estimated"),
        ("21400-GITv2.10.0-282-g5c804e556", "estimated"),
        ("1.2.3", "exact"),
    ],
)
def test_archive_metadata_assigns_conservative_version_state(version, want_state):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(
            "META-INF/maven/com.example/demo/pom.properties",
            f"groupId=com.example\nartifactId=demo\nversion={version}\n",
        )
    with zipfile.ZipFile(io.BytesIO(buffer.getvalue())) as archive:
        components = extract_archive_metadata(archive, "/system/app/Demo/Demo.apk")

    assert len(components) == 1
    assert _state_values(components[0], "firmware:version:resolution-state") == [want_state]


def test_buffered_apk_keeps_archive_location_and_both_hashes():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"\0" * 20)
        archive.writestr(
            "META-INF/maven/com.example/demo/pom.properties",
            "groupId=com.example\nartifactId=demo\nversion=1.2.3\n",
        )
    apk_data = buffer.getvalue()

    components = AndroidSystemScanner(object())._analyze_apk_data(
        apk_data, "/overlay/Demo/Demo.apk"
    )
    application = next(
        component for component in components if component.component_type == "application"
    )

    assert _state_values(application, "firmware:evidence:location") == ["/overlay/Demo/Demo.apk"]
    assert _state_values(application, "firmware:binary:sha256") == [
        hashlib.sha256(apk_data).hexdigest()
    ]
    assert _state_values(application, "firmware:binary:sha1") == [
        hashlib.sha1(apk_data).hexdigest()
    ]

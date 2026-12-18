"""Regression tests for normalized OSV queries and trustworthy result accounting."""

import json
import time
from pathlib import Path

from firmware_scanner.extraction.models import Component
from firmware_scanner.vuln.cache import cache_key
from firmware_scanner.vuln.matcher import VulnMatcher, _is_scannable, _normalize_name
from firmware_scanner.vuln.models import (
    ComponentVulnResult,
    FindingTier,
    Severity,
    Vulnerability,
    VulnScanResult,
)
from firmware_scanner.vuln.osv_client import OSVClient
from firmware_scanner.vuln.report_html import generate_vuln_html
from firmware_scanner.vuln.report_vex import generate_cyclonedx_vex


def _exact_component(
    name: str,
    version: str,
    *,
    purl: str = "",
    properties: list[dict[str, str]] | None = None,
) -> Component:
    props = list(properties or [])
    props.append({"name": "firmware:version:resolution-state", "value": "exact"})
    return Component(
        name=name,
        resolved_version=version,
        purl=purl or f"pkg:generic/{name}@{version}",
        properties=props,
    )


def test_normalize_name_strips_library_suffixes_and_normalizes_case():
    assert _normalize_name("Expat") == "expat"
    assert _normalize_name("FLAC") == "flac"
    assert _normalize_name("OpenSSL") == "openssl"
    assert _normalize_name("libpcap.so") == "libpcap"
    assert _normalize_name("libharfbuzz_ng.so") == "harfbuzz"
    assert _normalize_name("libfoo.so.1") == "libfoo"
    assert _normalize_name("libcrypto.so.1.1") == "openssl"


def test_vuln_scan_queries_normalized_names_for_mixed_case_and_library_components():
    components = [
        _exact_component("Expat", "2.2.6"),
        _exact_component("FLAC", "1.3.2"),
        _exact_component("libpcap.so", "1.10.3"),
        _exact_component("libharfbuzz_ng.so", "6.0.0"),
    ]
    queries = []

    class RecordingClient:
        def check_cache_freshness(self):
            return True, 0.0

        def query_with_cache(self, requested):
            queries.extend(requested)
            return [[] for _ in requested]

        def parse_vulns(self, *_args, **_kwargs):
            return []

    VulnMatcher(client=RecordingClient()).scan(components)

    assert [(query["name"], query["version"], query["ecosystem"]) for query in queries] == [
        ("expat", "2.2.6", ""),
        ("flac", "1.3.2", ""),
        ("libpcap", "1.10.3", ""),
        ("harfbuzz", "6.0.0", ""),
    ]


def test_parse_vulns_matches_maven_coordinates_using_component_purl():
    advisory = {
        "id": "GHSA-test-commons-lang",
        "summary": "Uncontrolled recursion in Commons Lang",
        "affected": [
            {
                "package": {
                    "name": "org.apache.commons:commons-lang3",
                    "ecosystem": "Maven",
                    "purl": "pkg:maven/org.apache.commons/commons-lang3",
                },
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "3.0"}, {"fixed": "3.18.0"}],
                    }
                ],
            }
        ],
    }

    parsed = OSVClient().parse_vulns(
        [advisory],
        comp_version="3.4",
        comp_name="commons-lang3",
        ecosystem="Maven",
        target_name="commons-lang3",
        component_purl="pkg:maven/org.apache.commons/commons-lang3@3.4",
    )

    assert [item.id for item in parsed] == ["GHSA-test-commons-lang"]


def test_parse_vulns_rejects_different_maven_group_for_same_artifact():
    advisory = {
        "id": "GHSA-test-wrong-group",
        "affected": [
            {
                "package": {
                    "name": "org.example:commons-lang3",
                    "ecosystem": "Maven",
                    "purl": "pkg:maven/org.example/commons-lang3",
                },
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "3.0"}, {"fixed": "3.18.0"}],
                    }
                ],
            }
        ],
    }

    parsed = OSVClient().parse_vulns(
        [advisory],
        comp_version="3.4",
        comp_name="commons-lang3",
        ecosystem="Maven",
        target_name="commons-lang3",
        component_purl="pkg:maven/org.apache.commons/commons-lang3@3.4",
    )

    assert parsed == []


def test_vuln_scan_deduplicates_queries_by_full_purl_not_artifact_name():
    components = [
        Component(
            name="core",
            resolved_version="1.0.0",
            purl="pkg:maven/com.example.one/core@1.0.0",
            properties=[
                {"name": "firmware:version:resolution-state", "value": "exact"},
            ],
        ),
        Component(
            name="core",
            resolved_version="1.0.0",
            purl="pkg:maven/com.example.two/core@1.0.0",
            properties=[
                {"name": "firmware:version:resolution-state", "value": "exact"},
            ],
        ),
    ]
    queries = []

    class RecordingClient:
        def check_cache_freshness(self):
            return True, 0.0

        def query_with_cache(self, requested):
            queries.extend(requested)
            return [[] for _ in requested]

        def parse_vulns(self, *_args, **_kwargs):
            return []

    VulnMatcher(client=RecordingClient()).scan(components)

    assert [query["purl"] for query in queries] == [
        "pkg:maven/com.example.one/core@1.0.0",
        "pkg:maven/com.example.two/core@1.0.0",
    ]


def test_unclassified_structured_maven_component_is_scannable():
    component = Component(
        name="com.google.android.gms:play-services-basement",
        resolved_version="17.5.0",
        purl="pkg:maven/com.google.android.gms/play-services-basement@17.5.0",
        properties=[
            {"name": "firmware:version:resolution-state", "value": "unclassified"},
        ],
    )

    assert _is_scannable(component) is True


def test_unclassified_generic_or_development_component_is_not_scannable():
    generic = Component(
        name="libfoo.so",
        resolved_version="1.2.3",
        purl="pkg:generic/libfoo.so@1.2.3",
        properties=[
            {"name": "firmware:version:resolution-state", "value": "unclassified"},
        ],
    )
    development = Component(
        name="com.example:demo",
        resolved_version="2.0-SNAPSHOT",
        purl="pkg:maven/com.example/demo@2.0-SNAPSHOT",
        properties=[
            {"name": "firmware:version:resolution-state", "value": "unclassified"},
        ],
    )

    assert _is_scannable(generic) is False
    assert _is_scannable(development) is False


def test_parse_vulns_marks_structured_maven_match_as_high_confidence():
    advisory = {
        "id": "GHSA-test-commons-lang",
        "affected": [
            {
                "package": {
                    "name": "org.apache.commons:commons-lang3",
                    "ecosystem": "Maven",
                    "purl": "pkg:maven/org.apache.commons/commons-lang3",
                },
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "3.0"}, {"fixed": "3.18.0"}],
                    }
                ],
            }
        ],
    }

    parsed = OSVClient().parse_vulns(
        [advisory],
        comp_version="3.4",
        comp_name="commons-lang3",
        ecosystem="Maven",
        target_name="commons-lang3",
        component_purl="pkg:maven/org.apache.commons/commons-lang3@3.4",
    )

    assert [item.match_tier for item in parsed] == [FindingTier.HIGH_CONFIDENCE]


def test_parse_vulns_marks_distribution_advisory_as_distribution_candidate():
    advisory = {
        "id": "ALPINE-CVE-2024-0001",
        "affected": [
            {
                "package": {"name": "libfoo", "ecosystem": "Alpine:v3.20"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "1.2.0"}],
                    }
                ],
            }
        ],
    }

    parsed = OSVClient().parse_vulns(
        [advisory],
        comp_version="1.1.0",
        comp_name="libfoo.so",
        target_name="libfoo",
        component_purl="pkg:generic/libfoo.so@1.1.0",
    )

    assert [item.match_tier for item in parsed] == [FindingTier.DISTRIBUTION_CANDIDATE]


def test_parse_vulns_prefers_high_confidence_for_same_cve_group():
    distro = {
        "id": "DEBIAN-CVE-2024-1111",
        "affected": [
            {
                "package": {"name": "org.apache.commons:commons-lang3", "ecosystem": "Debian:12"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "3.18.0-1"}],
                    }
                ],
            }
        ],
    }
    structured = {
        "id": "GHSA-test-lang",
        "aliases": ["CVE-2024-1111"],
        "affected": [
            {
                "package": {
                    "name": "org.apache.commons:commons-lang3",
                    "ecosystem": "Maven",
                    "purl": "pkg:maven/org.apache.commons/commons-lang3",
                },
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "3.0"}, {"fixed": "3.18.0"}],
                    }
                ],
            }
        ],
    }

    parsed = OSVClient().parse_vulns(
        [distro, structured],
        comp_version="3.4",
        comp_name="commons-lang3",
        ecosystem="Maven",
        target_name="commons-lang3",
        component_purl="pkg:maven/org.apache.commons/commons-lang3@3.4",
    )

    assert [item.id for item in parsed] == ["CVE-2024-1111"]
    assert parsed[0].match_tier == FindingTier.HIGH_CONFIDENCE


def test_generic_elf_does_not_become_high_confidence_from_structured_package_match():
    advisory = {
        "id": "PYSEC-TEST-1",
        "aliases": ["CVE-2024-2222"],
        "affected": [
            {
                "package": {
                    "name": "lmdb",
                    "ecosystem": "PyPI",
                    "purl": "pkg:pypi/lmdb",
                },
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "0.97"}],
                    }
                ],
            }
        ],
    }

    parsed = OSVClient().parse_vulns(
        [advisory],
        comp_version="0.96",
        comp_name="lmdb.so",
        target_name="lmdb",
        component_purl="pkg:generic/lmdb.so@0.96",
    )

    assert [item.id for item in parsed] == ["CVE-2024-2222"]
    assert parsed[0].match_tier == FindingTier.DISTRIBUTION_CANDIDATE


def test_vuln_scan_counts_high_confidence_and_distribution_candidate_findings():
    components = [
        Component(
            name="commons-lang3",
            resolved_version="3.4",
            purl="pkg:maven/org.apache.commons/commons-lang3@3.4",
            properties=[
                {"name": "firmware:version:resolution-state", "value": "exact"},
            ],
        ),
        _exact_component("libfoo.so", "1.1.0"),
    ]
    maven_advisory = {
        "id": "GHSA-test-commons-lang",
        "affected": [
            {
                "package": {
                    "name": "org.apache.commons:commons-lang3",
                    "ecosystem": "Maven",
                    "purl": "pkg:maven/org.apache.commons/commons-lang3",
                },
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "3.0"}, {"fixed": "3.18.0"}],
                    }
                ],
            }
        ],
    }
    distro_advisory = {
        "id": "ALPINE-CVE-2024-0001",
        "affected": [
            {
                "package": {"name": "libfoo", "ecosystem": "Alpine:v3.20"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "1.2.0"}],
                    }
                ],
            }
        ],
    }

    class StaticClient(OSVClient):
        def check_cache_freshness(self):
            return True, 0.0

        def query_with_cache(self, queries):
            return [
                [maven_advisory] if query.get("purl") else [distro_advisory] for query in queries
            ]

    result = VulnMatcher(client=StaticClient()).scan(components)

    assert result.total_vulnerabilities == 2
    assert result.unique_vulnerability_count == 2
    assert result.high_confidence_finding_count == 1
    assert result.distribution_candidate_finding_count == 1


def _distro_advisory(package_name: str, advisory_id: str, fixed_version: str) -> dict:
    return {
        "id": advisory_id,
        "affected": [
            {
                "package": {"name": package_name, "ecosystem": "Alpine:v3.20"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": fixed_version}],
                    }
                ],
            }
        ],
    }


def test_vuln_scan_deduplicates_identical_components_and_aggregates_evidence():
    duplicate_properties = [
        {"name": "firmware:version:resolution-state", "value": "exact"},
        {"name": "firmware:partition", "value": "system"},
        {
            "name": "firmware:evidence:location",
            "value": "/system/lib/libdemo.so",
        },
    ]
    component_a = Component(
        name="libdemo.so",
        resolved_version="1.0.0",
        purl="pkg:generic/libdemo.so@1.0.0",
        properties=list(duplicate_properties),
    )
    component_b = Component(
        name="libdemo.so",
        resolved_version="1.0.0",
        purl="pkg:generic/libdemo.so@1.0.0",
        properties=[
            {"name": "firmware:version:resolution-state", "value": "exact"},
            {"name": "firmware:partition", "value": "product"},
            {
                "name": "firmware:evidence:location",
                "value": "/product/lib/libdemo.so",
            },
        ],
    )
    other = _exact_component("libother.so", "2.0.0")
    advisory = _distro_advisory("libdemo", "ALPINE-CVE-2024-0001", "1.2.0")

    class StaticClient(OSVClient):
        def check_cache_freshness(self):
            return True, 0.0

        def query_with_cache(self, queries):
            return [[advisory] if query["name"] == "libdemo" else [] for query in queries]

    result = VulnMatcher(client=StaticClient()).scan([component_a, component_b, other])

    assert result.total_component_occurrences == 3
    assert result.total_components_scanned == 2
    assert result.duplicate_component_records == 1
    assert result.total_vulnerabilities == 1
    assert result.unique_vulnerability_count == 1
    assert len(result.results) == 2

    demo = next(row for row in result.results if row.component_name == "libdemo.so")
    assert demo.component_occurrences == 2
    assert demo.evidence_locations == [
        "/product/lib/libdemo.so",
        "/system/lib/libdemo.so",
    ]
    assert demo.partitions == ["product", "system"]


def test_vuln_scan_keeps_component_results_but_counts_shared_advisory_once():
    components = [
        _exact_component("libfoo.so", "1.1.0"),
        Component(
            name="libfoo",
            resolved_version="1.1.0",
            purl="pkg:generic/libfoo@1.1.0",
            properties=[
                {"name": "firmware:version:resolution-state", "value": "exact"},
            ],
        ),
    ]
    advisory = _distro_advisory("libfoo", "ALPINE-CVE-2024-0001", "1.2.0")

    class StaticClient(OSVClient):
        def check_cache_freshness(self):
            return True, 0.0

        def query_with_cache(self, queries):
            return [[advisory] for _ in queries]

    result = VulnMatcher(client=StaticClient()).scan(components)

    assert len(result.results) == 2
    assert result.total_vulnerabilities == 2
    assert result.unique_vulnerability_count == 1


def test_html_report_displays_confidence_tiers_and_counts():
    result = VulnScanResult(
        firmware_path="/tmp/firmware.img",
        total_component_occurrences=2,
        total_components_scanned=2,
        total_vulnerabilities=2,
        unique_vulnerability_count=2,
        high_confidence_finding_count=1,
        distribution_candidate_finding_count=1,
        results=[
            ComponentVulnResult(
                component_name="commons-lang3",
                component_version="3.4",
                vulnerabilities=[
                    Vulnerability(
                        id="GHSA-test-commons-lang",
                        severity=Severity.HIGH,
                        match_tier=FindingTier.HIGH_CONFIDENCE,
                    )
                ],
            ),
            ComponentVulnResult(
                component_name="libfoo.so",
                component_version="1.1.0",
                vulnerabilities=[
                    Vulnerability(
                        id="CVE-2024-0001",
                        severity=Severity.HIGH,
                        match_tier=FindingTier.DISTRIBUTION_CANDIDATE,
                    )
                ],
            ),
        ],
    )

    html = generate_vuln_html(result)

    assert "High-confidence" in html
    assert "Distribution candidate" in html
    assert "Scanned 2 unique component versions" in html


def test_vex_marks_mixed_match_tiers_when_same_advisory_spans_different_evidence():
    result = VulnScanResult(
        total_vulnerabilities=2,
        results=[
            ComponentVulnResult(
                component_name="libfoo",
                component_version="1.1.0",
                purl="pkg:generic/libfoo@1.1.0",
                vulnerabilities=[
                    Vulnerability(
                        id="CVE-2024-0001",
                        severity=Severity.HIGH,
                        match_tier=FindingTier.HIGH_CONFIDENCE,
                    )
                ],
            ),
            ComponentVulnResult(
                component_name="libfoo.so",
                component_version="1.1.0",
                purl="pkg:generic/libfoo.so@1.1.0",
                vulnerabilities=[
                    Vulnerability(
                        id="CVE-2024-0001",
                        severity=Severity.HIGH,
                        match_tier=FindingTier.DISTRIBUTION_CANDIDATE,
                    )
                ],
            ),
        ],
    )

    vex = json.loads(generate_cyclonedx_vex(result))
    properties = {
        item["name"]: item["value"] for item in vex["vulnerabilities"][0].get("properties", [])
    }

    assert properties["firmware:vulnerability:match-tier"] == "mixed"


def test_query_cache_validates_stored_query_before_reusing_result(tmp_path: Path):
    client = OSVClient(cache_dir=tmp_path)
    key = cache_key(name="expat", version="2.2.6", ecosystem="")
    entry_path = tmp_path / "entries" / f"{key}.json"
    entry_path.parent.mkdir()
    entry_path.write_text(
        json.dumps(
            {
                "fetched_at": time.time(),
                "vulns": [{"id": "CACHE-MATCH"}],
                "query": {"name": "expat", "version": "2.2.6", "ecosystem": ""},
            }
        ),
        encoding="utf-8",
    )

    matching = client.query_with_cache([{"name": "expat", "version": "2.2.6", "ecosystem": ""}])
    assert matching == [[{"id": "CACHE-MATCH"}]]

    entry_path.write_text(
        json.dumps(
            {
                "fetched_at": time.time(),
                "vulns": [],
                "query": {"name": "Expat", "version": "2.2.6", "ecosystem": ""},
            }
        ),
        encoding="utf-8",
    )
    calls = []

    def fake_batch(queries):
        calls.append(queries)
        return [[{"id": "FRESH-RESULT"}] for _ in queries]

    client._fetch_batch_from_api = fake_batch
    refreshed = client.query_with_cache([{"name": "expat", "version": "2.2.6", "ecosystem": ""}])

    assert calls == [[{"name": "expat", "version": "2.2.6", "ecosystem": ""}]]
    assert refreshed == [[{"id": "FRESH-RESULT"}]]


def test_vex_omits_empty_firmware_hash_when_input_has_no_root_hash():
    result = VulnScanResult(
        firmware_path="firmware.img",
        firmware_sha256="",
        results=[
            ComponentVulnResult(
                component_name="libfoo.so",
                component_version="1.1.0",
                purl="pkg:generic/libfoo.so@1.1.0",
            )
        ],
    )

    vex = json.loads(generate_cyclonedx_vex(result))

    assert "hashes" not in vex["metadata"]["component"]

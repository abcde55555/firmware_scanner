"""CycloneDX SBOM generation with enterprise platform and ATV-SBOM metadata compatibility."""

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from firmware_scanner import __version__

from ..extraction.models import Component
from .license_compliance import audit_firmware_licenses, normalize_license
from .relationships import (
    apk_archive_path,
    component_evidence_locations,
    is_apk_archive_location,
    is_embedded_apk_member_location,
)
from .version_semantics import component_package_url, component_release_version


def _valid_hex_hash(value: str, allowed_lengths: set[int]) -> bool:
    text = str(value or "").strip()
    return (
        len(text) in allowed_lengths
        and all(character in "0123456789abcdefABCDEF" for character in text)
    )


def _compact_stats(stats: dict[str, Any]) -> dict[str, Any]:
    """Keep bounded counters in BOM metadata and drop detailed evidence rows."""
    compact: dict[str, Any] = {}
    for key, value in stats.items():
        if value is None:
            continue
        if isinstance(value, (str, int, float, bool)):
            compact[key] = value
        elif key == "errors" and isinstance(value, list):
            compact["error_count"] = len(value)
        elif key == "notice_license_attribution" and isinstance(value, dict):
            compact[key] = _compact_stats(value)
    return compact


def _compact_coverage(coverage: dict[str, Any]) -> dict[str, Any]:
    """Keep bounded coverage counters, limit flags and skip examples."""
    compact: dict[str, Any] = {}
    for key, value in coverage.items():
        if isinstance(value, (str, int, float, bool)) or value is None:
            compact[key] = value
        elif isinstance(value, dict):
            compact[key] = {
                str(inner_key): inner_value
                for inner_key, inner_value in value.items()
                if isinstance(inner_value, (str, int, float, bool))
            }
        elif isinstance(value, list):
            compact[key] = value[:20]
    return compact


class CycloneDXGenerator:
    DEFAULT_SPEC_VERSION = "1.6"

    def generate(
        self,
        components: list[Component],
        firmware_path: str,
        firmware_hash_sha256: str,
        firmware_hash_md5: str = "",
        arch_info: str = "",
        detected_rtos: str = "",
        analysis_warnings: list[str] | None = None,
        vulnerabilities: list[dict[str, Any]] | None = None,
        build_info: dict[str, Any] | None = None,
        spec_version: str = "1.6",
    ) -> dict[str, Any]:
        meta = self._build_metadata(
            firmware_path,
            firmware_hash_sha256,
            firmware_hash_md5,
            arch_info,
            detected_rtos,
            build_info=build_info,
        )

        # License compliance audit summary
        audit_report = audit_firmware_licenses(components)
        if "properties" not in meta:
            meta["properties"] = []
        meta["properties"].append({
            "name": "compliance:license:status",
            "value": audit_report.status,
        })
        meta["properties"].append({
            "name": "compliance:license:issues_count",
            "value": str(len(audit_report.compliance_issues)),
        })

        cdx_components = self._components_to_cdx(components, spec_version)
        bom: dict[str, Any] = {
            "bomFormat": "CycloneDX",
            "specVersion": spec_version,
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": meta,
            "components": cdx_components,
        }
        dependencies = self._build_declared_dependencies(
            components,
            spec_version,
            cdx_components=cdx_components,
        )
        if dependencies:
            bom["dependencies"] = dependencies

        if vulnerabilities:
            bom["vulnerabilities"] = vulnerabilities

        return bom

    def _build_declared_dependencies(
        self,
        components: list[Component],
        spec_version: str,
        *,
        cdx_components: list[dict[str, Any]] | None = None,
    ) -> list[dict]:
        """Emit unambiguous ELF edges plus observed APK-to-embedded-component edges."""
        if cdx_components is None or len(cdx_components) != len(components):
            cdx_components = self._components_to_cdx(components, spec_version)
        refs = [str(component.get("bom-ref") or "") for component in cdx_components]
        refs_by_soname: dict[str, set[str]] = {}
        refs_by_apk_path: dict[str, set[str]] = {}
        for component, ref in zip(components, refs, strict=True):
            sonames = {
                str(prop.get("value"))
                for prop in component.properties
                if prop.get("name") == "firmware:elf:soname" and prop.get("value")
            }
            for soname in sonames:
                refs_by_soname.setdefault(soname, set()).add(ref)
            for location in component_evidence_locations(component):
                if not is_apk_archive_location(location):
                    continue
                apk_path = apk_archive_path(location)
                if apk_path:
                    refs_by_apk_path.setdefault(apk_path.casefold(), set()).add(ref)

        dependency_targets: dict[str, set[str]] = {}
        for component, ref in zip(components, refs, strict=True):
            needed = {
                str(prop.get("value"))
                for prop in component.properties
                if prop.get("name") == "firmware:elf:needed" and prop.get("value")
            }
            targets = sorted({
                next(iter(refs_by_soname[soname]))
                for soname in needed
                if len(refs_by_soname.get(soname, ())) == 1
            })
            if targets:
                dependency_targets.setdefault(ref, set()).update(targets)
            for location in component_evidence_locations(component):
                if not is_embedded_apk_member_location(location):
                    continue
                apk_path = apk_archive_path(location)
                if not apk_path:
                    continue
                for parent_ref in refs_by_apk_path.get(apk_path.casefold(), ()):
                    if parent_ref != ref:
                        dependency_targets.setdefault(parent_ref, set()).add(ref)
        return [
            {"ref": ref, "dependsOn": sorted(targets)}
            for ref, targets in sorted(dependency_targets.items())
            if targets
        ]

    def _components_to_cdx(
        self,
        components: list[Component],
        spec_version: str,
    ) -> list[dict[str, Any]]:
        """Serialize components with deterministic unique ``bom-ref`` values."""
        used_refs: set[str] = set()
        cdx_components: list[dict[str, Any]] = []
        for component in components:
            cdx_component = self._component_to_cdx(component, spec_version=spec_version)
            base_ref = str(cdx_component["bom-ref"])
            ref = base_ref
            occurrence = 1
            while ref in used_refs:
                occurrence += 1
                ref = f"{base_ref}#{occurrence}"
            used_refs.add(ref)
            cdx_component["bom-ref"] = ref
            cdx_components.append(cdx_component)
        return cdx_components

    def _build_metadata(
        self,
        firmware_path: str,
        sha256: str,
        md5: str,
        arch_info: str,
        detected_rtos: str,
        build_info: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        info = build_info or {}
        now_iso = datetime.now(timezone.utc).isoformat()
        all_props = info.get("all_properties") or {}

        # 1. Target product name
        target_product = (
            info.get("target_product")
            or all_props.get("ro.build.product")
            or all_props.get("ro.product.device")
            or all_props.get("ro.product.system.device")
            or all_props.get("ro.product.system.name")
            or (Path(firmware_path).stem if firmware_path else "")
            or "waydroid_tv_x86_64"
        )

        # 2. Build ID / version
        build_id = (
            info.get("build_id")
            or all_props.get("ro.build.id")
            or all_props.get("ro.system.build.id")
            or all_props.get("ro.build.display.id")
            or info.get("version")
            or "1.0.0"
        )

        # 3. Build Date
        build_date = (
            info.get("build_date")
            or all_props.get("ro.build.date")
            or all_props.get("ro.system.build.date")
            or all_props.get("ro.build.date.utc")
            or now_iso
        )

        # 4. Chip model
        chip_model = (
            info.get("chip_model")
            or all_props.get("ro.board.platform")
            or all_props.get("ro.hardware")
            or all_props.get("ro.product.cpu.abi")
            or all_props.get("ro.product.board")
            or (arch_info.split()[0] if arch_info else "x86_64")
        )

        root_hashes: list[dict[str, str]] = []
        if _valid_hex_hash(sha256, {32, 40, 64, 96, 128}):
            root_hashes.append({"alg": "SHA-256", "content": sha256})
        if _valid_hex_hash(md5, {32}):
            root_hashes.append({"alg": "MD5", "content": md5})

        root_component: dict[str, Any] = {
            "bom-ref": f"firmware-{target_product}-{build_id}",
            "type": "firmware",
            "name": target_product,
            "version": build_id,
        }
        if root_hashes:
            root_component["hashes"] = root_hashes

        metadata: dict[str, Any] = {
            "timestamp": now_iso,
            "lifecycles": [
                {
                    "phase": "build"
                }
            ],
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "firmware-scanner",
                        "version": __version__,
                        "publisher": "Firmware Security Team",
                    }
                ]
            },
            "component": root_component,
        }

        props = [
            # Mandatory ASRock ATV-SBOM platform properties
            {"name": "asrock:chip-model", "value": str(chip_model)},
            {"name": "asrock:build-date", "value": str(build_date)},
            {"name": "asrock:build-id", "value": str(build_id)},
            {"name": "asrock:target-product", "value": str(target_product)},
        ]

        if arch_info:
            props.append({"name": "firmware:architecture", "value": arch_info})
        if detected_rtos:
            props.append({"name": "firmware:rtos", "value": detected_rtos})
        if info.get("version"):
            props.append({"name": "android:version", "value": str(info["version"])})
        if info.get("security_patch"):
            props.append({"name": "android:security_patch", "value": str(info["security_patch"])})
        if info.get("build_fingerprint"):
            props.append({"name": "android:build_fingerprint", "value": str(info["build_fingerprint"])})
        if info.get("database_stats"):
            props.append({
                "name": "firmware:database:stats",
                "value": json.dumps(
                    _compact_stats(info["database_stats"]),
                    sort_keys=True,
                ),
            })
        if info.get("database_provenance"):
            props.append({
                "name": "firmware:database:provenance",
                "value": json.dumps(info["database_provenance"], sort_keys=True),
            })
        if info.get("analysis_stats"):
            props.append({
                "name": "firmware:analysis:stats",
                "value": json.dumps(
                    _compact_stats(info["analysis_stats"]),
                    sort_keys=True,
                ),
            })
        if info.get("coverage"):
            props.append({
                "name": "firmware:coverage",
                "value": json.dumps(
                    _compact_coverage(info["coverage"]),
                    sort_keys=True,
                ),
            })
        if info.get("family_provenance_stats"):
            props.append({
                "name": "firmware:family-provenance:stats",
                "value": json.dumps(
                    _compact_stats(info["family_provenance_stats"]),
                    sort_keys=True,
                ),
            })
        if info.get("provenance_stats"):
            props.append({
                "name": "firmware:provenance:stats",
                "value": json.dumps(
                    _compact_stats(info["provenance_stats"]),
                    sort_keys=True,
                ),
            })
        if info.get("license_stats"):
            props.append({
                "name": "firmware:license:stats",
                "value": json.dumps(
                    _compact_stats(info["license_stats"]),
                    sort_keys=True,
                ),
            })
        rules = info.get("rules")
        if rules:
            if rules.get("release"):
                props.append({
                    "name": "firmware:rules:release",
                    "value": str(rules["release"]),
                })
            if rules.get("lock_sha256"):
                props.append({
                    "name": "firmware:rules:lock-sha256",
                    "value": str(rules["lock_sha256"]),
                })

        metadata["properties"] = props
        # Also populate properties on metadata.component for platforms inspecting the root component
        metadata["component"]["properties"] = list(props)
        return metadata

    def _component_to_cdx(self, comp: Component, spec_version: str = "1.5") -> dict[str, Any]:
        cdx_type = self._map_component_type(comp.component_type, spec_version=spec_version)

        ver = component_release_version(comp)
        purl = component_package_url(comp)
        bom_ref = purl or (f"pkg:generic/{comp.name}@{ver}" if ver else f"pkg:generic/{comp.name}")

        cdx_comp: dict[str, Any] = {
            "bom-ref": bom_ref,
            "type": cdx_type,
            "name": comp.name,
        }

        # For Maven components, separate group and name per CycloneDX specification
        if comp.purl and comp.purl.startswith("pkg:maven/"):
            purl_body = comp.purl.split("pkg:maven/", 1)[1].split("?", 1)[0]
            path_part = purl_body.partition("@")[0]
            if "/" in path_part:
                grp, art = path_part.rsplit("/", 1)
                if grp and art:
                    cdx_comp["group"] = grp
                    cdx_comp["name"] = art
        elif ":" in comp.name and not comp.name.startswith(("cpe:", "pkg:", "framework/")):
            parts = comp.name.split(":", 1)
            if all(parts):
                cdx_comp["group"] = parts[0]
                cdx_comp["name"] = parts[1]

        if ver:
            cdx_comp["version"] = ver
        elif spec_version == "1.5":
            # For CycloneDX 1.5 enterprise platforms (e.g. atv-sbom-3), every component
            # must have a non-empty version so platforms do not drop unversioned components.
            cdx_comp["version"] = "unknown"

        if comp.vendor:
            cdx_comp["publisher"] = comp.vendor

        if purl:
            cdx_comp["purl"] = purl

        if comp.cpe:
            cdx_comp["cpe"] = comp.cpe

        if comp.licenses:
            cdx_lics = []
            for lic in comp.licenses:
                norm = normalize_license(lic)
                if any(op in norm for op in (" AND ", " OR ", " WITH ")):
                    cdx_lics.append({"expression": norm})
                elif norm.lower() in ("proprietary", "unknown", "custom", "commercial"):
                    cdx_lics.append({"license": {"name": norm}})
                else:
                    cdx_lics.append({"license": {"id": norm}})
            cdx_comp["licenses"] = cdx_lics

        if comp.description:
            cdx_comp["description"] = comp.description

        # Evidence from analysis
        evidence_props = []
        if comp.versions:
            methods = sorted({v.method.value for v in comp.versions})
            max_confidence = max((v.confidence for v in comp.versions), default=0)
            evidence_props.append({"name": "analysis:confidence", "value": f"{max_confidence:.2f}"})
            evidence_props.append({"name": "analysis:methods", "value": ",".join(methods)})

            # Include top evidence strings
            evidences = [v.evidence for v in comp.versions if v.evidence][:3]
            if evidences:
                evidence_props.append({"name": "analysis:evidence", "value": " | ".join(evidences)})

        combined_props = []
        # If in 1.5 mode and original type was crypto or ml model, record it in properties
        if spec_version == "1.5" and comp.component_type in ("cryptographic-asset", "machine-learning-model"):
            combined_props.append({"name": "cdx:extendedType", "value": comp.component_type})

        if getattr(comp, "properties", None):
            combined_props.extend(comp.properties)
        combined_props.extend(evidence_props)
        if combined_props:
            cdx_comp["properties"] = combined_props

        if spec_version >= "1.6":
            if getattr(comp, "crypto_properties", None):
                cdx_comp["cryptoProperties"] = comp.crypto_properties

            if getattr(comp, "model_card", None):
                cdx_comp["modelCard"] = comp.model_card

        return cdx_comp

    def _map_component_type(self, comp_type: str, spec_version: str = "1.5") -> str:
        if spec_version == "1.5":
            if comp_type == "cryptographic-asset":
                return "library"
            elif comp_type == "machine-learning-model":
                return "file"

        mapping = {
            "operating-system": "operating-system",
            "library": "library",
            "application": "application",
            "firmware": "firmware",
            "framework": "framework",
            "device": "device",
            "file": "file",
            "cryptographic-asset": "cryptographic-asset",
            "machine-learning-model": "machine-learning-model",
        }
        return mapping.get(comp_type, "library")

    def to_json(self, bom: dict[str, Any], indent: int = 2) -> str:
        return json.dumps(bom, indent=indent, ensure_ascii=False)

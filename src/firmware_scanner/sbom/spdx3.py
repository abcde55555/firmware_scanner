"""SPDX 3.0.1 SBOM generation in JSON-LD format."""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from firmware_scanner import __version__

from ..extraction.models import Component
from .license_compliance import normalize_license
from .relationships import (
    apk_archive_path,
    is_apk_archive_location,
    is_embedded_apk_member_location,
)
from .version_semantics import component_package_url, component_release_version

_LICENSE_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+-]*$")
_NON_SPDX_LICENSES = {
    "",
    "unknown",
    "noassertion",
    "none",
    "custom",
    "proprietary",
    "commercial",
}


class SPDX3Generator:
    SPEC_VERSION = "3.0.1"
    CONTEXT_URL = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"

    def generate(
        self,
        components: list[Component],
        firmware_path: str,
        firmware_hash_sha256: str,
        firmware_hash_md5: str = "",
        arch_info: str = "",
        detected_rtos: str = "",
        analysis_warnings: list[str] | None = None,
        coverage: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Generate an SPDX 3.0.1 JSON-LD Document graph."""
        clean_fw_name = Path(firmware_path).name or "firmware"
        doc_seed = f"{firmware_hash_sha256.lower()}:{clean_fw_name}"
        doc_uuid = str(
            uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"firmware-scanner:spdx3-document:{doc_seed}",
            )
        )
        created_time = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        creation_info_id = f"urn:spdx:creationinfo:{doc_uuid}"
        tool_id = f"urn:spdx:tool:firmware-scanner-{__version__}"
        doc_id = f"urn:spdx:doc:{doc_uuid}"
        root_package_id = f"urn:spdx:pkg:firmware-{doc_uuid}"

        graph: list[dict[str, Any]] = []

        # 1. CreationInfo
        creation_info: dict[str, Any] = {
            "type": "CreationInfo",
            "@id": creation_info_id,
            "specVersion": self.SPEC_VERSION,
            "created": created_time,
            "createdBy": [tool_id],
        }
        graph.append(creation_info)

        # 2. Tool definition
        tool_elem: dict[str, Any] = {
            "type": "Tool",
            "spdxId": tool_id,
            "creationInfo": creation_info_id,
            "name": "firmware-scanner",
            "comment": f"firmware-scanner {__version__}",
        }
        graph.append(tool_elem)

        # 3. Root SpdxDocument
        spdx_doc: dict[str, Any] = {
            "type": "SpdxDocument",
            "spdxId": doc_id,
            "creationInfo": creation_info_id,
            "name": f"SPDX 3.0.1 Document for {clean_fw_name}",
            "profileConformance": ["core", "software", "simpleLicensing"],
            "rootElement": [root_package_id],
        }
        if analysis_warnings:
            spdx_doc["summary"] = "; ".join(analysis_warnings[:10])
        graph.append(spdx_doc)

        # 4. Root Firmware Package
        root_hashes: list[dict[str, Any]] = [
            {
                "type": "Hash",
                "algorithm": "sha256",
                "hashValue": firmware_hash_sha256.lower(),
            }
        ]
        if firmware_hash_md5:
            root_hashes.append(
                {
                    "type": "Hash",
                    "algorithm": "md5",
                    "hashValue": firmware_hash_md5.lower(),
                }
            )

        root_pkg: dict[str, Any] = {
            "type": "software_Package",
            "spdxId": root_package_id,
            "creationInfo": creation_info_id,
            "name": clean_fw_name,
            "software_primaryPurpose": "firmware",
            "verifiedUsing": root_hashes,
        }
        if arch_info or detected_rtos:
            desc_parts = []
            if arch_info:
                desc_parts.append(f"Architecture: {arch_info}")
            if detected_rtos:
                desc_parts.append(f"OS/RTOS: {detected_rtos}")
            root_pkg["description"] = " | ".join(desc_parts)
        if coverage:
            root_pkg["comment"] = json.dumps({"coverage": coverage}, sort_keys=True)

        graph.append(root_pkg)

        # 5. Relationship: Document describes root package
        doc_rel: dict[str, Any] = {
            "type": "Relationship",
            "spdxId": self._relationship_id(doc_uuid, "describes", doc_id, [root_package_id]),
            "creationInfo": creation_info_id,
            "relationshipType": "describes",
            "from": doc_id,
            "to": [root_package_id],
        }
        graph.append(doc_rel)

        # 6. Components, file evidence, and license expressions
        component_occurrences: dict[str, int] = {}
        license_elements: dict[str, dict[str, Any]] = {}
        apk_package_ids: dict[str, set[str]] = {}
        embedded_package_refs: list[tuple[str, str]] = []
        for comp in components:
            purl = component_package_url(comp)
            release_version = component_release_version(comp)
            package_key = f"{comp.name}|{comp.component_type}|{release_version}|{purl}|{comp.cpe}"
            occurrence = component_occurrences.get(package_key, 0)
            component_occurrences[package_key] = occurrence + 1
            pkg_uuid = str(
                uuid.uuid5(
                    uuid.NAMESPACE_URL,
                    f"{doc_uuid}:package:{package_key}:{occurrence}",
                )
            )
            pkg_id = f"urn:spdx:pkg:{pkg_uuid}"

            evidence_locations = self._property_values(comp, "firmware:evidence:location")
            for location in evidence_locations:
                if is_apk_archive_location(location):
                    apk_path = apk_archive_path(location)
                    if apk_path:
                        apk_package_ids.setdefault(apk_path.casefold(), set()).add(pkg_id)
                if is_embedded_apk_member_location(location):
                    apk_path = apk_archive_path(location)
                    if apk_path:
                        embedded_package_refs.append((apk_path.casefold(), pkg_id))
            sha256_values = self._property_values(comp, "firmware:binary:sha256")
            sha1_values = self._property_values(comp, "firmware:binary:sha1")
            ambiguous_hashes = len(sha256_values) > 1 or len(sha1_values) > 1
            binary_hashes_missing = not (sha256_values or sha1_values) or ambiguous_hashes
            valid_licenses = []
            unmapped_licenses = []
            for raw_license in comp.licenses:
                normalized = normalize_license(raw_license).strip()
                if self._valid_license_expression(normalized):
                    if normalized not in valid_licenses:
                        valid_licenses.append(normalized)
                else:
                    unmapped_licenses.append(raw_license)

            evidence_payload = {
                "scan_properties": [dict(prop) for prop in comp.properties],
                "evidence_locations": evidence_locations,
                "evidence_location_missing": not evidence_locations,
                "binary_hashes_missing": binary_hashes_missing,
                "binary_hash_evidence": (
                    "ambiguous"
                    if ambiguous_hashes
                    else "present"
                    if (sha256_values or sha1_values)
                    else "missing"
                ),
                "license_evidence_unmapped": unmapped_licenses,
            }
            if comp.vendor:
                evidence_payload["vendor"] = comp.vendor

            pkg_elem: dict[str, Any] = {
                "type": "software_Package",
                "spdxId": pkg_id,
                "creationInfo": creation_info_id,
                "name": comp.name,
                "software_primaryPurpose": self._map_primary_purpose(comp.component_type),
                "comment": json.dumps(
                    evidence_payload,
                    sort_keys=True,
                    ensure_ascii=False,
                ),
            }

            if release_version:
                pkg_elem["software_packageVersion"] = release_version

            if purl:
                pkg_elem["software_packageUrl"] = purl
            if comp.cpe:
                pkg_elem["externalIdentifier"] = [
                    {
                        "type": "ExternalIdentifier",
                        "externalIdentifierType": "cpe23",
                        "identifier": comp.cpe,
                    }
                ]
            if comp.description:
                pkg_elem["description"] = comp.description

            graph.append(pkg_elem)

            # Relationship: Root firmware contains component
            graph.append(
                self._relationship(
                    doc_uuid=doc_uuid,
                    creation_info_id=creation_info_id,
                    relationship_type="contains",
                    from_id=root_package_id,
                    to_ids=[pkg_id],
                )
            )

            for location in evidence_locations:
                file_id = self._file_id(doc_uuid, pkg_uuid, location)
                file_element: dict[str, Any] = {
                    "type": "software_File",
                    "spdxId": file_id,
                    "creationInfo": creation_info_id,
                    "name": location,
                    "comment": (
                        f"Evidence location: {location}; "
                        + (
                            "binary hash evidence is ambiguous across merged locations"
                            if ambiguous_hashes
                            else "binary hash evidence missing"
                            if binary_hashes_missing
                            else "binary hash evidence attached"
                        )
                    ),
                }
                if not ambiguous_hashes and (sha256_values or sha1_values):
                    hashes: list[dict[str, Any]] = []
                    if sha1_values:
                        hashes.append(
                            {
                                "type": "Hash",
                                "algorithm": "sha1",
                                "hashValue": sha1_values[0].lower(),
                            }
                        )
                    if sha256_values:
                        hashes.append(
                            {
                                "type": "Hash",
                                "algorithm": "sha256",
                                "hashValue": sha256_values[0].lower(),
                            }
                        )
                    file_element["verifiedUsing"] = hashes
                graph.append(file_element)
                graph.append(
                    self._relationship(
                        doc_uuid=doc_uuid,
                        creation_info_id=creation_info_id,
                        relationship_type="contains",
                        from_id=pkg_id,
                        to_ids=[file_id],
                    )
                )

            for expression in valid_licenses:
                license_element = license_elements.get(expression)
                if license_element is None:
                    license_uuid = str(
                        uuid.uuid5(
                            uuid.NAMESPACE_URL,
                            f"{doc_uuid}:license:{expression}",
                        )
                    )
                    license_element = {
                        "type": "simplelicensing_LicenseExpression",
                        "spdxId": f"urn:spdx:license:{license_uuid}",
                        "creationInfo": creation_info_id,
                        "simplelicensing_licenseExpression": expression,
                    }
                    license_elements[expression] = license_element
                graph.append(
                    self._relationship(
                        doc_uuid=doc_uuid,
                        creation_info_id=creation_info_id,
                        relationship_type="hasDeclaredLicense",
                        from_id=pkg_id,
                        to_ids=[license_element["spdxId"]],
                    )
                )

        graph.extend(license_elements.values())

        apk_dependency_pairs = sorted(
            {
                (parent_id, child_id)
                for apk_path, child_id in embedded_package_refs
                for parent_id in apk_package_ids.get(apk_path, ())
                if parent_id != child_id
            }
        )
        for parent_id, child_id in apk_dependency_pairs:
            graph.append(
                self._relationship(
                    doc_uuid=doc_uuid,
                    creation_info_id=creation_info_id,
                    relationship_type="dependsOn",
                    from_id=parent_id,
                    to_ids=[child_id],
                )
            )

        return {
            "@context": self.CONTEXT_URL,
            "@graph": graph,
        }

    @staticmethod
    def _property_values(component: Component, name: str) -> list[str]:
        values = [
            str(prop.get("value", "")).strip()
            for prop in component.properties
            if prop.get("name") == name
        ]
        return list(dict.fromkeys(value for value in values if value))

    @staticmethod
    def _valid_license_expression(expression: str) -> bool:
        if not expression:
            return False
        if expression.casefold() in _NON_SPDX_LICENSES:
            return False
        if "LicenseRef-" in expression or "NOASSERTION" in expression.upper():
            return False
        allowed_chars = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.+-() ")
        if any(char not in allowed_chars for char in expression):
            return False
        tokens = re.findall(r"[A-Za-z0-9][A-Za-z0-9.+-]*", expression)
        if not tokens:
            return False
        return all(
            token in {"AND", "OR", "WITH"} or _LICENSE_TOKEN.fullmatch(token) for token in tokens
        )

    @staticmethod
    def _file_id(doc_uuid: str, package_uuid: str, location: str) -> str:
        file_uuid = str(
            uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"{doc_uuid}:file:{package_uuid}:{location}",
            )
        )
        return f"urn:spdx:file:{file_uuid}"

    @staticmethod
    def _relationship_id(
        doc_uuid: str,
        relationship_type: str,
        from_id: str,
        to_ids: list[str],
    ) -> str:
        relation_uuid = str(
            uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"{doc_uuid}:rel:{relationship_type}:{from_id}:{'|'.join(to_ids)}",
            )
        )
        return f"urn:spdx:rel:{relation_uuid}"

    def _relationship(
        self,
        *,
        doc_uuid: str,
        creation_info_id: str,
        relationship_type: str,
        from_id: str,
        to_ids: list[str],
    ) -> dict[str, Any]:
        return {
            "type": "Relationship",
            "spdxId": self._relationship_id(doc_uuid, relationship_type, from_id, to_ids),
            "creationInfo": creation_info_id,
            "relationshipType": relationship_type,
            "from": from_id,
            "to": list(to_ids),
        }

    def _map_primary_purpose(self, comp_type: str) -> str:
        mapping = {
            "operating-system": "operatingSystem",
            "operating_system": "operatingSystem",
            "library": "library",
            "application": "application",
            "firmware": "firmware",
            "framework": "framework",
            "device": "device",
            "patch": "patch",
            "filesystem": "filesystemImage",
        }
        return mapping.get(comp_type, "library")

    def to_json(self, bom: dict[str, Any], indent: int = 2) -> str:
        return json.dumps(bom, indent=indent, ensure_ascii=False)

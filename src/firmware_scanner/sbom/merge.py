"""Partition-aware merging for CycloneDX and SPDX 3 scan documents."""

from __future__ import annotations

import copy
import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from firmware_scanner import __version__

_REQUIRED_ASROCK_PROPERTIES = (
    "asrock:chip-model",
    "asrock:build-date",
    "asrock:build-id",
    "asrock:target-product",
)


def _unique_partition_names(
    documents: list[dict[str, Any]],
    partitions: list[str] | None,
) -> list[str]:
    counts: dict[str, int] = {}
    names: list[str] = []
    for index, document in enumerate(documents):
        candidate = ""
        if partitions is not None and index < len(partitions):
            candidate = str(partitions[index]).strip()
        if not candidate:
            metadata = document.get("metadata")
            if isinstance(metadata, dict):
                root_component = metadata.get("component")
                if isinstance(root_component, dict):
                    candidate = str(root_component.get("name") or "").strip()
        candidate = candidate or f"image-{index + 1}"
        counts[candidate] = counts.get(candidate, 0) + 1
        names.append(candidate if counts[candidate] == 1 else f"{candidate}#{counts[candidate]}")
    return names


def _exported_metadata_properties(document: dict[str, Any]) -> dict[str, str]:
    """Read non-empty root metadata properties from one source BOM."""
    metadata = document.get("metadata")
    if not isinstance(metadata, dict):
        return {}
    containers = []
    component = metadata.get("component")
    if isinstance(component, dict):
        containers.append(component.get("properties", []))
    containers.append(metadata.get("properties", []))
    result: dict[str, str] = {}
    for properties in containers:
        if not isinstance(properties, list):
            continue
        for prop in properties:
            if not isinstance(prop, dict):
                continue
            name = str(prop.get("name") or "").strip()
            value = str(prop.get("value") or "").strip()
            if name and value:
                result[name] = value
    return result


def _metadata_donor(boms: list[dict[str, Any]]) -> dict[str, Any]:
    """Use the richest source BOM as the metadata donor for the bundle."""
    if not boms:
        return {}
    return max(
        boms,
        key=lambda bom: (
            len(bom.get("components", [])) if isinstance(bom.get("components"), list) else 0
        ),
    )


def merge_cyclonedx_boms(
    boms: list[dict[str, Any]],
    *,
    partitions: list[str] | None = None,
    firmware_name: str = "firmware-bundle",
    sources: list[dict[str, Any]] | None = None,
    firmware_version: str | None = None,
    metadata_overrides: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Merge per-image CycloneDX BOMs without collapsing partition records."""
    partition_names = _unique_partition_names(boms, partitions)
    merged_components: list[dict[str, Any]] = []
    merged_dependencies: dict[str, list[str]] = {}
    used_refs: set[str] = set()
    source_entries: list[dict[str, Any]] = []

    for index, (bom, partition) in enumerate(zip(boms, partition_names)):
        local_refs: dict[str, str | None] = {}
        components = bom.get("components", [])
        if not isinstance(components, list):
            components = []
        for component_index, raw_component in enumerate(components):
            if not isinstance(raw_component, dict):
                continue
            component = copy.deepcopy(raw_component)
            original_ref = str(
                component.get("bom-ref")
                or component.get("purl")
                or (
                    f"{component.get('name', 'component')}@{component.get('version', '')}"
                    if component.get("version")
                    else component.get("name")
                )
                or f"component-{component_index}"
            )
            candidate_ref = f"{partition}::{original_ref}"
            occurrence = 1
            new_ref = candidate_ref
            while new_ref in used_refs:
                occurrence += 1
                new_ref = f"{candidate_ref}#{occurrence}"
            used_refs.add(new_ref)
            if original_ref in local_refs:
                local_refs[original_ref] = None
            else:
                local_refs[original_ref] = new_ref

            component["bom-ref"] = new_ref
            properties = component.get("properties")
            if not isinstance(properties, list):
                properties = []
            properties = [
                prop
                for prop in properties
                if not (isinstance(prop, dict) and prop.get("name") == "firmware:partition")
            ]
            properties.append({"name": "firmware:partition", "value": partition})
            component["properties"] = properties
            merged_components.append(component)

        dependencies = bom.get("dependencies", [])
        if isinstance(dependencies, list):
            for dependency in dependencies:
                if not isinstance(dependency, dict):
                    continue
                original_ref = str(dependency.get("ref") or "")
                mapped_ref = local_refs.get(original_ref)
                if not mapped_ref:
                    continue
                depends_on = dependency.get("dependsOn", [])
                if not isinstance(depends_on, list):
                    depends_on = []
                mapped_targets: list[str] = []
                for target in depends_on:
                    if not isinstance(target, str):
                        continue
                    mapped_target = local_refs.get(target)
                    if isinstance(mapped_target, str):
                        mapped_targets.append(mapped_target)
                if mapped_targets:
                    bucket = merged_dependencies.setdefault(mapped_ref, [])
                    for target in mapped_targets:
                        if target not in bucket:
                            bucket.append(target)

        source_entry: dict[str, Any] = (
            copy.deepcopy(sources[index])
            if sources is not None and index < len(sources) and isinstance(sources[index], dict)
            else {}
        )
        source_entry["partition"] = partition
        source_entry["component_count"] = len(components)
        source_entries.append(source_entry)

    bundle_seed = json.dumps(
        {
            "name": firmware_name,
            "sources": source_entries,
            "components": [component["bom-ref"] for component in merged_components],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    bundle_uuid = uuid.uuid5(uuid.NAMESPACE_URL, f"firmware-scanner:bundle:{bundle_seed}")
    bundle_ref = f"bundle:{firmware_name}"
    timestamp = datetime.now(timezone.utc).isoformat()
    donor = _metadata_donor(boms)
    donor_metadata = donor.get("metadata") if isinstance(donor.get("metadata"), dict) else {}
    donor_root = (
        donor_metadata.get("component") if isinstance(donor_metadata.get("component"), dict) else {}
    )
    donor_properties = _exported_metadata_properties(donor)
    donor_lifecycles = donor_metadata.get("lifecycles")
    lifecycles = (
        copy.deepcopy(donor_lifecycles)
        if isinstance(donor_lifecycles, list)
        and donor_lifecycles
        and all(isinstance(item, dict) for item in donor_lifecycles)
        else [{"phase": "build"}]
    )
    explicit_version = str(firmware_version or "").strip()
    component_version = (
        explicit_version
        or str(donor_root.get("version") or "").strip()
        or str(donor_properties.get("asrock:build-id") or "").strip()
        or "unknown"
    )
    asrock_values = {
        "asrock:chip-model": (
            str(donor_properties.get("asrock:chip-model") or "").strip() or "unknown"
        ),
        "asrock:build-date": (
            str(donor_properties.get("asrock:build-date") or "").strip() or timestamp
        ),
        "asrock:build-id": (
            explicit_version
            or str(donor_properties.get("asrock:build-id") or "").strip()
            or "unknown"
        ),
        "asrock:target-product": (
            str(donor_properties.get("asrock:target-product") or "").strip() or firmware_name
        ),
    }
    for name, value in (metadata_overrides or {}).items():
        text = str(value).strip()
        if name in asrock_values and text:
            asrock_values[name] = text
    bundle_properties = [
        {"name": name, "value": asrock_values[name]} for name in _REQUIRED_ASROCK_PROPERTIES
    ]
    bundle_properties.extend(
        [
            {
                "name": "firmware:bundle:partitions",
                "value": json.dumps(partition_names, ensure_ascii=False),
            },
            {
                "name": "firmware:bundle:sources",
                "value": json.dumps(
                    source_entries,
                    sort_keys=True,
                    ensure_ascii=False,
                ),
            },
        ]
    )
    metadata = {
        "timestamp": timestamp,
        "lifecycles": lifecycles,
        "tools": {
            "components": [
                {
                    "type": "application",
                    "name": "firmware-scanner",
                    "version": __version__,
                }
            ]
        },
        "properties": list(bundle_properties),
        "component": {
            "bom-ref": bundle_ref,
            "type": "firmware",
            "name": firmware_name,
            "version": component_version,
            "properties": list(bundle_properties),
        },
    }

    merged: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{bundle_uuid}",
        "version": 1,
        "metadata": metadata,
        "components": merged_components,
    }
    if merged_dependencies:
        merged["dependencies"] = [
            {"ref": ref, "dependsOn": targets}
            for ref, targets in sorted(merged_dependencies.items())
        ]
    return merged


def merge_spdx3_documents(
    documents: list[dict[str, Any]],
    *,
    partitions: list[str] | None = None,
    firmware_name: str = "firmware-bundle",
    firmware_hash_sha256: str = "",
) -> dict[str, Any]:
    """Merge SPDX 3 JSON-LD graphs while preserving partition-qualified IDs."""
    partition_names = _unique_partition_names(documents, partitions)
    fingerprint = hashlib.sha256()
    for partition, document in zip(partition_names, documents):
        fingerprint.update(partition.encode("utf-8"))
        fingerprint.update(
            json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
    fingerprint.update(firmware_name.encode("utf-8"))
    digest = fingerprint.hexdigest()
    doc_uuid = str(
        uuid.uuid5(
            uuid.NAMESPACE_URL,
            f"firmware-scanner:merged-spdx3:{digest}",
        )
    )
    creation_info_id = f"urn:spdx:creationinfo:{doc_uuid}"
    tool_id = f"urn:spdx:tool:firmware-scanner-{__version__}"
    doc_id = f"urn:spdx:doc:{doc_uuid}"
    bundle_package_id = f"urn:spdx:pkg:firmware-bundle-{doc_uuid}"

    graph: list[dict[str, Any]] = [
        {
            "type": "CreationInfo",
            "@id": creation_info_id,
            "specVersion": "3.0.1",
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "createdBy": [tool_id],
        },
        {
            "type": "Tool",
            "spdxId": tool_id,
            "creationInfo": creation_info_id,
            "name": "firmware-scanner",
            "comment": f"firmware-scanner {__version__}",
        },
        {
            "type": "SpdxDocument",
            "spdxId": doc_id,
            "creationInfo": creation_info_id,
            "name": f"SPDX 3.0.1 Merged Document for {firmware_name}",
            "profileConformance": ["core", "software", "simpleLicensing"],
            "rootElement": [bundle_package_id],
        },
    ]
    bundle_package: dict[str, Any] = {
        "type": "software_Package",
        "spdxId": bundle_package_id,
        "creationInfo": creation_info_id,
        "name": firmware_name,
        "software_primaryPurpose": "firmware",
        "comment": json.dumps(
            {"partitions": partition_names},
            sort_keys=True,
            ensure_ascii=False,
        ),
    }
    if firmware_hash_sha256:
        bundle_package["verifiedUsing"] = [
            {
                "type": "Hash",
                "algorithm": "sha256",
                "hashValue": firmware_hash_sha256.lower(),
            }
        ]
    graph.append(bundle_package)
    graph.append(
        {
            "type": "Relationship",
            "spdxId": f"urn:spdx:rel:{uuid.uuid5(uuid.NAMESPACE_URL, f'{doc_id}:describes:{bundle_package_id}')}",
            "creationInfo": creation_info_id,
            "relationshipType": "describes",
            "from": doc_id,
            "to": [bundle_package_id],
        }
    )

    shared_licenses: dict[str, str] = {}
    emitted_license_ids: set[str] = set()
    for partition_index, (document, partition) in enumerate(zip(documents, partition_names)):
        source_graph = document.get("@graph", [])
        if not isinstance(source_graph, list):
            continue
        root_ids = {
            root_id
            for element in source_graph
            if isinstance(element, dict) and element.get("type") == "SpdxDocument"
            for root_id in element.get("rootElement", [])
            if isinstance(root_id, str)
        }
        skipped_source_ids = {
            element.get("spdxId")
            for element in source_graph
            if isinstance(element, dict)
            and element.get("type") in {"CreationInfo", "Tool", "SpdxDocument"}
            and isinstance(element.get("spdxId"), str)
        }
        id_map: dict[str, str] = {}
        for element in source_graph:
            if not isinstance(element, dict):
                continue
            original_id = element.get("spdxId")
            if not isinstance(original_id, str) or not original_id:
                continue
            if element.get("type") == "simplelicensing_LicenseExpression":
                expression = str(element.get("simplelicensing_licenseExpression") or "")
                if expression in shared_licenses:
                    id_map[original_id] = shared_licenses[expression]
                    continue
                shared_id = f"urn:spdx:license:{uuid.uuid5(uuid.NAMESPACE_URL, f'{doc_uuid}:license:{expression}')}"
                shared_licenses[expression] = shared_id
                id_map[original_id] = shared_id
                continue
            id_map[original_id] = (
                f"urn:spdx:partition:{partition_index}:"
                f"{uuid.uuid5(uuid.NAMESPACE_URL, f'{doc_uuid}:{partition}:{original_id}')}"
            )

        for element in source_graph:
            if not isinstance(element, dict):
                continue
            element_type = element.get("type")
            if element_type in {"CreationInfo", "Tool", "SpdxDocument"}:
                continue
            if element_type == "Relationship":
                original_from = element.get("from")
                original_to = element.get("to", [])
                if original_from in skipped_source_ids or (
                    isinstance(original_to, list)
                    and any(target in skipped_source_ids for target in original_to)
                ):
                    continue
            original_id = element.get("spdxId")
            copied = copy.deepcopy(element)
            if isinstance(original_id, str):
                mapped_id = id_map.get(original_id)
                if mapped_id:
                    copied["spdxId"] = mapped_id
            if "creationInfo" in copied:
                copied["creationInfo"] = creation_info_id
            if element_type == "simplelicensing_LicenseExpression":
                mapped_license_id = str(copied.get("spdxId") or "")
                if mapped_license_id in emitted_license_ids:
                    continue
                emitted_license_ids.add(mapped_license_id)
            if element_type == "Relationship":
                from_id = copied.get("from")
                if isinstance(from_id, str):
                    copied["from"] = id_map.get(from_id, from_id)
                to_ids = copied.get("to", [])
                if isinstance(to_ids, list):
                    copied["to"] = [
                        id_map.get(target, target) if isinstance(target, str) else target
                        for target in to_ids
                    ]
            if isinstance(original_id, str) and original_id in root_ids:
                existing_comment = str(copied.get("comment") or "")
                copied["comment"] = f"Partition: {partition}" + (
                    f" | {existing_comment}" if existing_comment else ""
                )
            graph.append(copied)

        for original_root_id in sorted(root_ids):
            mapped_root = id_map.get(original_root_id)
            if not mapped_root:
                continue
            graph.append(
                {
                    "type": "Relationship",
                    "spdxId": f"urn:spdx:rel:{uuid.uuid5(uuid.NAMESPACE_URL, f'{doc_uuid}:bundle-contains:{partition}:{mapped_root}')}",
                    "creationInfo": creation_info_id,
                    "relationshipType": "contains",
                    "from": bundle_package_id,
                    "to": [mapped_root],
                }
            )

    return {
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": graph,
    }


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

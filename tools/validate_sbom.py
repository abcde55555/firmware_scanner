"""Validate CycloneDX 1.5/1.6, SPDX 2.3, and SPDX 3.0.1 SBOM files."""

from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path
from typing import Any

from jsonschema import Draft7Validator, Draft202012Validator, FormatChecker
from referencing import Registry, Resource

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SCHEMA_DIR = REPO_ROOT / "tests" / "schemas"
REQUIRED_ASROCK_PROPERTIES = (
    "asrock:chip-model",
    "asrock:build-date",
    "asrock:build-id",
    "asrock:target-product",
)


def _schema_registry(schema_dir: Path) -> Registry:
    resources = []
    for path in sorted(schema_dir.rglob("*.json")):
        schema = json.loads(path.read_text(encoding="utf-8"))
        schema_id = schema.get("$id")
        if schema_id:
            resources.append((schema_id, Resource.from_contents(schema)))
    return Registry().with_resources(resources)


def _schema_errors(
    document: dict[str, Any],
    schema_path: Path,
    registry: Registry,
) -> list[str]:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator_class = (
        Draft202012Validator
        if schema.get("$schema") == "https://json-schema.org/draft/2020-12/schema"
        else Draft7Validator
    )
    validator = validator_class(
        schema,
        registry=registry,
        format_checker=FormatChecker(),
    )
    errors = sorted(validator.iter_errors(document), key=lambda error: list(error.path))
    return [f"{'/'.join(map(str, error.path)) or '<root>'}: {error.message}" for error in errors]


def _spdx3_schema_errors(document: dict[str, Any], schema_path: Path) -> list[str]:
    """Validate every graph element against its official SPDX 3 class schema.

    The official schema's ``AnyClass`` union enumerates hundreds of classes for
    every element, which is quadratic on large graphs. Dispatching on the
    element's declared ``type`` to the same official ``$defs`` class preserves
    the structural validation while remaining practical for a full firmware
    bundle.
    """
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    definitions = schema.get("$defs")
    if not isinstance(definitions, dict):
        return ["SPDX 3 schema is missing $defs"]
    graph = document.get("@graph")
    if not isinstance(graph, list):
        return ["@graph: required array is missing"]

    errors: list[str] = []
    root_validator = Draft202012Validator(
        schema,
        format_checker=FormatChecker(),
    )
    root_candidate = dict(document)
    root_candidate["@graph"] = []
    for error in root_validator.iter_errors(root_candidate):
        errors.append(f"{'/'.join(map(str, error.path)) or '<root>'}: {error.message}")

    validators: dict[str, Draft202012Validator] = {}
    for index, element in enumerate(graph):
        if not isinstance(element, dict):
            errors.append(f"@graph/{index}: element is not an object")
            continue
        element_type = element.get("type")
        if not isinstance(element_type, str) or element_type not in definitions:
            errors.append(
                f"@graph/{index}/type: unsupported or missing SPDX 3 type {element_type!r}"
            )
            continue
        validator = validators.get(element_type)
        if validator is None:
            element_schema = {
                "$schema": schema.get("$schema"),
                "$defs": definitions,
                "type": "object",
                "$ref": f"#/$defs/{element_type}",
                "unevaluatedProperties": False,
            }
            validator = Draft202012Validator(
                element_schema,
                format_checker=FormatChecker(),
            )
            validators[element_type] = validator
        for error in sorted(validator.iter_errors(element), key=lambda item: list(item.path)):
            path = "/".join(map(str, ("@graph", index, *error.path)))
            errors.append(f"{path}: {error.message}")
    return errors


def _cyclonedx_schema_errors(
    document: dict[str, Any],
    schema_path: Path,
    registry: Registry,
) -> list[str]:
    """Validate CycloneDX with linear uniqueness checks on large arrays."""
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validation_schema = copy.deepcopy(schema)
    root_properties = validation_schema.get("properties", {})
    for key in ("components", "dependencies"):
        if isinstance(root_properties.get(key), dict):
            root_properties[key]["uniqueItems"] = False
    root_validator = Draft7Validator(
        validation_schema,
        registry=registry,
        format_checker=FormatChecker(),
    )
    errors = [
        f"{'/'.join(map(str, error.path)) or '<root>'}: {error.message}"
        for error in sorted(
            root_validator.iter_errors(document),
            key=lambda error: list(error.path),
        )
    ]
    for field in ("components", "dependencies"):
        values = document.get(field)
        if not isinstance(values, list):
            continue
        seen: set[str] = set()
        for index, value in enumerate(values):
            signature = json.dumps(value, sort_keys=True, separators=(",", ":"))
            if signature in seen:
                errors.append(f"{field}/{index}: duplicate item violates uniqueItems")
            seen.add(signature)
    return errors


def _properties_map(properties: Any) -> dict[str, str]:
    if not isinstance(properties, list):
        return {}
    return {
        str(prop.get("name")): str(prop.get("value", "")).strip()
        for prop in properties
        if isinstance(prop, dict) and prop.get("name")
    }


def _cyclonedx_platform_errors(document: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    metadata = document.get("metadata")
    if not isinstance(metadata, dict):
        return ["metadata: required object is missing"]
    lifecycles = metadata.get("lifecycles")
    if not isinstance(lifecycles, list) or not lifecycles:
        errors.append("metadata.lifecycles: required non-empty array is missing")
    root = metadata.get("component")
    if not isinstance(root, dict):
        errors.append("metadata.component: required object is missing")
        return errors
    for field in ("name", "version", "type"):
        value = str(root.get(field) or "").strip()
        if not value:
            errors.append(f"metadata.component.{field}: required non-empty field is missing")
    for label, properties in (
        ("metadata.properties", metadata.get("properties")),
        ("metadata.component.properties", root.get("properties")),
    ):
        values = _properties_map(properties)
        for required in REQUIRED_ASROCK_PROPERTIES:
            if not values.get(required):
                errors.append(f"{label}: required non-empty property {required} is missing")
    return errors


def _spdx3_graph_errors(document: dict[str, Any]) -> list[str]:
    graph = document.get("@graph")
    if not isinstance(graph, list):
        return ["@graph: required array is missing"]
    errors: list[str] = []
    ids: set[str] = set()
    duplicate_ids: set[str] = set()
    for element in graph:
        if not isinstance(element, dict):
            continue
        identifier = element.get("spdxId") or element.get("@id")
        if isinstance(identifier, str) and identifier:
            if identifier in ids:
                duplicate_ids.add(identifier)
            ids.add(identifier)
    for identifier in sorted(duplicate_ids):
        errors.append(f"@graph: duplicate SPDX identifier {identifier}")
    for index, element in enumerate(graph):
        if not isinstance(element, dict):
            continue
        creation_info = element.get("creationInfo")
        if isinstance(creation_info, str) and creation_info not in ids:
            errors.append(f"@graph/{index}: dangling creationInfo reference {creation_info}")
        if element.get("type") != "Relationship":
            continue
        from_id = element.get("from")
        if isinstance(from_id, str) and from_id not in ids:
            errors.append(f"@graph/{index}: dangling relationship from {from_id}")
        to_ids = element.get("to", [])
        if isinstance(to_ids, list):
            for target in to_ids:
                if isinstance(target, str) and target not in ids:
                    errors.append(f"@graph/{index}: dangling relationship to {target}")
    return errors


def validate_document(
    document: dict[str, Any],
    schema_dir: Path = DEFAULT_SCHEMA_DIR,
) -> tuple[str, list[str]]:
    """Return (detected format, error messages) for one parsed SBOM document."""
    registry = _schema_registry(schema_dir)
    if document.get("bomFormat") == "CycloneDX":
        spec_version = str(document.get("specVersion") or "")
        schema_path = schema_dir / "cyclonedx" / f"bom-{spec_version}.schema.json"
        if spec_version not in {"1.5", "1.6"} or not schema_path.is_file():
            return (
                f"CycloneDX {spec_version or 'unknown'}",
                [f"unsupported CycloneDX schema version: {spec_version!r}"],
            )
        errors = _cyclonedx_schema_errors(document, schema_path, registry)
        errors.extend(_cyclonedx_platform_errors(document))
        return f"CycloneDX {spec_version}", errors

    if document.get("spdxVersion") == "SPDX-2.3":
        schema_path = schema_dir / "spdx" / "spdx-2.3.schema.json"
        return "SPDX 2.3", _schema_errors(document, schema_path, registry)

    if isinstance(document.get("@graph"), list):
        schema_path = schema_dir / "spdx" / "spdx-3.0.1.schema.json"
        errors = _spdx3_schema_errors(document, schema_path)
        errors.extend(_spdx3_graph_errors(document))
        return "SPDX 3.0.1", errors

    return "unknown", ["unrecognized SBOM format"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument(
        "--schema-dir",
        type=Path,
        default=DEFAULT_SCHEMA_DIR,
        help="Directory containing the vendored official schemas",
    )
    args = parser.parse_args(argv)
    failed = False
    for path in args.files:
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            print(f"FAIL {path}: cannot read JSON: {error}", file=sys.stderr)
            failed = True
            continue
        if not isinstance(document, dict):
            print(f"FAIL {path}: SBOM root is not a JSON object", file=sys.stderr)
            failed = True
            continue
        detected_format, errors = validate_document(document, args.schema_dir)
        if errors:
            failed = True
            print(f"FAIL {path} ({detected_format})", file=sys.stderr)
            for error in errors[:30]:
                print(f"  - {error}", file=sys.stderr)
            if len(errors) > 30:
                print(f"  ... {len(errors) - 30} more errors", file=sys.stderr)
        else:
            print(f"OK   {path} ({detected_format})")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

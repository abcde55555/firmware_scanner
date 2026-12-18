"""Relationship helpers shared by SBOM generators."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

_EVIDENCE_LOCATION = "firmware:evidence:location"


def component_evidence_locations(component: Any) -> list[str]:
    """Return normalized evidence locations for a component or scan record."""
    properties: Iterable[Any]
    if isinstance(component, dict):
        raw_properties = component.get("properties", [])
        properties = raw_properties if isinstance(raw_properties, list) else []
    else:
        raw_properties = getattr(component, "properties", [])
        properties = raw_properties if isinstance(raw_properties, list) else []

    locations: list[str] = []
    for prop in properties:
        if not isinstance(prop, dict):
            continue
        if prop.get("name") != _EVIDENCE_LOCATION:
            continue
        value = str(prop.get("value") or "").strip()
        if value and value not in locations:
            locations.append(value)
    return locations


def apk_archive_path(location: str) -> str | None:
    """Return the APK archive path for an APK or an archive-member location."""
    if not isinstance(location, str):
        return None
    stripped = location.strip()
    if not stripped:
        return None
    archive_path = stripped.split("!/", 1)[0]
    if archive_path.casefold().endswith(".apk"):
        return archive_path
    return None


def is_apk_archive_location(location: str) -> bool:
    """Return whether a location points at the APK file itself."""
    return (
        isinstance(location, str)
        and "!/" not in location
        and apk_archive_path(location) is not None
    )


def is_embedded_apk_member_location(location: str) -> bool:
    """Return whether a location points inside an APK archive."""
    return isinstance(location, str) and "!/" in location and apk_archive_path(location) is not None

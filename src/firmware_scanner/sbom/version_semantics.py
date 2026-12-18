"""Separate release versions from internal source-revision identifiers."""

from __future__ import annotations

import json
import re

from ..extraction.models import Component

RESOLUTION_STATE_PROPERTY = "firmware:version:resolution-state"
OBSERVED_RESOLUTION_STATES_PROPERTY = "firmware:version:resolution-state:observed"
DEVELOPMENT_VERSION_RE = re.compile(
    r"(?<![A-Za-z])(?:dev\d*|devel|development|snapshot|alpha|beta)(?![A-Za-z])"
    r"|(?<![A-Za-z])git(?:v?\d|(?![A-Za-z]))"
    r"|(?<![A-Za-z])rc\d+(?![A-Za-z0-9])"
    r"|-(?:\d+-)?g[0-9a-f]{7,40}(?:$|-dirty)",
    re.IGNORECASE,
)

_SOURCE_REVISION_STATES = {
    "estimated-source-revision",
    "estimated-aosp-source-revision",
    "source-declared-release",
}
_UNKNOWN_RELEASE_VERSIONS = {
    "",
    "conflict",
    "detected",
    "detected (version unknown)",
    "unknown",
}
_NON_RELEASE_KINDS = {
    "interface",
    "runtime",
    "vendor-build",
    "android-version-code",
}
_STATE_PRECEDENCE = (
    "exact",
    "estimated-aosp-source-revision",
    "estimated-source-revision",
    "estimated-parent-package",
    "estimated-platform-build",
    "estimated",
    "equivalence-class",
    "unclassified",
    "unknown",
)


def is_development_version(version: str) -> bool:
    """Return true for development snapshots and Git describe strings."""
    return bool(version and DEVELOPMENT_VERSION_RE.search(version))


def _property_values(component: Component, name: str) -> list[str]:
    return [
        str(prop.get("value", "")).strip()
        for prop in component.properties
        if prop.get("name") == name and str(prop.get("value", "")).strip()
    ]


def _parse_state_list(value: str) -> list[str]:
    stripped = value.strip()
    if stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
        except ValueError:
            parsed = None
        if isinstance(parsed, list):
            return [str(item).strip() for item in parsed if str(item).strip()]
    return [part.strip() for part in stripped.split(",") if part.strip()]


def observed_resolution_states(component: Component) -> list[str]:
    """Return every state value retained as direct or observed evidence."""
    values = _property_values(component, RESOLUTION_STATE_PROPERTY)
    for value in _property_values(component, OBSERVED_RESOLUTION_STATES_PROPERTY):
        values.extend(_parse_state_list(value))
    return list(dict.fromkeys(values))


def _canonical_state_from_values(component: Component, observed_states: list[str]) -> str:
    version = component.resolved_version.strip()
    kinds = _property_values(component, "firmware:version:kind")
    scopes = _property_values(component, "firmware:version:scope")
    has_conflict = "conflict-unresolved" in observed_states or any(
        prop.get("name") == "firmware:version:conflict" for prop in component.properties
    )
    if has_conflict:
        return "conflict-unresolved"
    if not version or version.casefold() in _UNKNOWN_RELEASE_VERSIONS:
        return "unknown"

    joined_scopes = " ".join(scopes).casefold()
    joined_kinds = " ".join(kinds).casefold()
    if "parent-package" in joined_scopes or "parent-package" in joined_kinds:
        return "estimated-parent-package"
    if "platform-build" in joined_scopes or "platform-build" in joined_kinds:
        return "estimated-platform-build"
    if version.startswith("git:"):
        if "estimated-aosp-source-revision" in observed_states:
            return "estimated-aosp-source-revision"
        return "estimated-source-revision"
    if is_development_version(version):
        return "estimated"
    if any(kind.casefold() in _NON_RELEASE_KINDS for kind in kinds):
        return "estimated"
    if observed_states:
        for candidate in _STATE_PRECEDENCE:
            if candidate in observed_states:
                return candidate
        return observed_states[0]
    return "unclassified"


def canonical_resolution_state(component: Component) -> str:
    """Derive one conservative resolution state from all retained evidence."""
    return _canonical_state_from_values(component, observed_resolution_states(component))


def normalize_component_resolution_state(component: Component) -> str:
    """Collapse state properties to one canonical value and retain raw states."""
    raw_states = observed_resolution_states(component)
    canonical = _canonical_state_from_values(component, raw_states)
    component.properties = [
        prop
        for prop in component.properties
        if prop.get("name")
        not in {
            RESOLUTION_STATE_PROPERTY,
            OBSERVED_RESOLUTION_STATES_PROPERTY,
        }
    ]
    component.properties.append({"name": RESOLUTION_STATE_PROPERTY, "value": canonical})
    if raw_states and (len(raw_states) > 1 or raw_states != [canonical]):
        observed = sorted(set(raw_states))
        component.properties.append(
            {
                "name": OBSERVED_RESOLUTION_STATES_PROPERTY,
                "value": json.dumps(observed, ensure_ascii=False),
            }
        )
    return canonical


def component_release_version(component: Component) -> str:
    """Return a release-like version suitable for standardized SBOM fields."""
    version = component.resolved_version.strip()
    if version.casefold() in _UNKNOWN_RELEASE_VERSIONS or version.startswith("git:"):
        return ""
    state = next(
        (
            str(prop.get("value", ""))
            for prop in component.properties
            if prop.get("name") == RESOLUTION_STATE_PROPERTY
        ),
        "",
    )
    return "" if state in _SOURCE_REVISION_STATES else version


def component_package_url(component: Component) -> str:
    """Remove an internal git sentinel from a package URL version component."""
    purl = component.purl.strip()
    if "@git:" in purl:
        return purl.split("@", 1)[0]
    return purl

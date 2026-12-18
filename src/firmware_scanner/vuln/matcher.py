"""Vulnerability matcher - orchestrates component scanning against OSV."""

import urllib.error
from collections.abc import Callable

from ..extraction.component_identity import confirmed_upstream_identity
from ..extraction.models import Component
from ..sbom.version_semantics import is_development_version
from .models import ComponentVulnResult, FindingTier, Severity, VulnScanResult
from .osv_client import OSVClient
from .threat_intel import get_cisa_kev_info, get_cnvd_cnnvd_ids, get_epss_score, is_cisa_kev

# Maps firmware library names to upstream project names recognized by OSV
_NAME_ALIASES: dict[str, str] = {
    "libcrypto": "openssl",
    "libssl": "openssl",
    "openssl": "openssl",
    "libz": "zlib",
    "zlib": "zlib",
    "libcurl": "curl",
    "curl": "curl",
    "libsqlite": "sqlite3",
    "libsqlite3": "sqlite3",
    "sqlite": "sqlite3",
    "libexpat": "expat",
    "libxml2": "libxml2",
    "libpng": "libpng",
    "libpng16": "libpng",
    "libjpeg": "libjpeg-turbo",
    "libjpeg-turbo": "libjpeg-turbo",
    "libfreetype": "freetype",
    "freetype": "freetype",
    "libpcre": "pcre2",
    "libpcre2": "pcre2",
    "libbz2": "bzip2",
    "bzip2": "bzip2",
    "liblzma": "xz",
    "xz": "xz",
    "libnghttp2": "nghttp2",
    "nghttp2": "nghttp2",
    "libprotobuf": "protobuf",
    "protobuf": "protobuf",
    "libboringssl": "boringssl",
    "boringssl": "boringssl",
    "libbrotli": "brotli",
    "brotli": "brotli",
    "libicu": "icu",
    "icu4c": "icu",
    "libharfbuzz": "harfbuzz",
    "libharfbuzz_ng": "harfbuzz",
    "harfbuzz": "harfbuzz",
    "libwebp": "libwebp",
    "libtiff": "libtiff",
    "libavcodec": "ffmpeg",
    "libavformat": "ffmpeg",
    "libavutil": "ffmpeg",
    "ffmpeg": "ffmpeg",
    "libopus": "opus",
    "libvpx": "libvpx",
    "libuv": "libuv",
    "libssh2": "libssh2",
    "libssh": "libssh",
    "dnsmasq": "dnsmasq",
    "busybox": "busybox",
    "dropbear": "dropbear",
    "lighttpd": "lighttpd",
    "nginx": "nginx",
    "apache": "apache-http-server",
    "hostapd": "hostapd",
    "wpa_supplicant": "wpa_supplicant",
    "dbus": "dbus",
    "libdbus": "dbus",
    "glib": "glib",
    "libglib": "glib",
    "bluez": "bluez",
    "kernel": "linux",
    "linux": "linux",
    "u-boot": "u-boot",
    "uboot": "u-boot",
    "grub": "grub2",
    "openssh": "openssh",
    "libopenssh": "openssh",
    "mbedtls": "mbedtls",
    "libmbedtls": "mbedtls",
    "wolfssl": "wolfssl",
    "libwolfssl": "wolfssl",
    "libnss": "nss",
    "nss": "nss",
    "libgnutls": "gnutls",
    "gnutls": "gnutls",
    "miniupnpc": "miniupnpc",
    "miniupnpd": "miniupnpd",
    "libminiupnpc": "miniupnpc",
    "libexif": "libexif",
    "libdrm": "libdrm",
    "libfuse": "libfuse",
    "libbpf": "libbpf",
    "libdav1d": "dav1d",
    "libyuv": "libyuv",
    "libheif": "libheif",
    "libavif": "libavif",
    "libjxl": "libjxl",
    "libzip": "libzip",
    "libopenjp2": "openjpeg",
    "openjp2": "openjpeg",
    "libraw": "libraw",
    "snappy": "snappy",
    "libjsoncpp": "jsoncpp",
    "libntfs-3g": "ntfs-3g",
    "libminijail": "minijail",
    "libperfetto": "perfetto",
    "libpiex": "piex",
    "libselinux": "selinux",
    "libtinyalsa": "tinyalsa",
    "android": "Android",
}


def _normalize_name(name: str) -> str:
    """Normalize component name to upstream project name for OSV lookup."""
    lower = name.lower().strip()
    # Strip shared-library suffixes including optional SONAME versions
    # such as libfoo.so.1.2, plus static library suffix.
    if lower.endswith(".a"):
        lower = lower[:-2]
    else:
        for suffix in (".so", ".dylib", ".dll"):
            marker = suffix + "."
            if marker in lower:
                lower = lower.split(marker, 1)[0]
                break
            if lower.endswith(suffix):
                lower = lower[: -len(suffix)]
                break
    # Direct alias lookup
    if lower in _NAME_ALIASES:
        return _NAME_ALIASES[lower]
    # Try without 'lib' prefix
    if lower.startswith("lib") and lower[3:] in _NAME_ALIASES:
        return _NAME_ALIASES[lower[3:]]
    # Preserve legacy numeric-suffix aliases such as libpng16 -> libpng.
    stripped = lower.rstrip("0123456789.")
    if stripped and stripped != lower:
        if stripped in _NAME_ALIASES:
            return _NAME_ALIASES[stripped]
        if stripped.startswith("lib") and stripped[3:] in _NAME_ALIASES:
            return _NAME_ALIASES[stripped[3:]]
        return stripped
    return lower


# Versions that aren't real version numbers
_INVALID_VERSIONS = {"detected", "unknown", "n/a", "boringssl", ""}


def _is_scannable(component: Component) -> bool:
    """Check if a component has enough info for a meaningful vulnerability query."""
    query_disposition = next(
        (
            str(prop.get("value", ""))
            for prop in component.properties
            if prop.get("name") == "firmware:vulnerability:query"
        ),
        "",
    )
    if query_disposition == "not-queryable-no-canonical-osv-package":
        return False
    source_project = next(
        (
            str(prop.get("value", ""))
            for prop in component.properties
            if prop.get("name") == "firmware:source:project"
        ),
        "",
    )
    if source_project == "external/lzma":
        # Android's external/lzma is the 7-Zip LZMA SDK, not XZ Utils.
        return False
    resolution_state = next(
        (
            str(prop.get("value", ""))
            for prop in component.properties
            if prop.get("name") == "firmware:version:resolution-state"
        ),
        "",
    )
    if resolution_state and resolution_state != "exact":
        structured_purl = bool(
            component.purl
            and not component.purl.startswith(("pkg:generic/", "pkg:apk/"))
        )
        if not (
            resolution_state == "unclassified"
            and structured_purl
            and not is_development_version(component.resolved_version)
        ):
            return False
    estimated_kind = next(
        (
            str(prop.get("value", ""))
            for prop in component.properties
            if prop.get("name") == "firmware:version:kind"
        ),
        "",
    )
    if estimated_kind.startswith(("estimated-source-revision", "estimated-apex", "estimated-apk")):
        return False
    ver = component.resolved_version.strip().lower()
    if not ver or ver in _INVALID_VERSIONS:
        return False
    # Skip floor landmark symbols (ending with +)
    if ver.endswith("+"):
        return False
    # Skip single-integer versions (e.g. '16' from OS platform fallback) - open source C/C++ libs always have major.minor
    if "." not in ver and component.component_type != "operating-system":
        # CalVer (e.g. 20260522) or package with non-generic purl is valid
        is_calver = ver.isdigit() and len(ver) >= 6
        has_real_purl = bool(component.purl and not component.purl.startswith("pkg:generic/"))
        if not (is_calver or has_real_purl):
            return False
    # Skip AOSP internal platform versions (e.g. '16 (AOSP ...)')
    if "aosp" in ver or "bp2a" in ver:
        return False
    # Skip pure Android framework components and HAL interfaces
    if (
        component.name.startswith("framework/")
        or component.name.startswith("android.")
        or "@" in component.name
    ):
        return False
    # Skip Android APK packages (pkg:apk/...) - they're not tracked in OSV
    if component.purl and component.purl.startswith("pkg:apk/"):
        return False
    # A non-generic ecosystem purl identifies the upstream package even when
    # the firmware keeps an Android Rust-style .dylib.so filename.
    if component.purl and not component.purl.startswith("pkg:generic/"):
        return True
    # Skip Android internal Rust dylibs
    if component.name.endswith(".dylib.so"):
        return False
    # Skip Java/Android package names (com.xxx.yyy style)
    if "." in component.name and not component.name.endswith(".so"):
        parts = component.name.split(".")
        if len(parts) >= 2 and all(p.replace("_", "").isalnum() for p in parts):
            return False
    # Known upstream project mapping
    normalized = _normalize_name(confirmed_upstream_identity(component))
    if normalized.lower() != component.name.lower():
        return _is_real_version(ver)
    # For libraries or binaries without known alias mapping:
    # only scan if version looks like a real upstream semver (e.g. 1.2.3)
    return _is_real_version(ver)


def _is_real_version(ver: str) -> bool:
    """Check if version looks like a genuine upstream version (e.g., 1.2.3, 7.79.1)."""
    parts = ver.split(".")
    if len(parts) < 2:
        return False
    try:
        int(parts[0])
        return True
    except ValueError:
        return False


def _component_property_values(component: Component, name: str) -> list[str]:
    values = []
    for prop in component.properties:
        if prop.get("name") != name:
            continue
        value = str(prop.get("value") or "").strip()
        if value and value not in values:
            values.append(value)
    return values


def _component_identity_key(component: Component) -> tuple[str, str, str, str]:
    return (
        component.name.strip().casefold(),
        component.resolved_version.strip(),
        component.purl.strip().casefold(),
        component.cpe.strip().casefold(),
    )


class VulnMatcher:
    def __init__(
        self,
        client: OSVClient | None = None,
        progress_callback: Callable[[int, int, str], None] | None = None,
    ):
        self._client = client or OSVClient()
        self._progress = progress_callback

    def scan(self, components: list[Component]) -> VulnScanResult:
        scannable = [c for c in components if _is_scannable(c)]
        grouped: dict[tuple[str, str, str, str], list[Component]] = {}
        for component in scannable:
            grouped.setdefault(_component_identity_key(component), []).append(component)
        unique_components = [items[0] for items in grouped.values()]
        result = VulnScanResult(
            total_component_occurrences=len(scannable),
            total_components_scanned=len(unique_components),
            duplicate_component_records=len(scannable) - len(unique_components),
        )

        if not scannable:
            return result

        # Deduplicate query payloads by full PURL or normalized package identity.
        seen: dict[str, int] = {}
        unique_queries: list[dict] = []
        query_map: list[int] = []  # maps unique component index -> unique_queries index

        for comp in unique_components:
            q = self._build_query(comp)
            query_identity = q.get("purl") or f"{q.get('ecosystem', '')}:{q.get('name', '')}"
            dedup_key = f"{query_identity.casefold()}@{q.get('version', '')}"
            if dedup_key in seen:
                query_map.append(seen[dedup_key])
            else:
                seen[dedup_key] = len(unique_queries)
                query_map.append(len(unique_queries))
                unique_queries.append(q)

        if self._progress:
            self._progress(0, len(unique_components), "Checking cache freshness...")

        is_fresh, age = self._client.check_cache_freshness()
        if age is not None and not is_fresh:
            result.errors.append(
                f"Vulnerability cache is {age:.1f}h old (>24h), refreshing from OSV..."
            )

        if self._progress:
            self._progress(
                0, len(unique_queries), f"Querying OSV ({len(unique_queries)} unique packages)..."
            )

        try:
            unique_results = self._client.query_with_cache(unique_queries)
        except (urllib.error.URLError, OSError) as e:
            result.errors.append(f"OSV API unreachable: {e}. Using cached data where available.")
            unique_results = [[] for _ in unique_queries]

        unique_vulnerability_ids: set[str] = set()
        component_groups = list(grouped.values())
        for idx, comp in enumerate(unique_components):
            if self._progress:
                self._progress(idx + 1, len(unique_components), comp.name)

            raw_vulns = unique_results[query_map[idx]]
            vulns = self._client.parse_vulns(
                raw_vulns,
                comp_version=comp.resolved_version,
                comp_name=comp.name,
                ecosystem=self._infer_ecosystem(comp),
                target_name=_normalize_name(confirmed_upstream_identity(comp)),
                component_purl=comp.purl,
            )
            occurrences = component_groups[idx]
            evidence_locations = sorted(
                {
                    location
                    for occurrence in occurrences
                    for location in _component_property_values(
                        occurrence,
                        "firmware:evidence:location",
                    )
                }
            )
            partitions = sorted(
                {
                    partition
                    for occurrence in occurrences
                    for partition in _component_property_values(
                        occurrence,
                        "firmware:partition",
                    )
                }
            )
            comp_result = ComponentVulnResult(
                component_name=comp.name,
                component_version=comp.resolved_version,
                purl=comp.purl,
                cpe=comp.cpe,
                component_occurrences=len(occurrences),
                evidence_locations=evidence_locations,
                partitions=partitions,
                vulnerabilities=vulns,
            )
            result.results.append(comp_result)
            result.total_vulnerabilities += len(vulns)
            for v in vulns:
                unique_vulnerability_ids.add(v.id)
                if v.match_tier == FindingTier.HIGH_CONFIDENCE:
                    result.high_confidence_finding_count += 1
                elif v.match_tier == FindingTier.DISTRIBUTION_CANDIDATE:
                    result.distribution_candidate_finding_count += 1
                # Threat intelligence enrichment (CISA KEV, EPSS, CNVD/CNNVD)
                cve_id = (
                    v.id
                    if v.id.startswith("CVE-")
                    else next((a for a in v.aliases if a.startswith("CVE-")), "")
                )
                if cve_id:
                    if is_cisa_kev(cve_id):
                        v.is_cisa_kev = True
                        kev_info = get_cisa_kev_info(cve_id)
                        if kev_info:
                            v.cisa_kev_due_date = kev_info.get("due_date", "")
                        result.cisa_kev_count += 1

                    epss_score, epss_perc = get_epss_score(cve_id, v.cvss_score)
                    v.epss_score = epss_score
                    v.epss_percentile = epss_perc
                    if epss_score >= 0.20:
                        result.high_epss_count += 1

                    cnvd, cnnvd = get_cnvd_cnnvd_ids(cve_id)
                    v.cnvd_id = cnvd
                    v.cnnvd_id = cnnvd

                if v.severity == Severity.CRITICAL:
                    result.critical_count += 1
                elif v.severity == Severity.HIGH:
                    result.high_count += 1
                elif v.severity == Severity.MEDIUM:
                    result.medium_count += 1
                elif v.severity == Severity.LOW:
                    result.low_count += 1
                else:
                    result.unknown_count += 1

        result.unique_vulnerability_count = len(unique_vulnerability_ids)
        return result

    def _build_query(self, component: Component) -> dict:
        if component.purl and not component.purl.startswith("pkg:generic/"):
            return {
                "purl": component.purl,
                "name": component.name,
                "version": component.resolved_version,
            }
        normalized = _normalize_name(confirmed_upstream_identity(component))
        ecosystem = self._infer_ecosystem(component)
        return {
            "name": normalized,
            "version": component.resolved_version,
            "ecosystem": ecosystem,
        }

    def _infer_ecosystem(self, component: Component) -> str:
        if component.purl:
            parts = component.purl.split("/")
            if len(parts) >= 2:
                scheme = parts[0].replace("pkg:", "")
                ecosystem_map = {
                    "npm": "npm",
                    "pypi": "PyPI",
                    "maven": "Maven",
                    "cargo": "crates.io",
                    "golang": "Go",
                    "nuget": "NuGet",
                    "gem": "RubyGems",
                    "composer": "Packagist",
                    "deb": "Debian",
                    "apk": "Alpine",
                    "rpm": "Red Hat",
                }
                return ecosystem_map.get(scheme, "")
        # "Android" as a component (the OS itself) - use Android ecosystem
        if component.name.lower() == "android":
            return "Android"
        return ""

"""Vulnerability scanning data models."""

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


class FindingTier(str, Enum):
    """How strongly the scan evidence supports a vulnerability match."""

    HIGH_CONFIDENCE = "high-confidence"
    DISTRIBUTION_CANDIDATE = "distribution-candidate"


class VulnReference(BaseModel):
    url: str
    type: str = ""


class Vulnerability(BaseModel):
    id: str
    summary: str = ""
    details: str = ""
    aliases: list[str] = []
    severity: Severity = Severity.UNKNOWN
    cvss_score: float | None = None
    cvss_vector: str = ""
    affected_versions: str = ""
    fixed_version: str = ""
    references: list[VulnReference] = []
    published: str = ""
    modified: str = ""
    match_tier: FindingTier | None = None
    # Threat Intelligence & Cross-Database Mapping
    is_cisa_kev: bool = False
    cisa_kev_due_date: str = ""
    epss_score: float | None = None
    epss_percentile: float | None = None
    cnvd_id: str = ""
    cnnvd_id: str = ""


class ComponentVulnResult(BaseModel):
    component_name: str
    component_version: str
    purl: str = ""
    cpe: str = ""
    component_occurrences: int = 1
    evidence_locations: list[str] = []
    partitions: list[str] = []
    vulnerabilities: list[Vulnerability] = []
    query_error: str = ""


class VulnScanResult(BaseModel):
    firmware_path: str = ""
    firmware_sha256: str = ""
    scan_timestamp: str = Field(default_factory=lambda: datetime.now().isoformat())
    total_component_occurrences: int = 0
    total_components_scanned: int = 0
    duplicate_component_records: int = 0
    total_vulnerabilities: int = 0
    unique_vulnerability_count: int = 0
    high_confidence_finding_count: int = 0
    distribution_candidate_finding_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    unknown_count: int = 0
    cisa_kev_count: int = 0
    high_epss_count: int = 0
    results: list[ComponentVulnResult] = []
    errors: list[str] = []

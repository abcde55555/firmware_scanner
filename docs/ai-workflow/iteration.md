# Current Iteration

Goal: resolve the scanner gaps identified by the FireTV Android scan and the
external Android 17 build-SBOM comparison, while keeping single-firmware
scanning as the only production SBOM source.

## Work Packages

- T001: full-filesystem discovery, kernel modules, Android boot/F2FS
  recognition, coverage telemetry and explicit failure states.
- T002: canonical version-state normalization, conflict preservation, SHA-1
  evidence and development-snapshot classification.
- T003: SPDX 3 file/relationship fidelity and partition-aware multi-image merge.
- T004: external build-SBOM evaluation/alignment, Grype provider integration
  and duplicate-section memory reduction. Build-SBOM alignment is not a
  production fusion path.

Dependencies: T002 and T003 depend on T001's discovered file inventory; T004
uses the canonical BOM/evidence output.

## Verification

Run focused tests during each task, then full `pytest -q`, Ruff and mypy before
integration. Real-FireTV rescan is required after the scanner changes if time
allows.

## Current Candidate State

- T001 `766e34f`: full-tree discovery, `.modinfo`, boot/F2FS classification,
  coverage telemetry.
- T002 `485c992` + `8bb113e`: canonical version state, raw-state retention,
  SHA-1 evidence, and boundary-safe development detection.
- T003 `e4d0eac` + `4a20bcc`: SPDX 3 file relationship fidelity, safe batch,
  partition-aware merge, and tar root-directory compatibility.
- T004 `bf84740` (core) + `8a86c9f` (AGPL workbench): bounded memory unpacking,
  build SPDX 2.3 alignment, and explicit Grype provider status.
- Verification: core `pytest -q` -> `912 passed, 41 skipped`;
  workbench `pytest -q` -> `28 passed`; workbench Ruff check/format pass.
- Full 27-image FireTV batch completed: 3,433 records, 5,427 files indexed,
  251 APKs, 186 kernel modules, 538.469 s, 1,027.8 MiB peak RSS.
- Android 17 build-SBOM alignment: 973 path/name matches, 911 upstream
  resolutions, 42 version conflicts, 26 CPE conflicts, 8 stale build CPEs.
- Release decision: user accepted the candidate for merge into `origin/main`
  and release tag `v0.39.0`. The production capability remains single-firmware
  scanning without build-SBOM fusion.
- Post-`v0.39.0` fix branch `fix/sbom-validation`: merged CycloneDX metadata and
  SPDX 3.0.1 serialization now pass official schema validation; regression
  tests and `tools/validate_sbom.py` are available for future verification.
- APK dependency follow-up on the same branch: APK application components now
  own `dependsOn` edges to embedded native, Maven/SDK and DEX-discovered
  components; duplicate CycloneDX `bom-ref` values are deterministically
  disambiguated and all 3,611 APK-to-embedded edges survive batch merging.
- OSV matching quality follow-up: mixed-case and shared-library names are
  normalized before querying, Maven records are matched against complete PURL
  coordinates, structured non-development `unclassified` packages are scanned,
  cache entries must match the stored query, and duplicate component records
  are consolidated with evidence aggregation. FireTV re-scan: 486 scannable
  records -> 432 unique identities / 429 queries; 1,472 matches across 686
  unique advisories, separated into 15 high-confidence and 1,457
  distribution/heuristic candidates. VEX 1.5/1.6 outputs pass official schemas.
- README refresh and demo: documented batch merging, APK dependency edges,
  vendored-schema validation boundaries, query-validated OSV caching,
  component-identity deduplication, and tiered vulnerability output; added an
  animated GIF recorded from a real ESP-IDF analysis using only generic
  relative paths (`firmware.bin` and `reports/demo/`).
- Public discoverability pass: added a live GitHub Pages HTML report demo for
  the ESP-IDF sample, refreshed the README hero and tool comparison against
  Syft/Grype, Trivy, and EMBA, and fixed the HTML report version label to use
  the current package version.

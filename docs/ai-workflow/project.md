# Project State and Source Index

## Goal

Make Firmware Scanner evidence-aware and complete across real Android firmware:
discover all scannable files, preserve explicit version/identity provenance,
surface coverage limits, and produce a high-quality SBOM from a single firmware
scan. Build-stage SBOMs are external evaluation references only; they are not
fused into the production SBOM.

## Source Index

- Product code: `src/firmware_scanner/`
- Unit tests: `tests/unit/`
- EROFS fix baseline: `8e4b30b` on `codex/erofs-parser-fix`
- FireTV scan evidence and comparison:
  `/home/kali/Desktop/work/project/Fire TV/scans/`
- WAIRZ enrichment workbench:
  `/home/kali/Desktop/work/project/wairz-workbench`

## Verified Current Facts

- EROFS metadata/directory/LZ4 compact parsing is fixed and byte-compared to
  `dump.erofs`.
- FireTV scan baseline improved from 322 to 3,260 component records; 78 are
  `exact`.
- Full-tree Android discovery now finds `odm_a`'s four overlay APKs and
  `vendor_dlkm_a`'s 186 ELF kernel modules with `.modinfo` evidence.
- Android boot/vendor_boot images are explicitly classified as
  `Android Boot Image`; F2FS is explicitly marked unsupported instead of
  receiving weak RTOS labels.
- T002 canonicalizes component version states and records SHA-1 plus SHA-256
  binary hashes while keeping development/Git-describe strings non-exact.
- T003 emits SPDX 3 `software_File`/hash/license relationships and safe
  partition-qualified CycloneDX/SPDX bundles through `firmware-scanner batch`.
- T004 adds Android build-SPDX alignment and a local Grype provider in the
  independent AGPL workbench. Missing Grype DBs return
  `provider_unavailable` with null counts and exit code 2.
- Product boundary (2026-12-18): the production capability is single-firmware
  scanning into an independent SBOM. Android 17 build-SBOM alignment is an
  offline quality benchmark/evaluation aid and does not add runtime input or
  build-stage fields to the production scanner output.
- Android 17 build SBOM proves `SOURCE -> UPSTREAM` (`VARIANT_OF`) and
  file-level `GENERATED_FROM`/`STATIC_LINK` are valuable build provenance.
- Core unit suite is at `912 passed, 41 skipped` on final branch head
  `8bb113e`; workbench suite is `28 passed` on commit `8a86c9f`.
- Full FireTV batch (27 images) produced 3,433 records, 2,099 non-empty
  versions, 5,427 indexed files, 251 APKs, and 186 kernel modules in 538.469 s
  with 1,027.8 MiB measured peak RSS.
- Android 17 alignment produced 973 path/name matches, 911 upstream
  resolutions, 42 version conflicts, 26 CPE conflicts, and 8 stale build CPE
  candidates without mutating scan BOMs.
- Release `v0.39.0` contains this accepted work; the production scanner remains
  a single-firmware SBOM source and build-stage alignment remains evaluation
  only.
- Post-release validation found and fixed CycloneDX merged-root metadata gaps
  and SPDX 3.0.1 schema violations. The fix branch adds official schema tests,
  vendored schemas, and `tools/validate_sbom.py`; the full FireTV output set
  was regenerated and validated.
- Android APKs are modeled as parent `application` components with
  `dependsOn` edges to embedded native libraries, Maven/SDK metadata and
  DEX-discovered components in both CycloneDX and SPDX 3.0.1; partition-aware
  merges preserve those edges.
- Vulnerability scanning now uses normalized OSV names, full Maven PURL
  matching, query-validated caching, global component-identity deduplication,
  and separate high-confidence versus distribution/heuristic tiers in JSON,
  HTML, VEX, and CLI output.
- README and animated terminal demo describe the current end-to-end capability
  set: single-image analysis, partition-aware batch merges, APK dependency
  graphs, official-schema validation, and tiered OSV reporting.
- A public GitHub Pages demo page links to a real standalone HTML report from
  the ESP-IDF sample; README first-screen positioning and comparison notes
  frame how the tool complements Syft/Grype, Trivy, and EMBA.

## Current Gaps

- F2FS parsing and compressed `.ko.gz`/`.ko.xz`/`.ko.zst` decoding remain
  intentionally unsupported and are reported explicitly.
- Random-access APK scanning avoids buffering, so full-archive hashes are
  emitted only when the raw bytes are already available.
- The core CLI has no XML exporter; coverage is emitted in JSON, CycloneDX,
  SPDX, and console output.
- Grype executable is present, but no valid local vulnerability DB is
  installed; the provider reports this condition rather than zero findings.
- Generic ELF vulnerability matches are reported as distribution/heuristic
  candidates; embedded backports and distribution patch revisions still require
  environment-specific verification.
- Release assets are produced by the repository's GitHub Actions release
  workflow after the `v0.39.0` tag is pushed.

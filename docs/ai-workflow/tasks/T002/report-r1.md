# T002 Implementation Report

- Task: `T002`, revision `1`, mode `implement`
- Workspace: `/home/kali/Desktop/work/project/firmware_scanner`
- Baseline: `8e4b30b`
- Candidate commits: `485c992`, `8bb113e` (dev-marker token boundary fix)

## Delivered

- Added a canonical resolution-state normalizer in
  `sbom/version_semantics.py`; merged duplicates now retain exactly one
  `firmware:version:resolution-state` and preserve differing raw values in
  `firmware:version:resolution-state:observed`.
- Development snapshots and Git-describe strings are classified as
  `estimated`, not `exact`; ABI/runtime/interface-only version kinds are also
  kept out of exact upstream release semantics.
- Added `firmware:binary:sha1` alongside SHA-256 for ELF/binary evidence, and
  for buffered APK archive evidence when raw bytes are available.
- Archive Maven/AndroidX metadata now assigns conservative
  `exact`/`estimated` states and marks conflicting records
  `conflict-unresolved`.
- Development markers now require identifier boundaries so vendor strings such
  as `com.amazon.device...` are not treated as `dev` snapshots.

## Acceptance Evidence

| AC | Result | Evidence |
|---|---|---|
| AC1 | PASS | `test_dedup_keeps_one_canonical_state_and_records_observed_states` verifies `estimated-parent-package` + `unknown` collapses to one canonical state with both raw values retained; duplicate identical states collapse without an observed property. |
| AC2 | PASS | `test_development_binary_versions_are_estimated_and_sha1_recorded` covers `8.5.0-DEV` and `21400-GITv2.10.0-...`; archive metadata tests cover `8.5.0-DEV`, Git-describe, and normal `1.2.3` release classification. |
| AC3 | PASS | ELF tests verify SHA-1/SHA-256 and exact release preservation; buffered APK test verifies location plus both hashes; real kernel-module output includes SHA-1/SHA-256 properties. |

## Verification Commands

- `PYTHONPATH=src python -m pytest tests/unit/test_version_evidence.py -q` -> `9 passed`
- `PYTHONPATH=src python -m pytest -q` -> `892 passed, 41 skipped`
- Subset FireTV batch output inspected: no component had multiple canonical
  resolution-state properties.
- Full FireTV bundle: 3,433 records, 2,099 non-empty versions, 314 actual
  alpha/beta/DEV/Git versions all `estimated`, no component with multiple
  resolution states.

## Limits

- Random-access APK scanning deliberately does not buffer the whole archive;
  SHA-1/SHA-256 is attached when bytes are already buffered (and for ELF
  binaries). This preserves the large-APK memory boundary.

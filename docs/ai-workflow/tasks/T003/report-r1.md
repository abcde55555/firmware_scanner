# T003 Implementation Report

- Task: `T003`, revision `1`, mode `implement`
- Workspace: `/home/kali/Desktop/work/project/firmware_scanner`
- Baseline: `8e4b30b`
- Candidate commits: `e4d0eac`, `4a20bcc` (safe root-directory tar fix)

## Delivered

- SPDX 3.0.1 output now emits deterministic document/package/file/license IDs,
  `software_File` elements with `verifiedUsing` hashes, `contains` file
  relationships, `hasDeclaredLicense` relationships to
  `simplelicensing_LicenseExpression`, and preserved scan-property evidence in
  package comments.
- Missing file locations and ambiguous hash sets are represented explicitly
  without inventing file identities.
- Added `sbom/merge.py` for partition-qualified CycloneDX merging and
  partition-qualified SPDX 3 graph merging; components are never collapsed
  across partitions.
- Added `firmware-scanner batch` and `batch.py` for sequential directory/tar
  processing, per-image outputs, merged CycloneDX 1.6 and SPDX 3.0.1 bundles,
  and a machine-readable batch summary.
- Tar members with absolute paths, `..`, symlinks, hardlinks, or special types
  are rejected before any image is extracted or scanned.

## Acceptance Evidence

| AC | Result | Evidence |
|---|---|---|
| AC1 | PASS | `tests/unit/test_sbom_merge.py` verifies file elements, SHA-1/SHA-256, `contains`, license expressions/relationships, deterministic IDs, and explicit missing/ambiguous evidence. |
| AC2 | PASS | `test_merge_cyclonedx_preserves_partitions_records_licenses_and_edges` verifies four records across two partitions, prefixed refs, licenses, and prefixed dependency edges; same-name/version components in duplicate partition names remain distinct. |
| AC3 | PASS | Directory and tar batch tests verify per-image files, merged bundles, manifest ignoring, and rejection of traversal/absolute/symlink/hardlink members before analysis. `CliRunner` test verifies the CLI entrypoint. |

## Verification Commands

- `PYTHONPATH=src python -m pytest tests/unit/test_sbom_merge.py -q` -> `12 passed`
- `PYTHONPATH=src python -m pytest -q` -> `904 passed, 41 skipped`
- Real 4-image subset batch -> 191 components, 191 `software_File` elements,
  387 relationships in the merged SPDX graph.

## Integration Note

The real full 27-image batch output is in
`/home/kali/Desktop/work/project/Fire TV/scans/20261218-all-fixes-check/full-batch-final`.

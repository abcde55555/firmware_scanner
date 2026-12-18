# T004 Implementation Report

- Task: `T004`, revision `1`, mode `implement`
- Core workspace: `/home/kali/Desktop/work/project/firmware_scanner`
- Branch: `codex/erofs-parser-fix`
- Core commits: `bf84740` (bounded memory), `8bb113e` (dev-marker boundary follow-up)
- Companion AGPL workspace: `/home/kali/Desktop/work/project/wairz-workbench`
- Companion commit: `8a86c9f`
- No remote push or merge to `main` was performed.

## Product Boundary

Confirmed by the user on 2026-12-18: build-stage SPDX data is an external
reference and evaluation corpus only. The production deliverable remains the
SBOM produced from scanning a single firmware. `align-build` intentionally
writes a separate comparison report and does not merge build-SPDX fields into
the scanner BOM.

## Delivered

- Core Android unpacking extracts only small bootstrap config files into
  `FirmwareSection`; APK/ELF payloads are no longer duplicated before the
  filesystem scanner runs. Raw fallback keeps one data reference, and embedded
  ext4 ranges are recorded as metadata and sliced one at a time.
- Workbench added `align-build` for SPDX 2.3 build SBOMs. It resolves
  `SOURCE`/`PREBUILT` variants to `UPSTREAM`, follows `GENERATED_FROM` and
  `STATIC_LINK`, prefers hash then normalized path then review-only name
  matching, flags version/CPE conflicts and stale build CPEs, and never
  mutates target scan BOMs.
- Added `GrypeProvider` plus CLI `grype`: `grype db status -o json` is checked
  first; missing/invalid DB returns `provider_unavailable`, `matches=null`,
  `match_count=null`, and process exit code 2. `db update` runs only through
  explicit `--update-db`.

## Acceptance Evidence

| AC | Result | Evidence |
|---|---|---|
| AC1 | PASS | Workbench unit tests cover SHA-1/SHA-256 hash priority, normalized path priority, name-only review candidates, upstream resolution, version/CPE conflicts, static links, and embedded-evidence host protection. Real full FireTV bundle alignment: 3,433 scan components; 973 matched (231 path, 742 name-only, 0 hash); 911 records with upstream refs; 42 version conflicts; 26 CPE conflicts; 8 stale build CPEs; input BOMs mutated=false. Hash matches are 0 because FireTV binaries and Android 17 Cuttlefish build files are different build outputs; hash matching itself is covered by unit tests. |
| AC2 | PASS | `tests/test_grype.py` covers missing executable, invalid DB, valid fake provider, no implicit update, explicit update, CLI report/exit code, and module entrypoint exit propagation. Real `grype 0.122.1` with missing DB produced `status=provider_unavailable`, `match_count=null`, reason `database does not exist`, exit code 2. |
| AC3 | PASS | `tests/unit/test_android_memory.py` verifies no APK/ELF sections materialized, one raw section retained, embedded ext4 range metadata (including exact-fit size), and fallback reason. An independent real mke2fs embedded-ext4 integration found Android + Maven components through the metadata path. Real `product_a` peak RSS recheck: 960.4 MiB vs old `product_a` metrics 1,886,552 KiB; pure Android scan phase was 63.3 s vs old 81 s. |

## Full FireTV Batch Evidence

Output:
`/home/kali/Desktop/work/project/Fire TV/scans/20261218-all-fixes-check/full-batch-final`

- 27 images processed sequentially; merged CycloneDX/SPDX bundle has 3,433
  partition-qualified records and no component with multiple canonical
  resolution states.
- Coverage totals: 5,427 files seen/indexed, 251 APKs, 1,142 libs, 284
  executables, 186 kernel modules, 93 framework JARs; no scan limit reached.
- Version states: 477 `exact`, 358 `estimated`, 562
  `estimated-parent-package`, 427 `estimated-platform-build`, 271
  `unclassified`, 1,334 `unknown`, 4 `conflict-unresolved`; 2,099 non-empty
  versions.
- Development markers: all 314 true alpha/beta/DEV/Git-describe versions are
  `estimated`; vendor strings containing `device` were not misclassified after
  the boundary fix.
- Merged SPDX graph: 3,461 `software_Package` (1 bundle root + 27 partition
  roots + components), 6,026 `software_File`, 9,499 `Relationship`, and 2
  license expressions.
- Full batch elapsed 538.469 s; monitor peak RSS 1,027.8 MiB. `product_a` was
  rechecked after the dev-marker boundary fix and the bundle was rebuilt from
  the 27 final per-image outputs; original full-batch timing is retained in
  `scan-metrics.json`.

## Verification Commands

- `PYTHONPATH=src python -m pytest -q` -> `912 passed, 41 skipped`
- Workbench: `pytest -q` -> `28 passed`; `ruff check src tests` and
  `ruff format --check src tests` -> passed
- Real `wairz-workbench align-build` against Android 17
  `snapi-sbom.spdx.json` -> completed with summary above
- Real `wairz-workbench grype` against local Grype -> explicit
  `provider_unavailable`, exit 2

## Residual Limits

- F2FS content parsing and compressed kernel-module decoding remain explicit
  unsupported paths rather than silent omissions.
- Random-access APK scanning does not buffer whole APKs for hashing.
- The core CLI has no XML exporter; coverage is available in JSON,
  CycloneDX, SPDX, and console output.
- Repository-wide strict mypy/Ruff baselines include pre-existing errors in
  untouched modules; targeted new-file Ruff checks pass, and workbench lint is
  clean. No remote push or main merge was done.

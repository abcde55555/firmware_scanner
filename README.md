<p align="center">
  <img src="docs/assets/firmware-scanner-banner.svg" alt="Firmware Scanner: evidence-aware firmware SBOM and vulnerability analysis" width="100%">
</p>

<div align="center">

**Static-first firmware SBOM, component recovery, and vulnerability analysis.**

[![CI](https://github.com/abcde55555/firmware_scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/abcde55555/firmware_scanner/actions/workflows/ci.yml)
[![GitHub release](https://img.shields.io/github/v/release/abcde55555/firmware_scanner?style=flat-square)](https://github.com/abcde55555/firmware_scanner/releases)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/github/license/abcde55555/firmware_scanner?style=flat-square)](LICENSE)
[![CycloneDX](https://img.shields.io/badge/CycloneDX-1.6-0b7285?style=flat-square)](https://cyclonedx.org/)
[![SPDX](https://img.shields.io/badge/SPDX-3.0.1-2563eb?style=flat-square)](https://spdx.dev/)

[Demo](#demo) ·
[Quick start](#quick-start) ·
[How it works](#how-it-works) ·
[Version evidence](#version-evidence) ·
[Reference databases](#reference-databases) ·
[Results](#reference-evaluations) ·
[Documentation](#documentation)

</div>

Firmware Scanner inspects firmware without executing binaries from the target.
It recursively unpacks Android and embedded images, identifies architecture,
RTOS, and platform families, inventories components and evidence-backed
versions, and builds partition-aware CycloneDX and SPDX SBOMs. Generated
documents are checked against vendored official schemas, and OSV matching
separates direct structured-package matches from distribution/heuristic
candidates.

> [!NOTE]
> Use Firmware Scanner only with firmware and artifacts you are authorized to
> inspect. The tool performs read-only static analysis and does not emulate or
> run target binaries.

## Demo

<p align="center">
  <img src="docs/assets/firmware-scanner-demo.gif" alt="Animated terminal demo: scanning an ESP-IDF image, generating CycloneDX and SPDX SBOMs, and validating them against official schemas" width="880">
</p>

This short animated terminal capture shows a real static-analysis run on an
ESP-IDF image, followed by schema validation of the generated BOMs:

```bash
firmware-scanner analyze firmware.bin -f all -o reports/demo

python tools/validate_sbom.py \
  reports/demo/firmware_sbom.json \
  reports/demo/firmware_cyclonedx_1.6.json \
  reports/demo/firmware_spdx_3.0.1.json
```

The demo uses generic filenames and relative output paths only; no host,
username, or absolute local directory is shown. The target firmware is never
executed. See [Quick Start](#quick-start) for installation and full options.

## Why Firmware Scanner?

Firmware rarely includes source manifests, lockfiles, or a reliable package
database. File names alone are not enough for a defensible SBOM. Firmware
Scanner combines independent observations and keeps each version claim scoped
to the evidence that supports it.

| Capability | What it does |
|---|---|
| **Firmware-aware unpacking** | Handles Android system, `super.img`, boot/vendor_boot, OTA, APEX, APK, EROFS, embedded Linux, RTOS images, U-Boot/FIT, ESP-IDF, archives, compressed containers, and nested artifacts |
| **Static component recovery** | Uses ELF symbols, imports, version APIs, read-only objects, source paths, language metadata, binary signatures, Android manifests, DEX metadata, package archives, and SDK properties |
| **Evidence-aware versions** | Distinguishes exact releases, estimates, source revisions, parent-package versions, platform builds, conflicts, and unknown |
| **Android SBOM graph** | Models each APK as an `application` component, links embedded native, Maven/SDK and DEX-discovered dependencies to the parent APK, and preserves partition-qualified edges in merged bundles |
| **Standards and format validation** | Emits CycloneDX 1.5/1.6 and SPDX 3.0.1, preserves vendor and evidence fields, and validates documents against vendored official CycloneDX, SPDX 2.3, and SPDX 3.0.1 JSON Schemas |
| **Tiered OSV matching** | Normalizes package names, queries Maven components by full PURL, validates cached queries, deduplicates scannable component identities, and separates `high-confidence` from `distribution-candidate` findings in JSON, HTML, VEX, and CLI output |
| **Reference database support** | Integrates pinned BLintDB identity candidates and NIST NSRL exact-file evidence without overwriting target versions |
| **Reproducible output** | Presents CycloneDX 1.5/1.6, SPDX 3.0.1, partition-qualified merged bundles, raw JSON, HTML, VEX, input hashes, rule lock hashes, and database provenance |
| **Extensible analysis** | Adds firmware formats, extractors, RTOS plugins, external rule packs, and optional radare2/Ghidra analysis |

## At a Glance

| Inputs and formats | Analysis | Outputs |
|---|---|---|
| Raw images, ELF, Intel HEX, S-Record | Architecture, endianness, RTOS, and platform detection | CycloneDX 1.5/1.6 |
| Android system, `super.img`, boot/vendor_boot, OTA, APEX, APK, EROFS | Evidence-scoped component/version recovery and APK dependency graph | SPDX 3.0.1 |
| Allwinner IMAGEWTY, FIT/U-Boot, ESP-IDF, compressed/archive inputs | Partition-aware batch merge and coverage/evidence reporting | Merged CycloneDX 1.6 and SPDX 3.0.1 bundles |
| Embedded filesystems and nested files | Normalized OSV matching with deduplication and confidence tiers | Standalone HTML, raw JSON, VEX, and schema validation reports |

## Quick Start

### Download a prebuilt executable

Linux, Windows, and macOS standalone builds are published on the
[latest release](https://github.com/abcde55555/firmware_scanner/releases/latest).
Verify the downloaded archive against `SHA256SUMS`, extract it, and run:

```bash
./firmware-scanner --help
```

On Windows, run `firmware-scanner.exe`. Standalone builds contain the core
static analyzer and built-in rule packs; install from source when using optional
radare2 or Ghidra Python integrations.

### Install from source

```bash
git clone https://github.com/abcde55555/firmware_scanner.git
cd firmware_scanner
python3 -m pip install -e .
```

For Android images, include the Android extra:

```bash
python3 -m pip install -e ".[android]"
```

Verify the installation:

```bash
firmware-scanner --help
firmware-scanner check-deps
```

### Generate an SBOM

```bash
firmware-scanner analyze firmware.img -f all -o reports/
```

The output directory contains CycloneDX, SPDX, HTML, and raw JSON reports.
Choose a single format when integrating with another pipeline:

```bash
firmware-scanner analyze firmware.img -f sbom -o firmware.cdx.json
firmware-scanner analyze firmware.img -f spdx -o firmware.spdx.json
```

Validate the generated BOMs against the vendored official schemas:

```bash
python tools/validate_sbom.py \
  reports/firmware_sbom.json \
  reports/firmware_cyclonedx_1.6.json \
  reports/firmware_spdx_3.0.1.json
```

Android APKs are emitted as `application` components. Embedded native
libraries, Maven/SDK metadata and DEX-discovered libraries are emitted as
separate components, with CycloneDX `dependsOn` edges and SPDX 3.0.1
`dependsOn` relationships from the parent APK. Duplicate `bom-ref` values are
disambiguated deterministically so every component record can be referenced
unambiguously.

### Batch Android images

```bash
# Directory or tar of partition images; outputs stay per-image plus merged bundles
firmware-scanner batch images/ --output bundle/ --no-deep
```

Batch mode scans images sequentially, keeps coverage and version evidence
per partition, and writes merged CycloneDX 1.6 and SPDX 3.0.1 bundles together
with a machine-readable `batch-summary.json`. Tar inputs are validated before
extraction: absolute paths, `..`, symlinks, hardlinks, and special members are
rejected. Partition-qualified APK dependency edges are preserved in both
merged bundles.

### Inspect or unpack before analysis

```bash
# Architecture, hashes, and likely RTOS
firmware-scanner detect firmware.img -v

# Extract detected top-level sections
firmware-scanner unpack firmware.img -o unpacked/
```

### Attach reference databases

```bash
firmware-scanner analyze system.img -f all -o reports/ \
  --blint-db /path/to/blint.db \
  --nsrl-db /path/to/android_minimal.db
```

Validate database release, size, SHA-256, schema, and production query paths:

```bash
firmware-scanner database-audit \
  --blint-db /path/to/blint.db \
  --nsrl-db /path/to/android_minimal.db \
  --verify-database-integrity \
  -o database-audit.json
```

### Scan for known vulnerabilities

```bash
# Analyze a firmware image, query OSV, and write a VEX-enabled SBOM
firmware-scanner vuln-scan firmware.img -f vex -o firmware.vex.cdx.json

# Reuse an existing CycloneDX or SPDX SBOM
firmware-scanner vuln-scan firmware.cdx.json -f all -o vulnerability-reports/
```

Vulnerability lookup uses OSV and a local 24-hour cache. Package names are
normalized for OSV, Maven components are queried by full PURL, and identical
scannable component records are consolidated while retaining occurrence,
partition, and evidence-location provenance. Source revision, parent-package,
and platform-build estimates remain non-exact; `unclassified` versions are
eligible only for non-development components with a structured package URL.
Cached results are reused only when the stored query matches the current
package name, version, ecosystem, or PURL.

Results are reported in two tiers. `high-confidence` findings are direct
structured-ecosystem matches (for example Maven CVE/GHSA records).
`distribution-candidate` findings are matches derived from Linux distribution
advisories for generic components and require backport/patch verification.
JSON, HTML, VEX, and CLI summaries report deduplicated component matches,
unique advisories, and both tiers separately. Result rows include
`component_occurrences`, `evidence_locations`, `partitions`, and a per-finding
`match_tier`; VEX entries expose `firmware:vulnerability:match-tier`
(`high-confidence`, `distribution-candidate`, or `mixed`).

## How It Works

```mermaid
flowchart LR
    A[Firmware image] --> B[Format routing]
    B --> C[Recursive unpack]
    C --> D[Architecture + RTOS]
    C --> E[ELF / APK / APEX / DEX / archives / metadata]
    E --> F[Identity evidence]
    E --> G[Version evidence]
    F --> H[Evidence resolver]
    G --> H
    I[Rule lock] --> H
    J[BLintDB / NSRL] --> H
    H --> K[Component inventory]
    K --> L[CycloneDX / SPDX / HTML / JSON / VEX]
    L --> N[Vendored official schema validation]
    K --> M[OSV normalized matching + identity dedup]
    M --> O[High-confidence / distribution candidates]
```

The analysis pipeline is:

1. Load the image and compute content hashes.
2. Detect and recursively unpack supported containers.
3. Identify CPU architecture, endianness, and RTOS/platform family.
4. Recover component identity from symbols, signatures, metadata, source paths,
   package definitions, and optional reference databases.
5. Resolve versions with the strongest available evidence and explicit
   abstention when evidence conflicts or is incomplete.
6. Deduplicate component identities and queries while preserving occurrence,
   evidence locations, partitions, and provenance.
7. Generate standards-based reports and machine-readable operator artifacts,
   including APK-to-embedded-component dependency edges.
8. Validate CycloneDX/SPDX structures against vendored official schemas, and
   present OSV results with unique advisory counts and confidence tiers.

## Version Evidence

“Version present” is not the same as “version proven.” Firmware Scanner keeps
the evidence tier and resolution scope attached to each component.

| State | Meaning |
|---|---|
| `exact` | A defensible release claim supported by target or build evidence |
| `estimated-source-revision` | A source snapshot is known, but no upstream release was proven |
| `estimated-aosp-source-revision` | An official AOSP manifest project revision was selected through source-path evidence |
| `estimated-aosp-release` | A source tree declares a release, but the target binary is not independently proven |
| `estimated-platform-build` | The component belongs to an Android image build; this is not an upstream library release |
| `estimated-parent-package` | The version belongs to a containing APK, APEX, or package |
| `estimated` | A version was observed or inferred, but does not meet the exact-release evidence threshold |
| `unclassified` | A version is present without enough scanner evidence to assign a stronger tier |
| `equivalence-class` | Multiple releases cannot be distinguished from the available evidence |
| `conflict-unresolved` | Contradictory evidence was retained and no version was selected |
| `unknown` | The component is identified but no target release can be claimed |

Outputs also retain source paths, file offsets, symbol sets, hashes, component
relationships, rule versions, and database digests where available.

For vulnerability matching, `unclassified` is accepted only when the version is
non-development and the component carries a structured package URL such as
Maven; generic ELF components with unconfirmed versions remain excluded from
automatic querying.

## Reference Databases

External databases are treated as evidence sources, not version truth.

| Database | Used for | Important boundary |
|---|---|---|
| [BLintDB](https://github.com/AppThreat/blint-db) | Project identity candidates from symbols, imports, and fingerprints | A reference build version is not automatically the target version |
| [NIST NSRL](https://www.nist.gov/itl/csd/secure-systems-and-applications/national-software-reference-library-nsrl/nsrl-download-0) | Exact file hashes and distribution provenance | Rebuilt or OEM-modified files usually do not match, and package versions are not always upstream library versions |

Database releases are pinned through immutable manifests containing release,
size, SHA-256, schema, source URL, license, architecture, and evidence
semantics. Integrity verification is enabled by default.

## Supported Coverage

<details>
<summary><strong>Firmware and container formats</strong></summary>

- Raw `.bin`, `.img`, and `.fw`
- ELF images
- Intel HEX and Motorola S-Record
- Android system images, `super.img`, Android boot/vendor_boot, OTA, APEX, APK, and EROFS
- F2FS images are recognized explicitly and reported as unsupported rather than assigned a weak filesystem/RTOS guess
- Allwinner PhoenixSuit/LiveSuite images
- FIT and U-Boot-oriented containers
- ESP-IDF images
- Compressed images and archive containers
- CramFS, JFFS2, and related embedded filesystem extraction paths

</details>

<details>
<summary><strong>Architectures and platforms</strong></summary>

- ARM and AArch64
- MIPS
- RISC-V
- x86 and x86-64
- Xtensa
- Android and embedded Linux
- FreeRTOS, Zephyr, RT-Thread, ESP-IDF, VxWorks, ThreadX/Azure RTOS,
  NuttX, LiteOS, uC/OS, Mbed, RIOT, and Linux-family plugins

</details>

<details>
<summary><strong>Component evidence</strong></summary>

- ELF symbols and imported dependencies
- Documented version getters, structs, objects, and exported strings
- Go build metadata
- Rust crate paths, audits, and source-location candidates
- Java/Maven, Python, Node.js, and Android metadata
- Package archives and package-manager/manifest records
- APK embedded native libraries, Maven/SDK records, DEX-discovered libraries,
  and parent APK dependency edges
- Filename releases under restrictive product-version rules
- Android source paths, source manifests, build IDs, APEX, and NOTICE data
- Cryptographic asset and AI runtime inventory (`CBOM` / `AIBOM`)
- Exact-file and symbol/import candidates from reference databases

</details>

<details>
<summary><strong>SBOM, validation, and vulnerability analysis</strong></summary>

- CycloneDX 1.5 and 1.6 generation with root metadata, hashes, properties,
  APK dependency edges, unique `bom-ref` values, and optional VEX
- SPDX 3.0.1 JSON-LD generation with package/file evidence, hashes, vendor
  evidence, relationships, and APK dependency edges
- Partition-aware batch merging for multi-image firmware bundles
- `tools/validate_sbom.py` against vendored official CycloneDX 1.5/1.6,
  SPDX 2.3, and SPDX 3.0.1 JSON Schemas, including ATV/ASRock metadata checks
- OSV lookup with normalized names, full Maven PURLs, query-validated caching,
  component-identity deduplication, evidence aggregation, and two-tier
  `high-confidence` / `distribution-candidate` reporting

</details>

## Reference Evaluations

These results come from authorized local firmware corpora and are not a
market-wide benchmark. They measure usable version-field coverage, not the
proportion of a whole image with independently established truth.

| Corpus | All component coverage | Native-library coverage | Exact-version rows |
|---|---:|---:|---:|
| Android 4.4 / ARM32 embedded image | **292/582, 50.17%** | **138/312, 44.23%** | 120 |
| Android 16 / x86-64 system image | **866/1,129, 76.71%** | **654/774, 84.50%** | 230 |

For the Android 4.4 evaluation, 15 newly recovered AOSP source/platform
observations matched an independently prepared calibration map:
**15 correct, 0 errors, 0 adjacent-only matches**. The calibration set informed
the rules and is not an untouched held-out set.

### Latest local validation snapshot (2026-12-18)

On the local 27-image FireTV `SLMAIN14` batch:

- **Batch output**: 3,433 merged component records, 251 APKs, 186 kernel
  modules, and 5,427 indexed files.
- **Format validation**: 84 official-schema format checks across per-image
  CycloneDX 1.5/1.6, merged CycloneDX, per-image/merged SPDX 3.0.1, and an
  Android 17 SPDX 2.3 input; 0 invalid. All 55 CycloneDX documents passed the
  additional ATV/ASRock metadata checks. Validation records remain with the
  generated scan outputs and are not stored in Git.
  This is JSON Schema/structural validation, not full SPDX 3 SHACL semantic
  reasoning.
- **APK graph**: 3,611 APK-to-embedded-component dependency edges were preserved
  in both merged CycloneDX and SPDX outputs, with unique CycloneDX `bom-ref`
  values and no dangling references.
- **OSV matching**: 486 scannable BOM records were consolidated into 432 unique
  component identities (54 duplicate records merged into occurrence/evidence
  fields) and 429 unique queries. The scan produced 1,472 component-vulnerability
  matches across 686 unique advisory IDs: 15 `high-confidence` matches and
  1,457 `distribution-candidate` matches requiring backport/patch verification.

See:

- [v0.36 provenance release notes](docs/version-0.36-aosp-source-fallback-2026-11-20.md)
- [Version evidence research](docs/version-evidence-hardening-2026-11-20.md)
- [Database and Rust validation](docs/database-and-rust-version-validation-2026-11-20.md)

## Safety and Limits

- Firmware Scanner does not execute target binaries.
- Parsers use bounded reads and explicit coverage warnings for oversized or
  unsupported artifacts.
- Network access is required only for OSV vulnerability queries; cached results
  can be reused when available.
- A missing version is a valid result. Static evidence can be stripped, patched,
  inlined, or shared across multiple releases.
- Vendor backports may make an upstream version alone insufficient for
  vulnerability status.
- `high-confidence` marks a direct structured-ecosystem package match; it is
  not proof of exploitability. `distribution-candidate` marks matches derived
  from distribution advisories for generic components and requires patch and
  backport verification.
- APK `dependsOn` edges record components observed inside an APK archive; they
  do not prove that the application loads every library at runtime.
- Schema validation checks structure against vendored JSON Schemas and key
  SPDX relationship/creation-info references; it does not replace full SPDX 3
  SHACL semantic validation.
- BLintDB reference versions and NSRL distribution versions do not overwrite
  target component versions.
- VEX and vulnerability results are candidates until reachability, patch state,
  vendor configuration, and applicability are independently assessed.

## CLI

| Command | Purpose |
|---|---|
| `analyze` | Full unpacking, component analysis, SBOM, and report generation |
| `batch` | Scan a directory or tar of images sequentially and merge partition-qualified SBOMs |
| `detect` | Architecture, hashes, and likely RTOS detection |
| `unpack` | Extract detected top-level sections |
| `vuln-scan` | OSV matching from firmware or an existing SBOM |
| `vuln-update` | Refresh or clear the local OSV cache |
| `database-audit` | Verify external database integrity, schema, and query controls |
| `plugins` | List RTOS plugins and extractor availability |
| `check-deps` | Report optional external-tool availability |
| `init` | Create a local configuration file |

Run `firmware-scanner <command> --help` for all options.

## Extending Firmware Scanner

Custom rules and integrations are ordinary versioned inputs:

- Firmware format handlers: `src/firmware_scanner/firmware/formats/`
- RTOS analyzers: `src/firmware_scanner/rtos/plugins/`
- Component extractors: `src/firmware_scanner/extraction/extractors/`
- Signature and provenance packs: `src/firmware_scanner/data/`

Third-party plugins can register through the
`firmware_scanner.rtos_plugins` and `firmware_scanner.extractors` entry-point
groups. Every built-in JSON data pack is protected by `rules.lock.json`, so
reports can identify the exact rule release and SHA-256 used for a scan.

## Development

```bash
python3 -m pip install -e ".[dev]"
pytest
ruff check src tests
mypy src
```

Validate generated files against the vendored official CycloneDX 1.5/1.6,
SPDX 2.3, and SPDX 3.0.1 schemas; CycloneDX validation also enforces the
ATV-SBOM root metadata fields and ASRock properties:

```bash
python tools/validate_sbom.py \
  reports/firmware_sbom.json \
  reports/firmware_cyclonedx_1.6.json \
  reports/firmware_spdx_3.0.1.json
```

Pass only SBOM files to the validator; raw `*_analysis.json` files are operator
artifacts and use a different structure. Schema sources, licenses, and SHA-256
digests are documented in
[`tests/schemas/README.md`](tests/schemas/README.md).

Optional integrations:

```bash
python3 -m pip install -e ".[radare2]"
python3 -m pip install -e ".[ghidra]"
python3 -m pip install -e ".[full]"
```

## Documentation

- [Installation](docs/INSTALL.md)
- [Architecture and development](docs/DEVELOPMENT.md)
- [Extension guide](docs/EXTENSION_GUIDE.md)
- [Release process](docs/RELEASING.md)
- [Technical principles](docs/TECHNICAL_PRINCIPLES.md)
- [Product requirements](docs/PRD.md)
- [Roadmap](docs/ROADMAP.md)
- [Test report](docs/TEST_REPORT.md)
- [Versioned release notes](docs/)

## Contributing

Issues and focused pull requests are welcome. When reporting a detection
problem, include the scanner version, rule lock hash, component location,
relevant evidence, and a sanitized reproducer where possible. Do not upload
confidential firmware or unrelated proprietary artifacts to a public issue.

For security-sensitive reports, avoid public disclosure until a private
maintainer channel is agreed.

## License

Firmware Scanner is released under the [MIT License](LICENSE).

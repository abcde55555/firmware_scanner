# Vendored SBOM Validation Schemas

These unmodified schemas are used by `tests/unit/test_sbom_schema_validation.py`
and `tools/validate_sbom.py` so validation is deterministic and does not require
network access during tests.

Sources and SHA-256 digests:

- `cyclonedx/bom-1.5.schema.json`
  - Source: `https://cyclonedx.org/schema/bom-1.5.schema.json`
  - License: Apache-2.0 (stated in the schema `$comment`)
  - SHA-256: `a00fcba23a44b72179ac1f288be4c3529b59f6e1b3719709a40685f177516b46`
- `cyclonedx/bom-1.6.schema.json`
  - Source: `https://cyclonedx.org/schema/bom-1.6.schema.json`
  - License: Apache-2.0 (stated in the schema `$comment`)
  - SHA-256: `1ebcb88a2c845ecb6ff7bee7aeabdff9422cb0347f3d6875b241bd444b7e098f`
- `cyclonedx/jsf-0.82.schema.json`
  - Source: `https://cyclonedx.org/schema/jsf-0.82.schema.json`
  - License: Apache-2.0
  - SHA-256: `2faf5eb3651f2ae5f46091a131770d8d847bbd121139d19c85fc7051bfa58c46`
- `cyclonedx/spdx.schema.json`
  - Source: `https://cyclonedx.org/schema/spdx.schema.json`
  - License: Apache-2.0 / SPDX metadata terms
  - SHA-256: `33863a360fc4d348e183d89c1ca7aa0877f481e7eb55be2d4102a30386188a10`
- `spdx/spdx-2.3.schema.json`
  - Source: `https://raw.githubusercontent.com/spdx/spdx-spec/v2.3/schemas/spdx-schema.json`
  - License: SPDX specification / Community-Spec-1.0
  - SHA-256: `239208b7ac287b3cf5d9a9af23f9d69863971102a5e1587a27a398b43490b89b`
- `spdx/spdx-3.0.1.schema.json`
  - Source: `https://spdx.org/schema/3.0.1/spdx-json-schema.json`
  - License: SPDX specification / Community-Spec-1.0
  - SHA-256: `582c64e809d5b3ef9bd0c4de13a32391b47b0284a3e8d199569fb96f649234b1`

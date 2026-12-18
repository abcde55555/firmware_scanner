"""Read Linux kernel module identity metadata from ELF ``.modinfo`` sections."""

from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote

from ..extraction.models import Component, ExtractionMethod, VersionConfidence

_MAX_MODINFO_BYTES = 4 * 1024 * 1024
_KEY_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_ALLOWED_FIELDS = {
    "name",
    "vermagic",
    "srcversion",
    "license",
    "depends",
    "alias",
    "description",
    "author",
    "parm",
    "parmtype",
    "retpoline",
    "intree",
    "scmversion",
    "sig_id",
    "signer",
    "sig_key",
    "sig_hashalgo",
    "sig_digest",
}
_REPEATED_FIELDS = {"alias", "parm", "parmtype"}


@dataclass(frozen=True)
class KernelModuleInfo:
    name: str
    fields: dict[str, list[str]] = field(default_factory=dict)
    has_modinfo: bool = False

    def first(self, key: str) -> str:
        values = self.fields.get(key, [])
        return values[0] if values else ""

    def all(self, key: str) -> list[str]:
        return list(self.fields.get(key, []))


def _normalise_module_name(filename: str) -> str:
    name = Path(filename).name
    lowered = name.lower()
    for suffix in (".ko.xz", ".ko.gz", ".ko.zst", ".ko"):
        if lowered.endswith(suffix):
            return name[: -len(suffix)]
    return Path(name).stem


def _section_header(
    data: bytes,
    offset: int,
    *,
    is_64_bit: bool,
    endian: str,
) -> tuple[int, int, int, int] | None:
    if is_64_bit:
        if offset + 64 > len(data):
            return None
        name, kind = struct.unpack_from(f"{endian}II", data, offset)
        section_offset, size = struct.unpack_from(f"{endian}QQ", data, offset + 24)
    else:
        if offset + 40 > len(data):
            return None
        name, kind, _flags, _addr, section_offset, size = struct.unpack_from(
            f"{endian}IIIIII", data, offset
        )
    return name, kind, section_offset, size


def _extract_modinfo_section(data: bytes) -> bytes | None:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return None
    elf_class = data[4]
    elf_data = data[5]
    if elf_class not in (1, 2) or elf_data not in (1, 2):
        return None
    is_64_bit = elf_class == 2
    endian = "<" if elf_data == 1 else ">"

    if is_64_bit:
        section_offset = struct.unpack_from(f"{endian}Q", data, 40)[0]
        section_entry_size = struct.unpack_from(f"{endian}H", data, 58)[0]
        section_count = struct.unpack_from(f"{endian}H", data, 60)[0]
        string_table_index = struct.unpack_from(f"{endian}H", data, 62)[0]
        minimum_entry_size = 64
    else:
        section_offset = struct.unpack_from(f"{endian}I", data, 32)[0]
        section_entry_size = struct.unpack_from(f"{endian}H", data, 46)[0]
        section_count = struct.unpack_from(f"{endian}H", data, 48)[0]
        string_table_index = struct.unpack_from(f"{endian}H", data, 50)[0]
        minimum_entry_size = 40

    if (
        section_count == 0
        or section_count > 65535
        or section_entry_size < minimum_entry_size
        or string_table_index >= section_count
    ):
        return None
    table_size = section_entry_size * section_count
    if section_offset <= 0 or section_offset + table_size > len(data):
        return None

    string_header = _section_header(
        data,
        section_offset + string_table_index * section_entry_size,
        is_64_bit=is_64_bit,
        endian=endian,
    )
    if string_header is None:
        return None
    _, _, strings_offset, strings_size = string_header
    if strings_offset + strings_size > len(data) or strings_size > _MAX_MODINFO_BYTES:
        return None
    string_table = data[strings_offset : strings_offset + strings_size]

    for index in range(section_count):
        header = _section_header(
            data,
            section_offset + index * section_entry_size,
            is_64_bit=is_64_bit,
            endian=endian,
        )
        if header is None:
            return None
        name_offset, _, payload_offset, payload_size = header
        if name_offset >= len(string_table):
            continue
        end = string_table.find(b"\0", name_offset)
        if end < 0:
            end = len(string_table)
        if string_table[name_offset:end] != b".modinfo":
            continue
        if payload_size > _MAX_MODINFO_BYTES or payload_offset + payload_size > len(data):
            return None
        return data[payload_offset : payload_offset + payload_size]
    return None


def _parse_modinfo(raw: bytes) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for token in raw.split(b"\0"):
        if not token or b"=" not in token:
            continue
        key_bytes, value_bytes = token.split(b"=", 1)
        try:
            key = key_bytes.decode("ascii").strip()
            value = value_bytes.decode("utf-8", errors="replace").strip()
        except UnicodeDecodeError:
            continue
        if key not in _ALLOWED_FIELDS or not _KEY_PATTERN.fullmatch(key):
            continue
        values = fields.setdefault(key, [])
        if key in _REPEATED_FIELDS or value not in values:
            values.append(value)
    return fields


def _fallback_modinfo(data: bytes) -> bytes | None:
    """Best-effort bounded extraction when section headers are unavailable."""
    search_limit = min(len(data), 32 * 1024 * 1024)
    for marker in (b"name=", b"vermagic="):
        position = data.find(marker, 0, search_limit)
        if position < 0:
            continue
        start = max(0, position - 64)
        end = min(len(data), position + _MAX_MODINFO_BYTES)
        window = data[start:end]
        first_token = window.find(marker)
        if first_token < 0:
            continue
        candidate = window[first_token:]
        # Stop at the first clearly invalid binary run while retaining all
        # adjacent key=value strings that belong to .modinfo.
        tokens: list[bytes] = []
        for token in candidate.split(b"\0"):
            if not token:
                if tokens:
                    break
                continue
            if b"=" not in token:
                break
            key = token.split(b"=", 1)[0]
            try:
                key_text = key.decode("ascii")
            except UnicodeDecodeError:
                break
            if not _KEY_PATTERN.fullmatch(key_text):
                break
            tokens.append(token)
            if len(tokens) >= 512:
                break
        if tokens:
            return b"\0".join(tokens)
    return None


def parse_kernel_module(data: bytes, filename: str) -> KernelModuleInfo | None:
    """Parse a Linux ``.ko`` ELF without interpreting vermagic as a release."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return None
    raw_modinfo = _extract_modinfo_section(data)
    if raw_modinfo is None:
        raw_modinfo = _fallback_modinfo(data)
    fields = _parse_modinfo(raw_modinfo) if raw_modinfo else {}
    module_name = (fields.get("name") or [""])[0].strip()
    if not module_name or len(module_name) > 256:
        module_name = _normalise_module_name(filename)
    return KernelModuleInfo(
        name=module_name,
        fields=fields,
        has_modinfo=bool(fields),
    )


def kernel_module_component(data: bytes, path: str, info: KernelModuleInfo) -> Component:
    """Build an identity-only BOM component for a kernel module."""
    sha256 = hashlib.sha256(data).hexdigest()
    sha1 = hashlib.sha1(data).hexdigest()
    properties: list[dict[str, str]] = [
        {"name": "firmware:evidence:location", "value": path},
        {"name": "firmware:binary:sha256", "value": sha256},
        {"name": "firmware:binary:sha1", "value": sha1},
        {"name": "firmware:version:resolution-state", "value": "unknown"},
        {"name": "firmware:version:kind", "value": "kernel-module-identity"},
    ]
    for key, values in info.fields.items():
        for value in values:
            properties.append(
                {
                    "name": f"firmware:kernel-module:{key.replace('_', '-')}",
                    "value": value,
                }
            )
    if not info.has_modinfo:
        properties.append({"name": "firmware:kernel-module:modinfo-status", "value": "missing"})
    evidence = (
        f"ELF .modinfo name={info.first('name')}" if info.has_modinfo else "ELF kernel module"
    )
    return Component(
        name=info.name,
        component_type="library",
        resolved_version="",
        purl=f"pkg:generic/linux-kernel-module/{quote(info.name, safe='._-')}",
        description=f"Linux kernel module at {path}",
        versions=[
            VersionConfidence(
                version="",
                confidence=0.75 if info.has_modinfo else 0.60,
                method=(
                    ExtractionMethod.BINARY_SIGNATURE
                    if info.has_modinfo
                    else ExtractionMethod.STRING_PATTERN
                ),
                evidence=evidence,
            )
        ],
        properties=properties,
    )

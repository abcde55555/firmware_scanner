"""Memory-boundary regressions for Android image unpacking."""

from __future__ import annotations

import struct
from pathlib import Path
from types import SimpleNamespace

from firmware_scanner.firmware.formats.android_system import AndroidSystemImageFormat


def test_filesystem_unpack_does_not_materialize_apk_and_elf_sections():
    read_calls: list[str] = []

    class Reader:
        def read_file(self, path: str, max_size: int = 16 * 1024 * 1024):
            read_calls.append(path)
            if path.endswith("build.prop"):
                return b"ro.build.version.release=14\n"
            return b"\x7fELFlarge-payload"

        def list_directory(self, path: str):
            return [
                SimpleNamespace(name="Demo.apk", is_file=True, is_dir=False),
                SimpleNamespace(name="libdemo.so", is_file=True, is_dir=False),
            ]

        def file_size(self, path: str) -> int:
            return 1024 * 1024

    sections = AndroidSystemImageFormat()._extract_filesystem_sections(Reader(), "system")

    assert sections
    assert all(section.section_type == "config" for section in sections)
    assert not any(path.endswith((".apk", ".so", ".ko", ".jar")) for path in read_calls)
    assert all(section.data for section in sections)


def test_raw_android_records_embedded_ranges_without_copying_slices():
    offset = 4096
    data = bytearray(offset + 16 * 1024)
    data[offset : offset + 0x440] = b"\0" * 0x440
    data[offset + 0x438 : offset + 0x43A] = b"\x53\xef"
    struct.pack_into("<I", data, offset + 0x404, 16)  # block count
    struct.pack_into("<I", data, offset + 0x418, 0)  # 1024-byte blocks

    result = AndroidSystemImageFormat()._unpack_raw_android(bytes(data), Path("raw_dump.img"))

    assert result.metadata["embedded_filesystems"] == [
        {"type": "ext4", "offset": offset, "size": 16 * 1024}
    ]
    assert not any("_ext4_" in section.name for section in result.sections)
    assert len(result.sections) == 1
    raw_section = result.sections[0]
    assert raw_section.section_type == "raw_android"
    assert raw_section.data == bytes(data)
    assert raw_section.size == len(data)


def test_unpack_fallback_keeps_single_reference_and_explicit_reason():
    data = b"X" * 4096
    result = AndroidSystemImageFormat()._unpack_fallback(data, Path("unknown.img"))

    assert result.metadata["fallback_reason"] == "unrecognized_filesystem"
    assert result.metadata["filesystem_supported"] is False
    assert len(result.sections) == 1
    assert result.sections[0].data == data

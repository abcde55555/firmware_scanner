"""Coverage and classification regressions for Android image scanning."""

from __future__ import annotations

import io
import json
import struct
import zipfile
from pathlib import Path

from firmware_scanner.android.system_scanner import AndroidScanResult, AndroidSystemScanner
from firmware_scanner.cli.app import _store_android_build_info
from firmware_scanner.core.context import AnalysisContext
from firmware_scanner.firmware.unpacker import FirmwareUnpacker


class _Entry:
    def __init__(self, name: str, is_file: bool, is_dir: bool):
        self.name = name
        self.is_file = is_file
        self.is_dir = is_dir


class MemoryFilesystem:
    def __init__(self, files: dict[str, bytes]):
        self.files = files

    def is_valid(self) -> bool:
        return True

    def exists(self, path: str) -> bool:
        normalized = path.rstrip("/") or "/"
        prefix = normalized + "/"
        return normalized in self.files or any(
            key == normalized or key.startswith(prefix) for key in self.files
        )

    def list_directory(self, path: str) -> list[_Entry]:
        prefix = path.rstrip("/") + "/"
        if path == "/":
            prefix = "/"
        names: dict[str, _Entry] = {}
        for key in self.files:
            if not key.startswith(prefix):
                continue
            remainder = key[len(prefix) :]
            if not remainder:
                continue
            head, separator, _tail = remainder.partition("/")
            names[head] = _Entry(head, separator == "", separator != "")
        return [names[name] for name in sorted(names)]

    def file_size(self, path: str) -> int:
        return len(self.files.get(path, b""))

    def read_file(self, path: str, max_size: int = 16 * 1024 * 1024) -> bytes | None:
        data = self.files.get(path)
        return data[:max_size] if data is not None else None

    def read_file_range(self, path: str, offset: int, size: int) -> bytes | None:
        data = self.files.get(path)
        if data is None:
            return None
        return data[offset : offset + size]


def _elf64_with_modinfo(modinfo: bytes) -> bytes:
    shstrtab = b"\0.modinfo\0.shstrtab\0"
    modinfo_offset = 64
    shstrtab_offset = modinfo_offset + len(modinfo)
    section_offset = (shstrtab_offset + len(shstrtab) + 7) & ~7
    image = bytearray(section_offset + 3 * 64)

    image[:16] = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    struct.pack_into("<H", image, 16, 1)  # ET_REL
    struct.pack_into("<H", image, 18, 183)  # AArch64
    struct.pack_into("<I", image, 20, 1)
    struct.pack_into("<Q", image, 40, section_offset)
    struct.pack_into("<H", image, 52, 64)
    struct.pack_into("<H", image, 54, 0)
    struct.pack_into("<H", image, 56, 0)
    struct.pack_into("<H", image, 58, 64)
    struct.pack_into("<H", image, 60, 3)  # shnum
    struct.pack_into("<H", image, 62, 2)  # shstrndx

    image[modinfo_offset : modinfo_offset + len(modinfo)] = modinfo
    image[shstrtab_offset : shstrtab_offset + len(shstrtab)] = shstrtab

    def section(index: int, name: int, kind: int, offset: int, size: int) -> None:
        start = section_offset + index * 64
        struct.pack_into("<I", image, start, name)
        struct.pack_into("<I", image, start + 4, kind)
        struct.pack_into("<Q", image, start + 16, offset)
        struct.pack_into("<Q", image, start + 24, size)

    section(1, 1, 1, modinfo_offset, len(modinfo))
    section(2, 10, 3, shstrtab_offset, len(shstrtab))
    return bytes(image)


def _apk_with_maven_version(version: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"\0" * 20)
        archive.writestr(
            "META-INF/maven/com.example.overlay/demo/pom.properties",
            f"groupId=com.example.overlay\nartifactId=demo\nversion={version}\n",
        )
    return buffer.getvalue()


def test_full_tree_discovers_overlay_apks_and_kernel_modules():
    modinfo = (
        b"name=demo_module\0"
        b"vermagic=6.1.0-android14-11-g1234567 SMP preempt mod_unload\0"
        b"srcversion=ABC123\0"
        b"license=GPL v2\0"
        b"depends=foo,bar\0"
        b"alias=platform:demo\0"
        b"description=Demo kernel module\0"
    )
    filesystem = MemoryFilesystem(
        {
            "/overlay/product/priv-app/Overlay/Overlay.apk": _apk_with_maven_version("1.2.3"),
            "/vendor_dlkm/lib/modules/demo_module.ko": _elf64_with_modinfo(modinfo),
            "/odm/etc/build.prop": b"ro.build.version.release=14\n",
        }
    )

    result = AndroidSystemScanner(filesystem).scan()

    assert any(
        component.name == "com.example.overlay:demo"
        and component.resolved_version == "1.2.3"
        and any(
            prop["name"] == "firmware:evidence:container"
            and prop["value"] == "/overlay/product/priv-app/Overlay/Overlay.apk"
            for prop in component.properties
        )
        for component in result.components
    )
    module = next(
        component
        for component in result.components
        if component.name == "demo_module" and component.component_type == "library"
    )
    properties = {prop["name"]: prop["value"] for prop in module.properties}
    assert module.resolved_version == ""
    assert properties["firmware:kernel-module:name"] == "demo_module"
    assert properties["firmware:kernel-module:vermagic"].startswith("6.1.0-android14")
    assert properties["firmware:kernel-module:srcversion"] == "ABC123"
    assert properties["firmware:kernel-module:license"] == "GPL v2"
    assert properties["firmware:kernel-module:depends"] == "foo,bar"
    assert properties["firmware:kernel-module:alias"] == "platform:demo"
    assert properties["firmware:kernel-module:description"] == "Demo kernel module"
    assert properties["firmware:version:resolution-state"] == "unknown"
    assert result.coverage["files_seen"] == 3
    assert result.coverage["files_indexed"] == 3
    assert result.coverage["apk_files_scanned"] == 1
    assert result.coverage["ko_files_scanned"] == 1
    assert result.apk_count == 1


def test_scan_limit_is_explicit_and_machine_readable():
    filesystem = MemoryFilesystem(
        {
            "/overlay/first.apk": _apk_with_maven_version("1.0"),
            "/overlay/second.apk": _apk_with_maven_version("2.0"),
        }
    )
    scanner = AndroidSystemScanner(filesystem, max_apks=1)

    result = scanner.scan()

    assert len([c for c in result.components if c.name == "com.example.overlay:demo"]) == 1
    assert result.coverage["limit_reached"] is True
    assert "max_apks" in result.coverage["limits_reached"]
    assert result.coverage["skipped_counts"]["limit:max_apks"] == 1
    assert any("max_apks" in warning for warning in result.warnings)


def test_boot_and_f2fs_images_are_classified_explicitly():
    boot = bytearray(4096)
    boot[:8] = b"ANDROID!"
    struct.pack_into("<I", boot, 8, 1024)  # kernel size
    struct.pack_into("<I", boot, 16, 2048)  # ramdisk size
    struct.pack_into("<I", boot, 36, 2048)  # page size
    struct.pack_into("<I", boot, 40, 4)  # header version

    vendor_boot = bytearray(4096)
    vendor_boot[:8] = b"VNDRBOOT"
    struct.pack_into("<I", vendor_boot, 8, 4)
    struct.pack_into("<I", vendor_boot, 12, 4096)
    struct.pack_into("<I", vendor_boot, 24, 2048)

    f2fs = bytearray(8192)
    struct.pack_into("<I", f2fs, 1024, 0xF2F52010)

    unpacker = FirmwareUnpacker()
    boot_result, boot_format = unpacker.unpack(bytes(boot), Path("boot_a.img"))
    vendor_result, vendor_format = unpacker.unpack(bytes(vendor_boot), Path("vendor_boot_a.img"))
    f2fs_result, f2fs_format = unpacker.unpack(bytes(f2fs), Path("metadata.img"))

    assert boot_format == "Android Boot Image"
    assert boot_result.metadata["format"] == "android_boot_image"
    assert boot_result.metadata["boot_variant"] == "boot"
    assert boot_result.metadata["header_version"] == 4
    assert vendor_format == "Android Boot Image"
    assert vendor_result.metadata["boot_variant"] == "vendor_boot"
    assert vendor_result.metadata["header_version"] == 4
    assert f2fs_format == "F2FS Image"
    assert f2fs_result.metadata["format"] == "f2fs"
    assert f2fs_result.metadata["supported"] is False


def test_coverage_reaches_cli_json_and_cyclonedx_metadata(tmp_path):
    coverage = {
        "files_seen": 7,
        "files_indexed": 7,
        "apk_files_scanned": 2,
        "ko_files_scanned": 3,
        "limit_reached": True,
        "limits_reached": ["max_apks"],
        "skipped_counts": {"limit:max_apks": 1},
        "unsupported_filesystem": [],
        "fallback_reason": "",
    }
    result = AndroidScanResult(coverage=coverage, analysis_stats={"content_cache_hits": 1})
    context = AnalysisContext(firmware_path=Path("system.img"))

    _store_android_build_info(context, result)

    assert context.metadata["coverage"] == coverage
    bom = json.loads(
        __import__("firmware_scanner.sbom.generator", fromlist=["SBOMGenerator"])
        .SBOMGenerator()
        .generate_cyclonedx(context, spec_version="1.6")
    )
    properties = {item["name"]: item["value"] for item in bom["metadata"]["properties"]}
    assert json.loads(properties["firmware:coverage"])["files_seen"] == 7
    assert json.loads(properties["firmware:coverage"])["limit_reached"] is True

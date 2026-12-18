"""Android boot and vendor_boot image recognition without payload copying."""

from __future__ import annotations

import struct
from pathlib import Path

from ...extraction.models import UnpackResult
from ..extension_api import DiskImageFormat


class AndroidBootImageFormat(DiskImageFormat):
    """Identify boot.img/init_boot and vendor_boot headers explicitly."""

    @property
    def format_name(self) -> str:
        return "Android Boot Image"

    @classmethod
    def can_handle(cls, data: bytes, path: Path) -> float:
        if data[:8] in (b"ANDROID!", b"VNDRBOOT"):
            return 0.99
        return 0.0

    def unpack(self, data: bytes, path: Path) -> UnpackResult:
        if data[:8] == b"VNDRBOOT":
            metadata = self._vendor_boot_metadata(data, path)
        elif data[:8] == b"ANDROID!":
            metadata = self._boot_metadata(data, path)
        else:
            metadata = {
                "format": "android_boot_image",
                "boot_variant": "unknown",
                "header_version": 0,
                "partition_name": path.stem,
                "payload_decompression": False,
            }
        return UnpackResult(sections=[], metadata=metadata)

    @staticmethod
    def _boot_metadata(data: bytes, path: Path) -> dict:
        header_version = struct.unpack_from("<I", data, 40)[0] if len(data) >= 44 else 0
        metadata: dict = {
            "format": "android_boot_image",
            "boot_variant": "boot",
            "header_version": header_version,
            "partition_name": path.stem,
            "payload_decompression": False,
        }
        if header_version <= 2 and len(data) >= 40:
            page_size = struct.unpack_from("<I", data, 36)[0]
            metadata.update(
                {
                    "page_size": page_size,
                    "kernel_size": struct.unpack_from("<I", data, 8)[0],
                    "ramdisk_size": struct.unpack_from("<I", data, 16)[0],
                    "second_size": struct.unpack_from("<I", data, 24)[0],
                }
            )
        elif len(data) >= 24:
            metadata.update(
                {
                    "page_size": 4096,
                    "kernel_size": struct.unpack_from("<I", data, 8)[0],
                    "ramdisk_size": struct.unpack_from("<I", data, 12)[0],
                    "header_size": struct.unpack_from("<I", data, 20)[0],
                }
            )
        return metadata

    @staticmethod
    def _vendor_boot_metadata(data: bytes, path: Path) -> dict:
        header_version = struct.unpack_from("<I", data, 8)[0] if len(data) >= 12 else 0
        page_size = struct.unpack_from("<I", data, 12)[0] if len(data) >= 16 else 0
        ramdisk_size = struct.unpack_from("<I", data, 24)[0] if len(data) >= 28 else 0
        metadata: dict = {
            "format": "android_boot_image",
            "boot_variant": "vendor_boot",
            "header_version": header_version,
            "page_size": page_size,
            "vendor_ramdisk_size": ramdisk_size,
            "partition_name": path.stem,
            "payload_decompression": False,
        }
        if len(data) >= 2104:
            metadata["dtb_size"] = struct.unpack_from("<I", data, 2100)[0]
            raw_name = data[2080:2096].split(b"\0", 1)[0]
            metadata["header_name"] = raw_name.decode("ascii", errors="replace")
        return metadata

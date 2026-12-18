"""Android system image format handler.

Handles Android partition images in various formats:
- ext4 filesystem images (system.img, vendor.img, product.img)
- EROFS filesystem images (Android 12+)
- super.img (LP metadata containing multiple partitions)
- Android sparse images wrapping any of the above
"""

import struct
from pathlib import Path

from ..extension_api import DiskImageFormat
from ...extraction.models import UnpackResult, FirmwareSection
from ...android.sparse import SparseImageParser
from ...android.super_img import SuperImageParser
from ...android.ext4_reader import Ext4Reader
from ...android.erofs_reader import ErofsReader
from ...android.yaffs2_reader import is_yaffs2_image, Yaffs2Reader


# Magic bytes and offsets
EXT4_MAGIC = 0xEF53
EXT4_MAGIC_OFFSET = 0x438
EROFS_MAGIC = 0xE0F5E1E2
EROFS_MAGIC_OFFSET = 0x400
SPARSE_MAGIC = 0xED26FF3A
ANDROID_BOOT_MAGIC = b"ANDROID!"
LP_GEOMETRY_MAGIC = 0x616C4467

# Key files to extract as FirmwareSections for downstream analysis
PRIORITY_PATHS = [
    "/system/build.prop",
    "/vendor/build.prop",
    "/product/build.prop",
    "/system_ext/build.prop",
    "/odm/etc/build.prop",
    "/system_ext/etc/build.prop",
    "/default.prop",
    "/build.prop",
    "/system/etc/build.prop",
]


class AndroidSystemImageFormat(DiskImageFormat):
    """Handler for Android system/vendor/product partition images and super.img."""

    @property
    def format_name(self) -> str:
        return "Android System Image"

    @classmethod
    def can_handle(cls, data: bytes, path: Path) -> float:
        name_lower = path.name.lower()

        # Check for super.img (LP metadata)
        if cls._is_super_img(data):
            return 0.95

        # Handle sparse wrapper
        raw_data = data
        if len(data) >= 4 and struct.unpack_from("<I", data, 0)[0] == SPARSE_MAGIC:
            parser = SparseImageParser()
            # Extract enough to check inner filesystem magic
            raw_data = parser.extract_region(data, 0, 0x500)

        # ext4 detection
        if cls._is_ext4(raw_data):
            # Higher confidence for Android-named files
            if any(
                kw in name_lower
                for kw in ("system", "vendor", "product", "system_ext", "odm", "oem")
            ):
                return 0.93
            if name_lower.endswith(".img"):
                return 0.80
            return 0.70

        # EROFS detection
        if cls._is_erofs(raw_data):
            if any(kw in name_lower for kw in ("system", "vendor", "product")):
                return 0.93
            if name_lower.endswith(".img"):
                return 0.80
            return 0.70

        # Sparse image that we can't identify the inner format of
        if len(data) >= 4 and struct.unpack_from("<I", data, 0)[0] == SPARSE_MAGIC:
            if name_lower.endswith(".img"):
                return 0.60
            return 0.40

        # YAFFS2 raw dump detection
        if is_yaffs2_image(data):
            if any(kw in name_lower for kw in ("android", "system", "vendor", "product")):
                return 0.92
            if name_lower.endswith(".img"):
                return 0.85
            return 0.75

        # Content-based Android detection: look for Android-specific markers in raw data
        # This handles images that are raw dumps without standard filesystem headers
        if name_lower.endswith(".img") and cls._has_android_content_markers(data, name_lower):
            return 0.85

        return 0.0

    @classmethod
    def _has_android_content_markers(cls, data: bytes, name_lower: str) -> bool:
        """Check if raw image data contains Android-specific content patterns."""
        # Filename strongly suggests Android
        android_name = any(
            kw in name_lower
            for kw in (
                "android",
                "system",
                "vendor",
                "product",
                "super",
            )
        )

        # Search for build.prop markers (sample first 50MB + last 50MB for speed)
        sample_size = 50 * 1024 * 1024
        search_regions = []
        if len(data) <= sample_size * 2:
            search_regions.append(data)
        else:
            search_regions.append(data[:sample_size])
            search_regions.append(data[-sample_size:])

        has_build_prop = False
        for region in search_regions:
            if (
                b"ro.build.version.release=" in region
                or b"ro.build.fingerprint=" in region
                or b"ro.build.display.id=" in region
            ):
                has_build_prop = True
                break

        # Android APK markers (AndroidManifest.xml inside ZIP)
        has_apk_markers = False
        for region in search_regions:
            if b"AndroidManifest.xml" in region and b"classes.dex" in region:
                has_apk_markers = True
                break

        # If filename suggests Android AND content confirms it
        if android_name and (has_build_prop or has_apk_markers):
            return True

        # Strong content evidence alone (build.prop is definitive)
        if has_build_prop:
            return True

        return False

    @classmethod
    def _is_ext4(cls, data: bytes) -> bool:
        if len(data) < EXT4_MAGIC_OFFSET + 2:
            return False
        return struct.unpack_from("<H", data, EXT4_MAGIC_OFFSET)[0] == EXT4_MAGIC

    @classmethod
    def _is_erofs(cls, data: bytes) -> bool:
        if len(data) < EROFS_MAGIC_OFFSET + 4:
            return False
        return struct.unpack_from("<I", data, EROFS_MAGIC_OFFSET)[0] == EROFS_MAGIC

    @classmethod
    def _is_super_img(cls, data: bytes) -> bool:
        """Check if this is a super.img with LP metadata."""
        # Direct LP geometry magic at primary offset
        if len(data) > 0x1000 + 4:
            if struct.unpack_from("<I", data, 0x1000)[0] == LP_GEOMETRY_MAGIC:
                return True

        # Sparse image wrapping super
        if len(data) >= 4 and struct.unpack_from("<I", data, 0)[0] == SPARSE_MAGIC:
            parser = SparseImageParser()
            region = parser.extract_region(data, 0x1000, 64)
            if len(region) >= 4 and struct.unpack_from("<I", region, 0)[0] == LP_GEOMETRY_MAGIC:
                return True

        return False

    def unpack(self, data: bytes, path: Path) -> UnpackResult:
        """Unpack Android system image into analyzable sections."""
        # Handle sparse images first
        raw_data = data
        if len(data) >= 4 and struct.unpack_from("<I", data, 0)[0] == SPARSE_MAGIC:
            sparse_parser = SparseImageParser()
            raw_size = sparse_parser.get_raw_size(data)
            if raw_size > 0 and raw_size < 2 * 1024 * 1024 * 1024:
                converted = sparse_parser.to_raw(data, max_output_size=2 * 1024 * 1024 * 1024)
                if converted:
                    raw_data = converted

        # Check if this is a super.img
        if self._is_super_img(raw_data):
            return self._unpack_super(raw_data, data, path)

        # Determine filesystem type and unpack
        if self._is_ext4(raw_data):
            return self._unpack_ext4(raw_data, path)
        elif self._is_erofs(raw_data):
            return self._unpack_erofs(raw_data, path)
        elif is_yaffs2_image(raw_data):
            return self._unpack_yaffs2(raw_data, path)

        # Scan for embedded filesystems within the image
        # (handles raw dumps that contain SquashFS, CramFS, etc.)
        return self._unpack_raw_android(raw_data, path)

    def _unpack_super(self, raw_data: bytes, original_data: bytes, path: Path) -> UnpackResult:
        """Unpack super.img by extracting all contained partitions."""
        parser = SuperImageParser()
        partitions = parser.parse(raw_data)

        sections: list[FirmwareSection] = []
        metadata = {"super_partitions": [p.name for p in partitions]}

        for part_info in partitions:
            # Extract partition data
            part_data = parser.extract_partition(raw_data, part_info)
            if not part_data or len(part_data) < 1024:
                continue

            sections.append(
                FirmwareSection(
                    name=f"{part_info.name}.img",
                    offset=part_info.offset,
                    size=part_info.size,
                    data=part_data,
                    section_type="partition",
                )
            )

            # For each extracted partition, also extract key files
            fs_sections = self._extract_key_files_from_partition(part_data, part_info.name)
            sections.extend(fs_sections)

        return UnpackResult(sections=sections, metadata=metadata)

    def _unpack_ext4(self, data: bytes, path: Path) -> UnpackResult:
        """Unpack ext4 filesystem image."""
        reader = Ext4Reader(data)
        if not reader.is_valid():
            return self._unpack_fallback(data, path)

        sections = self._extract_filesystem_sections(reader, path.stem)
        metadata = {"filesystem": "ext4", "partition_name": path.stem}

        return UnpackResult(sections=sections, metadata=metadata)

    def _unpack_erofs(self, data: bytes, path: Path) -> UnpackResult:
        """Unpack EROFS filesystem image."""
        reader = ErofsReader(data)
        if not reader.is_valid():
            return self._unpack_fallback(data, path)

        sections = self._extract_filesystem_sections(reader, path.stem)
        metadata = {"filesystem": "erofs", "partition_name": path.stem}

        return UnpackResult(sections=sections, metadata=metadata)

    def _unpack_yaffs2(self, data: bytes, path: Path) -> UnpackResult:
        """Unpack YAFFS2 raw dump image."""
        reader = Yaffs2Reader(data)
        if not reader.is_valid():
            return self._unpack_fallback(data, path)

        sections = self._extract_filesystem_sections(reader, path.stem)
        metadata = {"filesystem": "yaffs2", "partition_name": path.stem}

        return UnpackResult(sections=sections, metadata=metadata)

    def _extract_filesystem_sections(self, reader, partition_name: str) -> list[FirmwareSection]:
        """Extract only small bootstrap config files from a filesystem reader.

        APKs, native libraries and executables are read directly by
        AndroidSystemScanner. Copying them into FirmwareSection payloads
        duplicates large image data in memory before the scanner sees it.
        """
        sections: list[FirmwareSection] = []
        total_bytes = 0
        max_total_bytes = 8 * 1024 * 1024
        for priority_path in PRIORITY_PATHS:
            if total_bytes >= max_total_bytes:
                break
            file_data = reader.read_file(
                priority_path,
                max_size=min(256 * 1024, max_total_bytes - total_bytes),
            )
            if file_data:
                sections.append(
                    FirmwareSection(
                        name=f"{partition_name}{priority_path}",
                        offset=0,
                        size=len(file_data),
                        data=file_data,
                        section_type="config",
                    )
                )
                total_bytes += len(file_data)

        return sections

    def _extract_apk_from_dir(
        self, reader, dir_path: str, partition_name: str, sections: list[FirmwareSection]
    ):
        """Extract APK file from an app directory (e.g., /system/app/Settings/)."""
        try:
            entries = reader.list_directory(dir_path)
        except Exception:
            return

        for entry in entries:
            if entry.name.lower().endswith(".apk"):
                full_path = f"{dir_path.rstrip('/')}/{entry.name}"
                file_data = reader.read_file(full_path, max_size=32 * 1024 * 1024)
                if file_data:
                    sections.append(
                        FirmwareSection(
                            name=f"{partition_name}{full_path}",
                            offset=0,
                            size=len(file_data),
                            data=file_data,
                            section_type="apk",
                        )
                    )
                break  # Usually only one APK per app dir

    def _extract_key_files_from_partition(
        self, data: bytes, partition_name: str
    ) -> list[FirmwareSection]:
        """Try to extract key files from a partition's raw data."""
        sections: list[FirmwareSection] = []

        # Try ext4
        if self._is_ext4(data):
            reader = Ext4Reader(data)
            if reader.is_valid():
                for priority_path in PRIORITY_PATHS:
                    file_data = reader.read_file(priority_path)
                    if file_data:
                        sections.append(
                            FirmwareSection(
                                name=f"{partition_name}{priority_path}",
                                offset=0,
                                size=len(file_data),
                                data=file_data,
                                section_type="config",
                            )
                        )
            return sections

        # Try EROFS
        if self._is_erofs(data):
            reader = ErofsReader(data)
            if reader.is_valid():
                for priority_path in PRIORITY_PATHS:
                    file_data = reader.read_file(priority_path)
                    if file_data:
                        sections.append(
                            FirmwareSection(
                                name=f"{partition_name}{priority_path}",
                                offset=0,
                                size=len(file_data),
                                data=file_data,
                                section_type="config",
                            )
                        )

        return sections

    def _unpack_fallback(self, data: bytes, path: Path) -> UnpackResult:
        """Fallback for unrecognized partition format."""
        return UnpackResult(
            sections=[
                FirmwareSection(
                    name=path.stem,
                    offset=0,
                    size=len(data),
                    data=data,
                    section_type="unknown",
                )
            ],
            metadata={
                "format": "raw_partition",
                "fallback_reason": "unrecognized_filesystem",
                "filesystem_supported": False,
            },
        )

    def _unpack_raw_android(self, data: bytes, path: Path) -> UnpackResult:
        """Unpack a raw Android image by scanning for embedded filesystems and key files.

        Used when the image doesn't have a standard filesystem header at offset 0
        but contains Android content (detected via build.prop markers).
        """
        embedded_filesystems: list[dict] = []
        seen_ranges: set[tuple[str, int, int]] = set()
        scan_limit = min(len(data), 256 * 1024 * 1024)

        # Scan for embedded ext4 filesystems within the image
        offset = 0
        while offset < scan_limit - 0x440:
            if data[offset + 0x438 : offset + 0x43A] == b"\x53\xef":
                # Found ext4 superblock - try to determine size
                try:
                    block_count = struct.unpack_from("<I", data, offset + 0x404)[0]
                    block_size_log = struct.unpack_from("<I", data, offset + 0x418)[0]
                    block_size = 1024 << block_size_log
                    fs_size = block_count * block_size
                    if 1024 < fs_size <= len(data) - offset:
                        key = ("ext4", offset, fs_size)
                        if key not in seen_ranges:
                            seen_ranges.add(key)
                            embedded_filesystems.append(
                                {
                                    "type": "ext4",
                                    "offset": offset,
                                    "size": fs_size,
                                }
                            )
                except Exception:
                    pass
                offset += 4096
            else:
                offset += 4096

        # Scan for SquashFS embedded partitions
        sqfs_pos = 0
        while sqfs_pos < scan_limit:
            sqfs_pos = data.find(b"hsqs", sqfs_pos, scan_limit)
            if sqfs_pos == -1:
                break
            # SquashFS size is at offset 40 (4 bytes LE)
            if sqfs_pos + 96 < len(data):
                try:
                    sq_size = struct.unpack_from("<I", data, sqfs_pos + 40)[0]
                    if 4096 < sq_size <= len(data) - sqfs_pos:
                        key = ("squashfs", sqfs_pos, sq_size)
                        if key not in seen_ranges:
                            seen_ranges.add(key)
                            embedded_filesystems.append(
                                {
                                    "type": "squashfs",
                                    "offset": sqfs_pos,
                                    "size": sq_size,
                                }
                            )
                        sqfs_pos += sq_size
                        continue
                except Exception:
                    pass
            sqfs_pos += 4

        return UnpackResult(
            sections=[
                FirmwareSection(
                    name=path.stem,
                    offset=0,
                    size=len(data),
                    data=data,
                    section_type="raw_android",
                )
            ],
            metadata={
                "format": "android_raw_dump",
                "partition_name": path.stem,
                "embedded_filesystems": embedded_filesystems,
                "fallback_reason": (
                    "embedded_filesystems" if embedded_filesystems else "raw_android_markers"
                ),
            },
        )

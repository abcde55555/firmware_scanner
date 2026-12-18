"""Explicit recognition for F2FS images that are not yet decoded."""

from __future__ import annotations

import struct
from pathlib import Path

from ..extension_api import DiskImageFormat
from ...extraction.models import UnpackResult

F2FS_MAGIC = 0xF2F52010
F2FS_MAGIC_OFFSET = 1024


class F2FSImageFormat(DiskImageFormat):
    """Report F2FS explicitly instead of falling through to weak RTOS heuristics."""

    @property
    def format_name(self) -> str:
        return "F2FS Image"

    @classmethod
    def can_handle(cls, data: bytes, path: Path) -> float:
        if (
            len(data) >= F2FS_MAGIC_OFFSET + 4
            and struct.unpack_from("<I", data, F2FS_MAGIC_OFFSET)[0] == F2FS_MAGIC
        ):
            return 0.98
        return 0.0

    def unpack(self, data: bytes, path: Path) -> UnpackResult:
        return UnpackResult(
            sections=[],
            metadata={
                "format": "f2fs",
                "filesystem": "f2fs",
                "supported": False,
                "partition_name": path.stem,
                "reason": (
                    "F2FS filesystem reader is not implemented; "
                    "no filesystem contents were extracted"
                ),
            },
        )

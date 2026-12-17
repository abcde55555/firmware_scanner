"""Specification-based tests for the pure-Python EROFS reader."""

import struct

import pytest

from firmware_scanner.android.erofs_reader import ErofsReader

BLOCK_SIZE = 4096
SUPERBLOCK_OFFSET = 1024
ROOT_NID = 40
COMPRESSED_NID = 64
FLAT_INLINE_NID = 96
INLINE_NID = 128

FLAT_BLOCK = 10
COMPRESSED_BLOCKS = (11, 12, 13)


def _compact_inode(
    *,
    data_layout: int,
    mode: int,
    size: int,
    raw_blkaddr: int,
    nlink: int = 1,
) -> bytes:
    return struct.pack(
        "<HHHHIIIIHHI",
        data_layout << 1,
        0,
        mode,
        nlink,
        size,
        0,
        raw_blkaddr,
        1,
        0,
        0,
        0,
    )


def _build_erofs_image() -> tuple[bytes, bytes, bytes]:
    image = bytearray(16 * BLOCK_SIZE)

    superblock = bytearray(128)
    struct.pack_into("<I", superblock, 0, 0xE0F5E1E2)
    superblock[12] = 12
    struct.pack_into("<H", superblock, 14, ROOT_NID)
    struct.pack_into("<Q", superblock, 16, 5)
    struct.pack_into("<I", superblock, 36, len(image) // BLOCK_SIZE)
    struct.pack_into("<I", superblock, 80, 1)  # LZ4_0PADDING
    struct.pack_into("<H", superblock, 84, 1)  # LZ4
    image[SUPERBLOCK_OFFSET : SUPERBLOCK_OFFSET + 128] = superblock

    inline_payload = b"hello world"
    inline_offset = INLINE_NID * 32
    image[inline_offset : inline_offset + 32] = _compact_inode(
        data_layout=2,
        mode=0o100644,
        size=len(inline_payload),
        raw_blkaddr=0xFFFFFFFF,
    )
    image[inline_offset + 32 : inline_offset + 32 + len(inline_payload)] = inline_payload

    full_block = b"F" * BLOCK_SIZE
    inline_tail = b"TAIL!"
    flat_offset = FLAT_INLINE_NID * 32
    image[flat_offset : flat_offset + 32] = _compact_inode(
        data_layout=2,
        mode=0o100644,
        size=len(full_block) + len(inline_tail),
        raw_blkaddr=FLAT_BLOCK,
    )
    image[flat_offset + 32 : flat_offset + 32 + len(inline_tail)] = inline_tail
    image[FLAT_BLOCK * BLOCK_SIZE : (FLAT_BLOCK + 1) * BLOCK_SIZE] = full_block

    compressed_payload = bytes(range(256)) * 36
    compressed_payload = compressed_payload[:9000]
    try:
        import lz4.block
    except ImportError:
        lz4 = None
    else:
        segments = [
            compressed_payload[0:4096],
            compressed_payload[4096:8192],
            compressed_payload[8192:],
        ]
        for block_number, segment in zip(COMPRESSED_BLOCKS, segments):
            packed = lz4.block.compress(segment, store_size=False)
            assert len(packed) < BLOCK_SIZE
            padded = b"\0" * (BLOCK_SIZE - len(packed)) + packed
            image[block_number * BLOCK_SIZE : (block_number + 1) * BLOCK_SIZE] = padded

    compressed_offset = COMPRESSED_NID * 32
    image[compressed_offset : compressed_offset + 32] = _compact_inode(
        data_layout=3,
        mode=0o100644,
        size=len(compressed_payload),
        raw_blkaddr=len(COMPRESSED_BLOCKS),
    )
    map_header_offset = compressed_offset + 32
    struct.pack_into("<IHBB", image, map_header_offset, 0, 1, 0, 0)
    mapping_offset = map_header_offset + 8
    # NID 64 places the first two 4-byte compact entries in one 8-byte pack.
    struct.pack_into("<II", image, mapping_offset, 0x10001000, COMPRESSED_BLOCKS[0] - 1)
    struct.pack_into("<II", image, mapping_offset + 8, 0x00001000, COMPRESSED_BLOCKS[2] - 1)

    entries = [
        (ROOT_NID, 2, "."),
        (ROOT_NID, 2, ".."),
        (COMPRESSED_NID, 1, "compressed.bin"),
        (FLAT_INLINE_NID, 1, "flat.bin"),
        (INLINE_NID, 1, "hello.txt"),
    ]
    first_name_offset = len(entries) * 12
    name_offsets = []
    cursor = first_name_offset
    for _, _, name in entries:
        name_offsets.append(cursor)
        cursor += len(name.encode("ascii"))
    directory = bytearray(first_name_offset)
    for index, ((nid, file_type, _), name_offset) in enumerate(zip(entries, name_offsets)):
        struct.pack_into("<QHBB", directory, index * 12, nid, name_offset, file_type, 0)
    for _, _, name in entries:
        directory.extend(name.encode("ascii"))

    root_offset = ROOT_NID * 32
    image[root_offset : root_offset + 32] = _compact_inode(
        data_layout=2,
        mode=0o040755,
        size=len(directory),
        raw_blkaddr=0xFFFFFFFF,
        nlink=3,
    )
    image[root_offset + 32 : root_offset + 32 + len(directory)] = directory

    return bytes(image), compressed_payload, inline_payload


def test_reads_inline_directory_and_inline_file():
    image, _, inline_payload = _build_erofs_image()
    reader = ErofsReader(image)

    assert reader.is_valid()
    names = {entry.name for entry in reader.list_directory("/")}
    assert {"compressed.bin", "flat.bin", "hello.txt"} <= names
    assert reader.read_file("/hello.txt") == inline_payload
    assert reader.file_size("/hello.txt") == len(inline_payload)


def test_reads_flat_file_with_full_block_and_inline_tail():
    image, _, _ = _build_erofs_image()
    reader = ErofsReader(image)
    flat_offset = FLAT_INLINE_NID * 32
    inline_tail = image[flat_offset + 32 : flat_offset + 32 + 5]

    assert reader.read_file("/flat.bin") == b"F" * BLOCK_SIZE + inline_tail


def test_reads_lz4_compacted_compact_inode():
    pytest.importorskip("lz4.block")
    image, compressed_payload, _ = _build_erofs_image()
    reader = ErofsReader(image)

    assert reader.read_file("/compressed.bin") == compressed_payload
    assert reader.read_file_range("/compressed.bin", 4080, 40) == compressed_payload[4080:4120]

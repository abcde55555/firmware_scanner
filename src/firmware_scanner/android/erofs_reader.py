"""Pure-Python read-only EROFS filesystem parser.

Supports flat plain inodes, flat inline inodes, and LZ4-compressed compact
inodes using compact logical-cluster indexes, including the 2-byte compacted
index format. Extents with big physical clusters or fragment indexes are not
yet decoded.
"""

import struct
from collections.abc import Iterator
from dataclasses import dataclass

try:
    import lz4.block as lz4_block

    HAS_LZ4 = True
except ImportError:
    HAS_LZ4 = False


EROFS_MAGIC = 0xE0F5E1E2
EROFS_SUPER_OFFSET = 1024
EROFS_NULL_ADDR = 0xFFFFFFFF

# Inode data layouts
EROFS_INODE_FLAT_PLAIN = 0
EROFS_INODE_COMPRESSED_FULL = 1
EROFS_INODE_FLAT_INLINE = 2
EROFS_INODE_COMPRESSED_COMPACT = 3
EROFS_INODE_CHUNK_BASED = 4

# Compressed inode flags and logical-cluster types
EROFS_INCOMPAT_48BIT = 0x00000080
EROFS_INCOMPAT_METABOX = 0x00000100
Z_EROFS_ADVISE_COMPACTED_2B = 0x0001
Z_EROFS_ADVISE_SUPPORTED = Z_EROFS_ADVISE_COMPACTED_2B
Z_EROFS_LCLUSTER_PLAIN = 0
Z_EROFS_LCLUSTER_HEAD1 = 1
Z_EROFS_LCLUSTER_NONHEAD = 2
Z_EROFS_LCLUSTER_HEAD2 = 3

# File types (same as ext4)
FT_REG_FILE = 1
FT_DIR = 2
FT_SYMLINK = 7

S_IFMT = 0o170000
S_IFREG = 0o100000
S_IFDIR = 0o040000
S_IFLNK = 0o120000

EROFS_INODE_COMPACT_SIZE = 32
EROFS_INODE_EXTENDED_SIZE = 64


@dataclass
class ErofsSuperblock:
    magic: int = 0
    checksum: int = 0
    feature_compat: int = 0
    block_size_bits: int = 12
    block_size: int = 4096
    root_nid: int = 0
    inos: int = 0
    blocks: int = 0
    meta_blkaddr: int = 0
    xattr_blkaddr: int = 0
    feature_incompat: int = 0
    available_compr_algs: int = 0
    dir_block_size_bits: int = 12
    dir_block_size: int = 4096


@dataclass
class ErofsInode:
    format: int = 0
    mode: int = 0
    nid: int = 0
    size: int = 0
    nlink: int = 0
    data_layout: int = 0
    raw_blkaddr: int = 0
    inode_size: int = 0
    xattr_count: int = 0

    @property
    def xattr_size(self) -> int:
        if not self.xattr_count:
            return 0
        return 12 + 4 * (self.xattr_count - 1)


@dataclass
class DirEntry:
    name: str
    nid: int
    file_type: int

    @property
    def is_dir(self) -> bool:
        return self.file_type == FT_DIR

    @property
    def is_file(self) -> bool:
        return self.file_type == FT_REG_FILE

    @property
    def is_symlink(self) -> bool:
        return self.file_type == FT_SYMLINK


@dataclass(frozen=True)
class _CompressedExtent:
    logical_start: int
    logical_end: int
    physical_block: int
    extent_type: int


class ErofsReader:
    """Read-only EROFS filesystem parser."""

    def __init__(self, data: bytes):
        self._data = data
        self._sb = ErofsSuperblock()
        self._valid = False
        self._inode_cache: dict[int, ErofsInode | None] = {}
        self._directory_cache: dict[int, list[DirEntry]] = {}
        self._extent_cache: dict[int, list[_CompressedExtent]] = {}
        self._path_cache: dict[str, int | None] = {}
        self._parse_superblock()

    def is_valid(self) -> bool:
        return self._valid

    def _parse_superblock(self) -> None:
        if len(self._data) < EROFS_SUPER_OFFSET + 128:
            return

        sb = self._data[EROFS_SUPER_OFFSET : EROFS_SUPER_OFFSET + 128]
        magic = struct.unpack_from("<I", sb, 0)[0]
        if magic != EROFS_MAGIC:
            return

        block_size_bits = struct.unpack_from("<B", sb, 12)[0]
        if block_size_bits < 9 or block_size_bits > 16:
            return

        dir_block_size_bits = struct.unpack_from("<B", sb, 90)[0] or block_size_bits
        if dir_block_size_bits < 9 or dir_block_size_bits > 16:
            dir_block_size_bits = block_size_bits

        self._sb.magic = magic
        self._sb.checksum = struct.unpack_from("<I", sb, 4)[0]
        self._sb.feature_compat = struct.unpack_from("<I", sb, 8)[0]
        self._sb.block_size_bits = block_size_bits
        self._sb.block_size = 1 << block_size_bits
        self._sb.root_nid = struct.unpack_from("<H", sb, 14)[0]
        self._sb.inos = struct.unpack_from("<Q", sb, 16)[0]
        self._sb.blocks = struct.unpack_from("<I", sb, 36)[0]
        self._sb.meta_blkaddr = struct.unpack_from("<I", sb, 40)[0]
        self._sb.xattr_blkaddr = struct.unpack_from("<I", sb, 44)[0]
        self._sb.feature_incompat = struct.unpack_from("<I", sb, 80)[0]
        self._sb.available_compr_algs = struct.unpack_from("<H", sb, 84)[0]
        self._sb.dir_block_size_bits = dir_block_size_bits
        self._sb.dir_block_size = 1 << dir_block_size_bits

        if self._sb.feature_incompat & (EROFS_INCOMPAT_48BIT | EROFS_INCOMPAT_METABOX):
            # These features change the root NID or metadata address layout.
            return

        root_offset = self._nid_to_offset(self._sb.root_nid)
        if root_offset < 0 or root_offset + 32 > len(self._data):
            return
        self._valid = True

    def _nid_to_offset(self, nid: int) -> int:
        return self._sb.meta_blkaddr * self._sb.block_size + nid * 32

    def _read_inode(self, nid: int) -> ErofsInode | None:
        if nid in self._inode_cache:
            return self._inode_cache[nid]

        offset = self._nid_to_offset(nid)
        if offset < 0 or offset + EROFS_INODE_COMPACT_SIZE > len(self._data):
            self._inode_cache[nid] = None
            return None

        format_field, xattr_count, mode, nlink16 = struct.unpack_from("<HHHH", self._data, offset)
        version = format_field & 0x01
        data_layout = (format_field >> 1) & 0x07
        if data_layout > EROFS_INODE_CHUNK_BASED:
            self._inode_cache[nid] = None
            return None

        inode = ErofsInode(
            format=version,
            nid=nid,
            data_layout=data_layout,
            xattr_count=xattr_count,
            mode=mode,
            nlink=nlink16,
        )
        if version == 0:
            inode.inode_size = EROFS_INODE_COMPACT_SIZE
            inode.size = struct.unpack_from("<I", self._data, offset + 8)[0]
            inode.raw_blkaddr = struct.unpack_from("<I", self._data, offset + 16)[0]
        else:
            if offset + EROFS_INODE_EXTENDED_SIZE > len(self._data):
                self._inode_cache[nid] = None
                return None
            inode.inode_size = EROFS_INODE_EXTENDED_SIZE
            inode.size = struct.unpack_from("<Q", self._data, offset + 8)[0]
            inode.raw_blkaddr = struct.unpack_from("<I", self._data, offset + 16)[0]
            inode.nlink = struct.unpack_from("<I", self._data, offset + 44)[0]

        self._inode_cache[nid] = inode
        return inode

    def _read_inode_range(
        self,
        inode: ErofsInode,
        offset: int,
        size: int,
    ) -> bytes | None:
        if offset < 0 or size < 0:
            return None
        if size == 0 or offset >= inode.size:
            return b""

        read_size = min(size, inode.size - offset)
        if inode.data_layout == EROFS_INODE_FLAT_PLAIN:
            data_offset = inode.raw_blkaddr * self._sb.block_size + offset
            return self._data[data_offset : data_offset + read_size]

        if inode.data_layout == EROFS_INODE_FLAT_INLINE:
            return self._read_inline_range(inode, offset, read_size)

        if inode.data_layout == EROFS_INODE_COMPRESSED_COMPACT:
            return self._read_compressed_range(inode, offset, read_size)

        return b""

    def _read_inline_range(self, inode: ErofsInode, offset: int, size: int) -> bytes:
        block_size = self._sb.block_size
        full_bytes = (inode.size // block_size) * block_size
        result = bytearray()

        if offset < full_bytes:
            take = min(size, full_bytes - offset)
            data_offset = inode.raw_blkaddr * block_size + offset
            result.extend(self._data[data_offset : data_offset + take])

        tail_start = max(offset, full_bytes)
        tail_end = min(offset + size, inode.size)
        if tail_start < tail_end:
            inline_offset = self._nid_to_offset(inode.nid) + inode.inode_size + inode.xattr_size
            relative = tail_start - full_bytes
            data_offset = inline_offset + relative
            result.extend(self._data[data_offset : data_offset + tail_end - tail_start])

        return bytes(result)

    def _decode_compact_entry(
        self,
        ebase: int,
        compacted_4b_initial: int,
        compacted_2b: int,
        lcluster_bits: int,
        lcn: int,
    ) -> tuple[int, int, int | None]:
        lobits = max(lcluster_bits, 12)
        lo_mask = (1 << lobits) - 1
        shift = 2
        position = ebase
        local_lcn = lcn

        if local_lcn >= compacted_4b_initial:
            position += compacted_4b_initial * 4
            local_lcn -= compacted_4b_initial
            if local_lcn < compacted_2b:
                shift = 1
            else:
                position += compacted_2b * 2
                local_lcn -= compacted_2b
        position += local_lcn << shift

        vcnt = 2 if shift == 2 else 16
        group_size = vcnt << shift
        group_base = (position // group_size) * group_size
        encode_bits = ((group_size - 4) * 8) // vcnt
        entry_index = (position - group_base) >> shift
        bit_offset = encode_bits * entry_index
        word_offset = group_base + bit_offset // 8
        if word_offset < 0 or word_offset + 4 > len(self._data):
            return Z_EROFS_LCLUSTER_NONHEAD, 0, None

        word = struct.unpack_from("<I", self._data, word_offset)[0] >> (bit_offset % 8)
        lo = word & lo_mask
        entry_type = (word >> lobits) & 0x03
        if entry_type == Z_EROFS_LCLUSTER_NONHEAD:
            return entry_type, lo, None

        base_offset = group_base + group_size - 4
        if base_offset < 0 or base_offset + 4 > len(self._data):
            return Z_EROFS_LCLUSTER_NONHEAD, 0, None
        base_block = struct.unpack_from("<I", self._data, base_offset)[0]

        nblocks = 1
        lookback = entry_index
        while lookback > 0:
            lookback -= 1
            previous_bits = encode_bits * lookback
            previous_offset = group_base + previous_bits // 8
            if previous_offset < 0 or previous_offset + 4 > len(self._data):
                return Z_EROFS_LCLUSTER_NONHEAD, 0, None
            previous_word = struct.unpack_from("<I", self._data, previous_offset)[0] >> (
                previous_bits % 8
            )
            previous_type = (previous_word >> lobits) & 0x03
            previous_lo = previous_word & lo_mask
            if previous_type == Z_EROFS_LCLUSTER_NONHEAD:
                lookback -= previous_lo
            if lookback >= 0:
                nblocks += 1

        return entry_type, lo, base_block + nblocks

    def _compressed_extents(self, inode: ErofsInode) -> list[_CompressedExtent]:
        cached = self._extent_cache.get(inode.nid)
        if cached is not None:
            return cached

        inode_end = self._nid_to_offset(inode.nid) + inode.inode_size + inode.xattr_size
        header_offset = (inode_end + 7) & ~7
        if header_offset + 8 > len(self._data):
            self._extent_cache[inode.nid] = []
            return []

        _, advise, algorithm_type, clusterbits_raw = struct.unpack_from(
            "<IHBB", self._data, header_offset
        )
        if (
            advise & ~Z_EROFS_ADVISE_SUPPORTED
            or clusterbits_raw & 0x80
            or algorithm_type != 0
            or inode.data_layout != EROFS_INODE_COMPRESSED_COMPACT
        ):
            self._extent_cache[inode.nid] = []
            return []

        lcluster_bits = self._sb.block_size_bits + (clusterbits_raw & 0x0F)
        if lcluster_bits < 9 or lcluster_bits > 16:
            self._extent_cache[inode.nid] = []
            return []
        lcluster_size = 1 << lcluster_bits
        totalidx = (inode.size + lcluster_size - 1) // lcluster_size
        if totalidx <= 0:
            self._extent_cache[inode.nid] = []
            return []

        ebase = header_offset + 8
        compacted_4b_initial = ((32 - (ebase % 32)) // 4) & 7
        compacted_2b = 0
        if advise & Z_EROFS_ADVISE_COMPACTED_2B and compacted_4b_initial < totalidx:
            compacted_2b = ((totalidx - compacted_4b_initial) // 16) * 16

        heads: list[tuple[int, int, int, int]] = []
        for lcn in range(totalidx):
            entry_type, lo, physical_block = self._decode_compact_entry(
                ebase,
                compacted_4b_initial,
                compacted_2b,
                lcluster_bits,
                lcn,
            )
            if entry_type == Z_EROFS_LCLUSTER_NONHEAD or physical_block is None:
                continue
            heads.append((lcn, lo, physical_block, entry_type))

        extents: list[_CompressedExtent] = []
        for index, (lcn, cluster_offset, physical_block, entry_type) in enumerate(heads):
            logical_start = (lcn << lcluster_bits) + cluster_offset
            if index + 1 < len(heads):
                next_lcn, next_cluster_offset, _, _ = heads[index + 1]
                logical_end = (next_lcn << lcluster_bits) + next_cluster_offset
            else:
                logical_end = inode.size
            if logical_start < inode.size and logical_end > logical_start:
                extents.append(
                    _CompressedExtent(
                        logical_start=logical_start,
                        logical_end=min(logical_end, inode.size),
                        physical_block=physical_block,
                        extent_type=entry_type,
                    )
                )

        self._extent_cache[inode.nid] = extents
        return extents

    def _decode_compressed_extent(self, extent: _CompressedExtent) -> bytes | None:
        block_size = self._sb.block_size
        logical_length = extent.logical_end - extent.logical_start
        if extent.extent_type == Z_EROFS_LCLUSTER_PLAIN:
            data_offset = extent.physical_block * block_size
            return self._data[data_offset : data_offset + logical_length]

        if extent.extent_type not in (Z_EROFS_LCLUSTER_HEAD1, Z_EROFS_LCLUSTER_HEAD2):
            return None
        if not HAS_LZ4:
            return None

        data_offset = extent.physical_block * block_size
        compressed = self._data[data_offset : data_offset + block_size]
        if len(compressed) != block_size:
            return None
        margin = 0
        while margin < len(compressed) and compressed[margin] == 0:
            margin += 1
        if margin == len(compressed):
            return None
        if logical_length > 12 * 1024 * 1024:
            return None
        try:
            decoded: bytes = lz4_block.decompress(
                compressed[margin:],
                uncompressed_size=logical_length,
            )
        except (lz4_block.LZ4BlockError, ValueError):
            return None
        if len(decoded) != logical_length:
            return None
        return decoded

    def _read_compressed_range(
        self,
        inode: ErofsInode,
        offset: int,
        size: int,
    ) -> bytes | None:
        extents = self._compressed_extents(inode)
        if not extents:
            return None

        result = bytearray(size)
        covered = 0
        range_end = offset + size
        for extent in extents:
            if extent.logical_end <= offset or extent.logical_start >= range_end:
                continue
            decoded = self._decode_compressed_extent(extent)
            if decoded is None:
                return None
            clip_start = max(extent.logical_start, offset)
            clip_end = min(extent.logical_end, range_end)
            source_start = clip_start - extent.logical_start
            destination_start = clip_start - offset
            take = clip_end - clip_start
            result[destination_start : destination_start + take] = decoded[
                source_start : source_start + take
            ]
            covered += take

        if covered < size:
            return None
        return bytes(result)

    def _read_file_data(
        self,
        inode: ErofsInode,
        max_size: int = 16 * 1024 * 1024,
    ) -> bytes:
        read_size = min(inode.size, max_size)
        if read_size <= 0:
            return b""
        return self._read_inode_range(inode, 0, read_size) or b""

    def _read_directory(self, inode: ErofsInode) -> list[DirEntry]:
        cached = self._directory_cache.get(inode.nid)
        if cached is not None:
            return cached

        dir_data = self._read_file_data(
            inode,
            max_size=min(inode.size, 16 * 1024 * 1024),
        )
        entries: list[DirEntry] = []
        block_size = self._sb.dir_block_size

        for block_start in range(0, len(dir_data), block_size):
            block = dir_data[block_start : block_start + block_size]
            if len(block) < 12:
                continue

            first_name_offset = struct.unpack_from("<H", block, 8)[0]
            if first_name_offset < 12 or first_name_offset > len(block):
                continue
            header_count = first_name_offset // 12
            if header_count == 0:
                continue

            headers: list[tuple[int, int, int]] = []
            for index in range(header_count):
                offset = index * 12
                nid = struct.unpack_from("<Q", block, offset)[0]
                name_offset = struct.unpack_from("<H", block, offset + 8)[0]
                file_type = block[offset + 10]
                if name_offset < first_name_offset or name_offset > len(block):
                    break
                if headers and name_offset < headers[-1][1]:
                    break
                headers.append((nid, name_offset, file_type))

            for index, (nid, name_offset, file_type) in enumerate(headers):
                name_end = headers[index + 1][1] if index + 1 < len(headers) else len(block)
                name = block[name_offset:name_end].decode("utf-8", errors="replace")
                if name and name not in (".", ".."):
                    entries.append(
                        DirEntry(
                            name=name,
                            nid=nid,
                            file_type=file_type,
                        )
                    )

        self._directory_cache[inode.nid] = entries
        return entries

    def _resolve_path(self, path: str) -> int | None:
        normalized = "/" + "/".join(part for part in path.split("/") if part)
        if normalized in self._path_cache:
            return self._path_cache[normalized]

        current_nid = self._sb.root_nid
        parts = [part for part in normalized.split("/") if part]
        for part in parts:
            inode = self._read_inode(current_nid)
            if inode is None or (inode.mode & S_IFMT) != S_IFDIR:
                self._cache_path(normalized, None)
                return None

            match = next(
                (entry for entry in self._read_directory(inode) if entry.name == part),
                None,
            )
            if match is None:
                self._cache_path(normalized, None)
                return None
            current_nid = match.nid

        self._cache_path(normalized, current_nid)
        return current_nid

    def _cache_path(self, path: str, nid: int | None) -> None:
        if len(self._path_cache) >= 4096:
            self._path_cache.clear()
        self._path_cache[path] = nid

    def list_directory(self, path: str) -> list[DirEntry]:
        """List entries in a directory at the given path."""
        if not self._valid:
            return []

        nid = self._resolve_path(path)
        if nid is None:
            return []

        inode = self._read_inode(nid)
        if inode is None or (inode.mode & S_IFMT) != S_IFDIR:
            return []

        return self._read_directory(inode)

    def read_file(self, path: str, max_size: int = 16 * 1024 * 1024) -> bytes | None:
        """Read file content at the given path."""
        if not self._valid:
            return None

        nid = self._resolve_path(path)
        if nid is None:
            return None

        inode = self._read_inode(nid)
        if inode is None or (inode.mode & S_IFMT) == S_IFDIR:
            return None

        return self._read_inode_range(inode, 0, min(inode.size, max_size))

    def read_file_range(self, path: str, offset: int, size: int) -> bytes | None:
        """Read a byte range from a file without decoding unrelated extents."""
        if not self._valid or offset < 0 or size < 0:
            return None
        nid = self._resolve_path(path)
        if nid is None:
            return None
        inode = self._read_inode(nid)
        if inode is None or (inode.mode & S_IFMT) == S_IFDIR:
            return None
        return self._read_inode_range(inode, offset, size)

    def file_size(self, path: str) -> int:
        """Get file size without reading content."""
        if not self._valid:
            return 0
        nid = self._resolve_path(path)
        if nid is None:
            return 0
        inode = self._read_inode(nid)
        return inode.size if inode else 0

    def walk(
        self,
        root: str = "/",
        max_depth: int = 10,
    ) -> Iterator[tuple[str, list[str], list[str]]]:
        """Walk the filesystem tree (like os.walk)."""
        if not self._valid:
            return
        yield from self._walk_recursive(root, 0, max_depth)

    def _walk_recursive(
        self,
        path: str,
        depth: int,
        max_depth: int,
    ) -> Iterator[tuple[str, list[str], list[str]]]:
        if depth > max_depth:
            return

        entries = self.list_directory(path)
        dirs: list[str] = []
        files: list[str] = []

        for entry in entries:
            if entry.is_dir:
                dirs.append(entry.name)
            else:
                files.append(entry.name)

        yield (path, dirs, files)

        for directory in dirs:
            child_path = f"{path.rstrip('/')}/{directory}"
            yield from self._walk_recursive(child_path, depth + 1, max_depth)

    def exists(self, path: str) -> bool:
        """Check if a path exists in the filesystem."""
        if not self._valid:
            return False
        return self._resolve_path(path) is not None

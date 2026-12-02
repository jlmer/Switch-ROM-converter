from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Union

from .binary import BinaryReader, checked_add, checked_mul, checked_range
from .errors import FormatError

SECTOR_SIZE = 0x200
NCA_HEADER_SIZE = 0xC00
NCA_FIXED_HEADER_SIZE = 0x400
NCA_FS_HEADER_SIZE = 0x200
MAX_CONTAINER_ENTRIES = 1_000_000
MAX_STRING_TABLE_SIZE = 256 * 1024 * 1024


@dataclass(frozen=True)
class ContainerEntry:
    name: str
    relative_offset: int
    size: int
    name_offset: int
    absolute_offset: int
    hashed_size: int = 0
    hash: bytes = bytes(0x20)


@dataclass(frozen=True)
class Container:
    magic: bytes
    base_offset: int
    declared_size: int
    string_table_offset: int
    data_offset: int
    entries: tuple[ContainerEntry, ...]


def _read_container(
    view: memoryview,
    base_offset: int,
    *,
    declared_size: Optional[int],
    entry_size: int,
    expected_magic: bytes,
) -> Container:
    if base_offset < 0 or base_offset > len(view):
        raise FormatError(f"{expected_magic!r} container is outside the file")
    available = len(view) - base_offset
    if declared_size is None:
        declared_size = available
    if declared_size < 0 or declared_size > available:
        raise FormatError("container size exceeds the file")
    # mmap slices return a new bytes object. Keep the bounded window as a
    # memoryview so parsing a multi-gigabyte XCI/NSP does not copy the payload.
    reader = BinaryReader.from_bytes(memoryview(view)[base_offset : base_offset + declared_size])
    string_reader = None
    try:
        if reader.bytes(0, 4, label="container magic") != expected_magic:
            raise FormatError(f"missing {expected_magic!r} magic at 0x{base_offset:x}")

        file_count = reader.u32le(4, label="entry count")
        string_size = reader.u32le(8, label="string table")
        if file_count > MAX_CONTAINER_ENTRIES:
            raise FormatError(f"too many entries: {file_count}")
        if string_size > MAX_STRING_TABLE_SIZE:
            raise FormatError(f"string table is too large: 0x{string_size:x}")

        entries_offset = 0x10
        entries_size = checked_mul(file_count, entry_size, label="entry table")
        string_offset = checked_add(entries_offset, entries_size, label="string table offset")
        data_offset = checked_add(string_offset, string_size, label="data offset")
        checked_range(0, data_offset, declared_size, label="container metadata")

        entries: list[ContainerEntry] = []
        string_reader = BinaryReader(reader.data[string_offset : data_offset])
        for index in range(file_count):
            pos = entries_offset + index * entry_size
            relative_offset = reader.u64le(pos, label=f"entry {index} offset")
            size = reader.u64le(pos + 8, label=f"entry {index} size")
            name_offset = reader.u32le(pos + 16, label=f"entry {index} name")
            if name_offset >= string_size:
                raise FormatError(f"entry {index}: name is outside the string table")
            name = string_reader.cstring(name_offset, string_size - name_offset, label=f"entry {index} name")
            checked_range(relative_offset, size, declared_size - data_offset, label=f"entry {name} data")
            absolute_offset = base_offset + data_offset + relative_offset
            hashed_size = 0
            digest = bytes(0x20)
            if expected_magic == b"HFS0":
                hashed_size = reader.u32le(pos + 0x14, label=f"entry {index} hashed size")
                if hashed_size > size:
                    raise FormatError(f"entry {index}: hashed region exceeds the file")
                digest = reader.bytes(pos + 0x20, 0x20, label=f"entry {index} hash")
            entries.append(ContainerEntry(name, relative_offset, size, name_offset, absolute_offset, hashed_size, digest))

        # Entry ranges must not alias. Besides being malformed container data,
        # overlap would make an in-place decryptor apply crypto twice to the
        # same physical bytes.
        ranges = sorted(
            (entry.relative_offset, entry.relative_offset + entry.size, entry.name)
            for entry in entries if entry.size
        )
        for (left_start, left_end, left_name), (right_start, _right_end, right_name) in zip(ranges, ranges[1:]):
            if right_start < left_end:
                raise FormatError(
                    f"overlapping container entries: {left_name!r} and {right_name!r}"
                )

        return Container(expected_magic, base_offset, declared_size, base_offset + string_offset, base_offset + data_offset, tuple(entries))
    finally:
        if string_reader is not None:
            string_reader.release()
        reader.release()


def parse_pfs0(view: memoryview, base_offset: int = 0, *, declared_size: Optional[int] = None) -> Container:
    return _read_container(view, base_offset, declared_size=declared_size, entry_size=0x18, expected_magic=b"PFS0")


def parse_hfs0(view: memoryview, base_offset: int, *, declared_size: Optional[int] = None) -> Container:
    return _read_container(view, base_offset, declared_size=declared_size, entry_size=0x40, expected_magic=b"HFS0")


@dataclass(frozen=True)
class FsEntry:
    start_sector: int
    end_sector: int
    hash_sectors: int

    @property
    def offset(self) -> int:
        return self.start_sector * SECTOR_SIZE

    @property
    def size(self) -> int:
        return (self.end_sector - self.start_sector) * SECTOR_SIZE


@dataclass(frozen=True)
class Region:
    offset: int
    size: int


@dataclass(frozen=True)
class PatchInfo:
    indirect_offset: int
    indirect_size: int
    indirect_header: bytes
    aes_ctr_ex_offset: int
    aes_ctr_ex_size: int
    aes_ctr_ex_header: bytes

    @property
    def has_indirect(self) -> bool:
        return self.indirect_size != 0

    @property
    def has_ctr_ex(self) -> bool:
        return self.aes_ctr_ex_size != 0


@dataclass(frozen=True)
class BucketInfo:
    offset: int
    size: int
    header: bytes

    @property
    def exists(self) -> bool:
        return self.size != 0


@dataclass(frozen=True)
class SparseInfo:
    bucket: BucketInfo
    physical_offset: int
    generation: int

    @property
    def exists(self) -> bool:
        return self.generation != 0

    @property
    def physical_size(self) -> int:
        return self.bucket.offset + self.bucket.size


@dataclass(frozen=True)
class CompressionInfo:
    bucket: BucketInfo

    @property
    def exists(self) -> bool:
        return self.bucket.size != 0


@dataclass(frozen=True)
class MetaDataHashDataInfo:
    offset: int
    size: int
    hash: bytes

    @property
    def exists(self) -> bool:
        return self.size != 0


@dataclass(frozen=True)
class FsHeader:
    version: int
    fs_type: int
    hash_type: int
    encryption_type: int
    metadata_hash_type: int
    generation: bytes
    secure_value: bytes
    hash_region_size: int
    patch: PatchInfo
    sparse: SparseInfo
    compression: CompressionInfo
    metadata_hash_data_info: MetaDataHashDataInfo


@dataclass(frozen=True)
class NcaHeader:
    magic: bytes
    distribution_type: int
    content_type: int
    key_generation_old: int
    key_area_key_index: int
    content_size: int
    program_id: int
    content_index: int
    sdk_addon_version: int
    key_generation: int
    signature_key_generation: int
    rights_id: bytes
    fs_entries: tuple[FsEntry, ...]
    fs_header_hashes: tuple[bytes, ...]
    encrypted_key_area: bytes


def _parse_patch_info(raw: memoryview) -> PatchInfo:
    reader = BinaryReader(raw)
    return PatchInfo(
        reader.u64le(0),
        reader.u64le(8),
        reader.bytes(0x10, 0x10),
        reader.u64le(0x20),
        reader.u64le(0x28),
        reader.bytes(0x30, 0x10),
    )


def _parse_bucket_info(raw: memoryview) -> BucketInfo:
    reader = BinaryReader(raw)
    return BucketInfo(
        reader.u64le(0, label="bucket offset"),
        reader.u64le(8, label="bucket size"),
        reader.bytes(0x10, 0x10, label="bucket header"),
    )


def _parse_sparse_info(raw: memoryview) -> SparseInfo:
    if len(raw) != 0x30:
        raise FormatError("invalid SparseInfo size")
    reader = BinaryReader(raw)
    physical_offset = reader.i64le(0x20, label="sparse physical offset")
    generation = reader.u16le(0x28, label="sparse generation")
    if physical_offset < 0:
        raise FormatError("SparseInfo contains a negative physical offset")
    return SparseInfo(_parse_bucket_info(reader.data[:0x20]), physical_offset, generation)


def _parse_compression_info(raw: memoryview) -> CompressionInfo:
    if len(raw) != 0x28:
        raise FormatError("invalid CompressionInfo size")
    return CompressionInfo(_parse_bucket_info(raw[:0x20]))


def _parse_metadata_hash_data_info(raw: memoryview) -> MetaDataHashDataInfo:
    reader = BinaryReader(raw)
    offset = reader.i64le(0, label="metadata hash offset")
    size = reader.i64le(8, label="metadata hash size")
    if offset < 0 or size < 0:
        raise FormatError("MetaDataHashDataInfo contains a negative offset or size")
    return MetaDataHashDataInfo(offset, size, reader.bytes(0x10, 0x20, label="metadata hash"))


def _parse_hash_region(raw: memoryview, hash_type: int) -> int:
    reader = BinaryReader(raw)
    if hash_type == 1:
        return 0
    if hash_type in (2, 5):
        layer_count = reader.u32le(0x24, label="SHA layer count")
        if not 1 <= layer_count <= 5:
            raise FormatError(f"invalid SHA layer count: {layer_count}")
        table_size = checked_mul(layer_count, 0x10, label="SHA table")
        checked_range(0x28, table_size, len(raw), label="SHA table")
        regions = [Region(reader.u64le(0x28 + i * 0x10), reader.u64le(0x30 + i * 0x10)) for i in range(layer_count)]
        return regions[-1].offset
    if hash_type in (3, 6):
        max_layers = reader.u32le(0x0C, label="integrity layer count")
        if not 2 <= max_layers <= 7:
            raise FormatError(f"invalid integrity layer count: {max_layers}")
        level_count = max_layers - 1
        table_size = checked_mul(level_count, 0x18, label="integrity table")
        checked_range(0x10, table_size, len(raw), label="integrity table")
        # The target data starts after the last hash layer, like nxemu's GetHashTargetOffset().
        return reader.u64le(0x10 + (level_count - 1) * 0x18, label="integrity hash offset")
    raise FormatError(f"unsupported NCA hash type: {hash_type}")


def parse_fs_header(raw: Union[bytes, memoryview]) -> FsHeader:
    if len(raw) != NCA_FS_HEADER_SIZE:
        raise FormatError("invalid NCA filesystem header size")
    reader = BinaryReader.from_bytes(raw)
    hash_type = reader.u8(3)
    hash_region_size = _parse_hash_region(reader.data[0x08:0x100], hash_type)
    patch = _parse_patch_info(reader.data[0x100:0x140])
    sparse = _parse_sparse_info(reader.data[0x148:0x178])
    compression = _parse_compression_info(reader.data[0x178:0x1A0])
    metadata_hash_data_info = _parse_metadata_hash_data_info(reader.data[0x1A0:0x1D0])
    return FsHeader(
        version=reader.u16le(0),
        fs_type=reader.u8(2),
        hash_type=hash_type,
        encryption_type=reader.u8(4),
        metadata_hash_type=reader.u8(5),
        generation=reader.bytes(0x140, 4),
        secure_value=reader.bytes(0x144, 4),
        hash_region_size=hash_region_size,
        patch=patch,
        sparse=sparse,
        compression=compression,
        metadata_hash_data_info=metadata_hash_data_info,
    )


def parse_nca_header(raw: Union[bytes, memoryview]) -> tuple[NcaHeader, tuple[FsHeader, ...]]:
    if len(raw) < NCA_HEADER_SIZE:
        raise FormatError("truncated NCA header")
    reader = BinaryReader.from_bytes(raw[:NCA_HEADER_SIZE])
    magic = reader.bytes(0x200, 4, label="NCA magic")
    if magic not in (b"NCA2", b"NCA3", b"DNCA"):
        raise FormatError(f"unexpected NCA magic: {magic!r}")
    entries: list[FsEntry] = []
    for index in range(4):
        pos = 0x240 + index * 0x10
        start = reader.u32le(pos, label=f"NCA FS {index} start")
        end = reader.u32le(pos + 4, label=f"NCA FS {index} end")
        hash_sectors = reader.u32le(pos + 8, label=f"NCA FS {index} hashes")
        if end < start:
            raise FormatError(f"NCA FS {index}: end precedes start")
        entries.append(FsEntry(start, end, hash_sectors))
    header = NcaHeader(
        magic=magic,
        distribution_type=reader.u8(0x204),
        content_type=reader.u8(0x205),
        key_generation_old=reader.u8(0x206),
        key_area_key_index=reader.u8(0x207),
        content_size=reader.u64le(0x208),
        program_id=reader.u64le(0x210),
        content_index=reader.u32le(0x218),
        sdk_addon_version=reader.u32le(0x21C),
        key_generation=reader.u8(0x220),
        signature_key_generation=reader.u8(0x221),
        rights_id=reader.bytes(0x230, 0x10),
        fs_entries=tuple(entries),
        fs_header_hashes=tuple(reader.bytes(0x280 + i * 0x20, 0x20) for i in range(4)),
        encrypted_key_area=reader.bytes(0x300, 0x100),
    )
    empty_fs = FsHeader(
        0, 0, 0, 1, 0, bytes(4), bytes(4), 0,
        PatchInfo(0, 0, bytes(0x10), 0, 0, bytes(0x10)),
        SparseInfo(BucketInfo(0, 0, bytes(0x10)), 0, 0),
        CompressionInfo(BucketInfo(0, 0, bytes(0x10))),
        MetaDataHashDataInfo(0, 0, bytes(0x20)),
    )
    fs_headers = tuple(
        empty_fs if entry.end_sector == entry.start_sector else parse_fs_header(
            reader.bytes(0x400 + i * NCA_FS_HEADER_SIZE, NCA_FS_HEADER_SIZE)
        )
        for i, entry in enumerate(entries)
    )
    return header, fs_headers


def validate_nca_extents(
    header: NcaHeader,
    nca_size: int,
    sections: Optional[tuple[FsHeader, ...]] = None,
) -> None:
    """Validate logical FS ranges and their physical backing.

    For ordinary NCAs the section table is both logical and physical. Sparse
    NCAs are different: FsEntry describes the virtual section while
    SparseInfo describes the compact physical backing, so checking the
    virtual end against the physical file size is invalid.
    """
    if nca_size < NCA_HEADER_SIZE:
        raise FormatError("NCA is too small")
    if header.content_size not in (0, nca_size):
        raise FormatError(
            f"NCA content size mismatch: header=0x{header.content_size:x}, file=0x{nca_size:x}"
        )
    if sections is not None and len(sections) != 4:
        raise FormatError("invalid filesystem header count")

    logical: list[tuple[int, int, int]] = []
    physical: list[tuple[int, int, int]] = []
    for index, entry in enumerate(header.fs_entries):
        if entry.end_sector == entry.start_sector:
            continue
        if entry.offset % SECTOR_SIZE or entry.size % SECTOR_SIZE:
            raise FormatError(f"NCA FS {index}: invalid alignment")
        if entry.offset < NCA_HEADER_SIZE:
            raise FormatError(f"NCA FS {index}: section overlaps the header")
        logical.append((entry.offset, entry.offset + entry.size, index))

        section = sections[index] if sections is not None else None
        if section is not None and section.sparse.exists:
            sparse = section.sparse
            if sparse.physical_offset < NCA_HEADER_SIZE and sparse.physical_size:
                raise FormatError(f"NCA FS {index}: sparse backing overlaps the header")
            if sparse.bucket.size == 0:
                # A zero-entry SparseStorage is represented by an empty bucket
                # and may legally point one byte past the last physical data.
                if sparse.physical_offset > nca_size:
                    raise FormatError(f"NCA FS {index}: sparse physical offset is outside the file")
            else:
                checked_range(
                    sparse.physical_offset, sparse.physical_size, nca_size,
                    label=f"NCA FS sparse backing {index}",
                )
                physical.append((
                    sparse.physical_offset,
                    sparse.physical_offset + sparse.physical_size,
                    index,
                ))
        else:
            checked_range(entry.offset, entry.size, nca_size, label=f"NCA FS {index}")
            physical.append((entry.offset, entry.offset + entry.size, index))

    logical.sort()
    for (_, previous_end, previous_index), (current_start, _, current_index) in zip(logical, logical[1:]):
        if current_start < previous_end:
            raise FormatError(
                f"NCA FS {current_index}: logical overlap with FS section {previous_index}"
            )

    physical.sort()
    for (_, previous_end, previous_index), (current_start, _, current_index) in zip(physical, physical[1:]):
        if current_start < previous_end:
            raise FormatError(
                f"NCA FS {current_index}: physical backing overlaps FS section {previous_index}"
            )

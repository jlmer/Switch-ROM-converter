from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Callable, TypeVar

from .binary import BinaryReader, checked_range
from .errors import FormatError

BUCKET_NODE_SIZE = 0x4000
BUCKET_HEADER_SIZE = 0x10
MAX_BUCKET_ENTRIES = 10_000_000


@dataclass(frozen=True)
class BucketTreeHeader:
    version: int
    entry_count: int


@dataclass(frozen=True)
class SparseEntry:
    virtual_offset: int
    physical_offset: int
    storage_index: int


@dataclass(frozen=True)
class BucketTreeLayout:
    node_storage_size: int
    entry_storage_size: int
    entry_set_count: int
    entries_per_set: int
    offset_count: int


T = TypeVar("T")


def parse_bucket_tree_header(raw: bytes, *, label: str = "BucketTree") -> BucketTreeHeader:
    if len(raw) != BUCKET_HEADER_SIZE:
        raise FormatError(f"{label}: invalid header size")
    reader = BinaryReader.from_bytes(raw)
    if reader.bytes(0, 4, label=f"magic {label}") != b"BKTR":
        raise FormatError(f"{label}: missing BKTR magic")
    version = reader.u32le(4, label=f"version {label}")
    entry_count = reader.i32le(8, label=f"entry count {label}")
    reserved = reader.i32le(12, label=f"reserved {label}")
    if version > 1:
        raise FormatError(f"{label}: unsupported version {version}")
    if entry_count < 0 or entry_count > MAX_BUCKET_ENTRIES:
        raise FormatError(f"{label}: invalid entry count {entry_count}")
    if reserved != 0:
        raise FormatError(f"{label}: nonzero reserved field")
    return BucketTreeHeader(version, entry_count)


def bucket_tree_layout(entry_count: int, entry_size: int) -> BucketTreeLayout:
    if entry_count < 0:
        raise FormatError("BucketTree: negative entry count")
    if entry_size < 8 or entry_size > BUCKET_NODE_SIZE - BUCKET_HEADER_SIZE:
        raise FormatError("BucketTree: invalid entry size")
    if entry_count == 0:
        return BucketTreeLayout(0, 0, 0, 0, 0)

    entries_per_set = (BUCKET_NODE_SIZE - BUCKET_HEADER_SIZE) // entry_size
    offset_count = (BUCKET_NODE_SIZE - BUCKET_HEADER_SIZE) // 8
    entry_set_count = math.ceil(entry_count / entries_per_set)

    if entry_set_count <= offset_count:
        node_l2_count = 0
    else:
        # Same layout calculation as Nintendo/yuzu BucketTree::GetNodeL2Count.
        node_l2_count = math.ceil(entry_set_count / offset_count)
        if node_l2_count > offset_count:
            raise FormatError("BucketTree: tree is too deep")
        node_l2_count = math.ceil(
            (entry_set_count - (offset_count - (node_l2_count - 1))) / offset_count
        )
        if node_l2_count < 1 or node_l2_count > offset_count:
            raise FormatError("BucketTree: invalid L2 node count")

    return BucketTreeLayout(
        (1 + node_l2_count) * BUCKET_NODE_SIZE,
        entry_set_count * BUCKET_NODE_SIZE,
        entry_set_count,
        entries_per_set,
        offset_count,
    )


def _verify_node_header(
    reader: BinaryReader,
    *,
    expected_index: int,
    entry_size: int,
    label: str,
) -> tuple[int, int]:
    index = reader.i32le(0, label=f"index {label}")
    count = reader.i32le(4, label=f"count {label}")
    end_offset = reader.i64le(8, label=f"end {label}")
    max_count = (BUCKET_NODE_SIZE - BUCKET_HEADER_SIZE) // entry_size
    if index != expected_index:
        raise FormatError(f"{label}: index {index}, expected {expected_index}")
    if count <= 0 or count > max_count:
        raise FormatError(f"{label}: invalid entry count {count}")
    if end_offset < 0:
        raise FormatError(f"{label}: negative end offset")
    return count, end_offset


def parse_bucket_entry_sets(
    table: bytes,
    header_raw: bytes,
    *,
    entry_size: int,
    parse_entry: Callable[[BinaryReader, int], T],
    get_virtual_offset: Callable[[T], int],
    virtual_limit: int | None,
    label: str,
) -> list[T]:
    """Parse the entry storage of a Nintendo BucketTree.

    The index nodes are used by the runtime for binary search. For conversion
    we can iterate entry sets sequentially, but we still validate the complete
    node/entry storage extents and every entry-set header. This also handles
    trees with L2 index nodes without assuming that L1 directly references all
    entry sets.
    """
    header = parse_bucket_tree_header(header_raw, label=label)
    if header.entry_count == 0:
        if table:
            # A zero-entry tree has no node/entry storage. Allow trailing zero
            # padding only; non-zero bytes usually indicate a corrupt header.
            if any(table):
                raise FormatError(f"{label}: data found for an empty tree")
        return []

    layout = bucket_tree_layout(header.entry_count, entry_size)
    required = layout.node_storage_size + layout.entry_storage_size
    checked_range(0, required, len(table), label=f"storage {label}")

    # Validate L1 and optional L2 node headers. Their offset arrays are not
    # needed for a sequential walk, but malformed headers should still fail.
    node_count = layout.node_storage_size // BUCKET_NODE_SIZE
    for node_index in range(node_count):
        node_start = node_index * BUCKET_NODE_SIZE
        node = BinaryReader.from_bytes(table[node_start : node_start + BUCKET_NODE_SIZE])
        # L1 is index 0. L2 nodes are also indexed from 0 in Nintendo's tree
        # visitor; accepting either sequential or zero-based headers here would
        # hide corruption, so match the physical node index used by formatter.
        expected = 0 if node_index == 0 else node_index - 1
        try:
            _verify_node_header(
                node,
                expected_index=expected,
                entry_size=8,
                label=f"{label}/node{node_index}",
            )
        except FormatError:
            # Some historical formatters number the L2 nodes by physical node
            # index. Accept that documented variant after fully revalidating.
            if node_index == 0:
                raise
            _verify_node_header(
                node,
                expected_index=node_index,
                entry_size=8,
                label=f"{label}/node{node_index}",
            )

    entries: list[T] = []
    entry_base = layout.node_storage_size
    remaining = header.entry_count
    previous_set_end: int | None = None
    previous_virtual: int | None = None

    for set_index in range(layout.entry_set_count):
        set_start = entry_base + set_index * BUCKET_NODE_SIZE
        set_reader = BinaryReader.from_bytes(table[set_start : set_start + BUCKET_NODE_SIZE])
        count, set_end = _verify_node_header(
            set_reader,
            expected_index=set_index,
            entry_size=entry_size,
            label=f"{label}/set{set_index}",
        )
        expected_count = min(layout.entries_per_set, remaining)
        if count != expected_count:
            raise FormatError(
                f"{label}/set{set_index}: {count} entries, expected {expected_count}"
            )
        remaining -= count

        first_virtual: int | None = None
        for index in range(count):
            pos = BUCKET_HEADER_SIZE + index * entry_size
            entry = parse_entry(set_reader, pos)
            virtual = get_virtual_offset(entry)
            if virtual < 0:
                raise FormatError(f"{label}: negative virtual offset")
            if virtual_limit is not None and virtual >= virtual_limit:
                raise FormatError(f"{label}: virtual offset 0x{virtual:x} out of bounds")
            if previous_virtual is not None and virtual <= previous_virtual:
                raise FormatError(f"{label}: virtual offsets are not strictly increasing")
            if first_virtual is None:
                first_virtual = virtual
            entries.append(entry)
            previous_virtual = virtual

        if first_virtual is None:
            raise FormatError(f"{label}: empty entry set")
        if previous_set_end is not None and first_virtual != previous_set_end:
            raise FormatError(f"{label}: non-contiguous entry sets")
        if set_end <= previous_virtual:
            raise FormatError(f"{label}: entry set ends before its last entry")
        if virtual_limit is not None and set_end > virtual_limit:
            raise FormatError(f"{label}: entry set ends out of bounds")
        previous_set_end = set_end

    if remaining != 0 or len(entries) != header.entry_count:
        raise FormatError(f"{label}: inconsistent entry count")
    return entries


def parse_sparse_entries(
    table: bytes,
    header_raw: bytes,
    *,
    virtual_size: int,
    physical_size: int,
    label: str,
) -> list[SparseEntry]:
    if virtual_size <= 0:
        raise FormatError(f"{label}: invalid virtual size")

    def parse_entry(reader: BinaryReader, pos: int) -> SparseEntry:
        virt = reader.i64le(pos, label=f"{label} virtual offset")
        phys = reader.i64le(pos + 8, label=f"{label} physical offset")
        storage_index = reader.i32le(pos + 0x10, label=f"{label} storage index")
        if phys < 0:
            raise FormatError(f"{label}: negative physical offset")
        if storage_index not in (0, 1):
            raise FormatError(f"{label}: invalid storage index {storage_index}")
        return SparseEntry(virt, phys, storage_index)

    entries = parse_bucket_entry_sets(
        table,
        header_raw,
        entry_size=0x14,
        parse_entry=parse_entry,
        get_virtual_offset=lambda entry: entry.virtual_offset,
        virtual_limit=virtual_size,
        label=label,
    )
    if entries and entries[0].virtual_offset != 0:
        raise FormatError(f"{label}: sparse mapping does not start at zero")

    for index, entry in enumerate(entries):
        end = entries[index + 1].virtual_offset if index + 1 < len(entries) else virtual_size
        if end <= entry.virtual_offset:
            raise FormatError(f"{label}: invalid virtual extent")
        if entry.storage_index == 0:
            checked_range(
                entry.physical_offset,
                end - entry.virtual_offset,
                physical_size,
                label=f"{label} physical backing",
            )
    return entries

"""Convert NSZ containers into the decrypted DNSZ format used by NxEmu.

The input is the real format emitted by NSZ.  Its NCZ payload is already a
Zstandard stream of decrypted NCA section data; NSZ keeps only the first NCA
header area encrypted and stores the information needed to re-encrypt the
sections in ``NCZSECTN``.

The NCZ layout and compressed stream remain byte-for-byte unchanged.  Only the
first 0x4000 bytes and NCZ section records are normalized.  The compressed
payload is already plaintext according to the NSZ format, so it does not need
to be decrypted a second time.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import mmap
import os
from pathlib import Path
import struct
import tempfile
from threading import Event
from typing import Callable, Iterator, Optional

try:
    import zstandard as _zstandard
except ImportError:
    _zstandard = None

from .converter import ConversionOptions, Converter, _NcaRef
from .crypto import aes_ctr_ncz_crypt
from .errors import ConversionCancelled, ConversionError, FormatError
from .mapped_file import flush_mapped_file
from .formats import (
    NCA_HEADER_SIZE,
    MetaDataHashDataInfo,
    parse_nca_header,
    parse_pfs0,
    validate_nca_extents,
)
from .keys import KeyStore


PFS0_MAGIC = b"PFS0"
NCZ_MAGIC = b"NCZSECTN"
NCZ_BLOCK_MAGIC = b"NCZBLOCK"
NCZ_PREFIX_SIZE = 0x4000
NCZ_SECTION = struct.Struct("<QQQQ16s16s")
NCZ_BLOCK = struct.Struct("<8sBBBBIQ")
COPY_CHUNK_SIZE = 8 * 1024 * 1024


@dataclass(frozen=True)
class NczSection:
    offset: int
    size: int
    crypto_type: int
    padding: int
    key: bytes
    counter: bytes


@dataclass(frozen=True)
class NczInfo:
    entry_offset: int
    entry_size: int
    sections: tuple[NczSection, ...]
    section_header_end: int
    block_size: Optional[int]
    decompressed_size: int
    compressed_sizes: tuple[int, ...]
    payload_offset: int

    @property
    def logical_size(self) -> int:
        return NCZ_PREFIX_SIZE + self.decompressed_size


def _read_at(source: memoryview, offset: int, size: int) -> bytes:
    if offset < 0 or size < 0 or offset + size > len(source):
        raise FormatError("NCZ read is out of bounds")
    return source[offset : offset + size].tobytes()


def _u64(source: memoryview, offset: int) -> int:
    return struct.unpack("<Q", _read_at(source, offset, 8))[0]


def _parse_ncz(source: memoryview, entry_offset: int, entry_size: int) -> NczInfo:
    if (
        entry_offset < 0
        or entry_size < 0
        or entry_offset > len(source)
        or entry_size > len(source) - entry_offset
    ):
        raise FormatError("NCZ entry is out of bounds")
    if entry_size < NCZ_PREFIX_SIZE + 16:
        raise FormatError("NCZ is too small")

    def read_entry(relative_offset: int, size: int) -> bytes:
        if (
            relative_offset < 0
            or size < 0
            or relative_offset > entry_size
            or size > entry_size - relative_offset
        ):
            raise FormatError("read exceeds the NCZ entry")
        return _read_at(source, entry_offset + relative_offset, size)

    cursor = NCZ_PREFIX_SIZE
    if read_entry(cursor, 8) != NCZ_MAGIC:
        raise FormatError("missing NCZSECTN marker")
    section_count = struct.unpack("<Q", read_entry(cursor + 8, 8))[0]
    if section_count == 0:
        raise FormatError("invalid NCZ section count")
    cursor += 16
    if section_count > (entry_size - cursor) // NCZ_SECTION.size:
        raise FormatError("NCZ section header is out of bounds")
    sections: list[NczSection] = []
    previous_end: Optional[int] = None
    for _ in range(section_count):
        raw = read_entry(cursor, NCZ_SECTION.size)
        offset, size, crypto_type, padding, key, counter = NCZ_SECTION.unpack(raw)
        if size == 0 or offset < NCA_HEADER_SIZE:
            raise FormatError("invalid NCZ section")
        if padding != 0:
            raise FormatError("invalid NCZ section padding")
        # The NSZ reference decompressor only applies crypto for type 3/4;
        # type 1 is already plaintext. Reject other values instead of
        # silently marking an unknown transform as decrypted in DNSZ.
        if crypto_type not in (1, 3, 4):
            raise FormatError(f"unsupported NCZ encryption type: {crypto_type}")
        end = offset + size
        if previous_end is not None and offset < previous_end:
            raise FormatError("NCZ sections are unsorted or overlap")
        previous_end = end
        sections.append(NczSection(offset, size, crypto_type, padding, key, counter))
        cursor += NCZ_SECTION.size
    section_header_end = cursor
    logical_end = max(section.offset + section.size for section in sections)
    if logical_end < NCZ_PREFIX_SIZE:
        raise FormatError("invalid NCZ logical size")
    expected_decompressed_size = logical_end - NCZ_PREFIX_SIZE

    if cursor + 8 <= entry_size and read_entry(cursor, 8) == NCZ_BLOCK_MAGIC:
        raw = read_entry(cursor, NCZ_BLOCK.size)
        magic, version, block_type, unused, exponent, count, decompressed_size = NCZ_BLOCK.unpack(raw)
        if version not in (1, 2) or block_type not in (0, 1):
            raise FormatError("unsupported NCZBLOCK version or type")
        if unused != 0:
            raise FormatError("nonzero reserved NCZBLOCK field")
        if not 14 <= exponent <= 32:
            raise FormatError("invalid NCZ block size")
        block_size = 1 << exponent
        if decompressed_size != expected_decompressed_size:
            raise FormatError("decompressed NCZ size does not match the section sizes")
        expected_count = (decompressed_size + block_size - 1) // block_size
        if count != expected_count:
            raise FormatError("inconsistent NCZ block count")
        sizes_offset = cursor + NCZ_BLOCK.size
        sizes_bytes = count * 4
        if sizes_bytes > entry_size - sizes_offset:
            raise FormatError("NCZBLOCK size table is out of bounds")
        sizes_raw = read_entry(sizes_offset, sizes_bytes)
        sizes = tuple(
            struct.unpack_from("<I", sizes_raw, i * 4)[0]
            for i in range(count)
        )
        payload_offset = sizes_offset + sizes_bytes
        payload_size = sum(sizes)
        if payload_offset + payload_size != entry_size:
            raise FormatError("inconsistent NCZ stream size")
        for index, compressed_size in enumerate(sizes):
            raw_size = min(block_size, decompressed_size - index * block_size)
            if compressed_size == 0 or compressed_size > raw_size:
                raise FormatError("invalid NCZ block size")
        return NczInfo(
            entry_offset,
            entry_size,
            tuple(sections),
            section_header_end,
            block_size,
            decompressed_size,
            sizes,
            payload_offset,
        )

    payload_offset = cursor
    if payload_offset >= entry_size:
        raise FormatError("missing NCZ Zstandard stream")
    return NczInfo(
        entry_offset,
        entry_size,
        tuple(sections),
        section_header_end,
        None,
        expected_decompressed_size,
        (),
        payload_offset,
    )


def _normalise_prefix(
    prefix: bytes,
    logical_size: int,
    converter: Converter,
    sections: tuple[NczSection, ...],
) -> bytes:
    if len(prefix) != NCZ_PREFIX_SIZE:
        raise FormatError("truncated NCZ prefix")
    raw_header = prefix[:NCA_HEADER_SIZE]
    plain_header = converter._decrypt_nca_header(raw_header)
    header, fs_headers = parse_nca_header(plain_header)
    validate_nca_extents(header, logical_size, fs_headers)
    if any(
        fs_header.sparse.exists
        for entry, fs_header in zip(header.fs_entries, fs_headers)
        if entry.end_sector != entry.start_sector
    ):
        raise FormatError(
            "NCZ with physical SparseInfo is unsupported; extract it to NCA or NSP and convert again"
        )
    for index, (entry, fs_header) in enumerate(zip(header.fs_entries, fs_headers)):
        if entry.end_sector == entry.start_sector:
            continue
        Converter._validate_patch(fs_header, entry.size, name=f"NCZ/FS{index}")

    active_extents = tuple(
        (entry.offset, entry.offset + entry.size)
        for entry in header.fs_entries
        if entry.end_sector != entry.start_sector
    )
    for section in sections:
        section_end = section.offset + section.size
        if not any(section.offset >= start and section_end <= end for start, end in active_extents):
            raise FormatError("NCZ section is outside the NCA extents")

    normalized = bytearray(prefix)
    normalized[:NCA_HEADER_SIZE] = plain_header

    # The first 0x4000 bytes are copied verbatim from the NCZ prefix. If an
    # NCA filesystem starts before 0x4000, decrypt its overlap using the
    # NCZSECTN key/counter record. The Zstandard payload is already plaintext.
    for section in sections:
        overlap_start = max(section.offset, NCA_HEADER_SIZE)
        overlap_end = min(section.offset + section.size, NCZ_PREFIX_SIZE)
        if overlap_start >= overlap_end or section.crypto_type == 1:
            continue
        encrypted = bytes(normalized[overlap_start:overlap_end])
        normalized[overlap_start:overlap_end] = aes_ctr_ncz_crypt(
            encrypted,
            section.key,
            offset=overlap_start,
            counter=section.counter,
        )

    normalized[0x200:0x204] = b"DNCA"
    for index, entry in enumerate(header.fs_entries):
        if entry.end_sector == entry.start_sector:
            continue
        normalized[0x400 + index * 0x200 + 4] = 1
    normalized_header, _ = parse_nca_header(bytes(normalized[:NCA_HEADER_SIZE]))
    header_mut = bytearray(normalized[:NCA_HEADER_SIZE])
    converter._finalize_dnca_header(header_mut, normalized_header)
    normalized[:NCA_HEADER_SIZE] = header_mut
    return bytes(normalized)


def _patch_ncz_entry(source: memoryview, target: mmap.mmap, entry_offset: int, entry_size: int, converter: Converter) -> NczInfo:
    info = _parse_ncz(source, entry_offset, entry_size)
    prefix = _read_at(source, entry_offset, NCZ_PREFIX_SIZE)
    target[entry_offset : entry_offset + NCZ_PREFIX_SIZE] = _normalise_prefix(
        prefix, info.logical_size, converter, info.sections
    )
    cursor = entry_offset + info.section_header_end - (16 + len(info.sections) * NCZ_SECTION.size)
    cursor += 16
    for section in info.sections:
        target[cursor : cursor + NCZ_SECTION.size] = NCZ_SECTION.pack(
            section.offset,
            section.size,
            1,
            0,
            bytes(16),
            bytes(16),
        )
        cursor += NCZ_SECTION.size
    return info


def _iter_ncz_payload(source: memoryview, info: NczInfo) -> Iterator[bytes]:
    if _zstandard is None:
        raise RuntimeError("the zstandard dependency is missing")
    if info.block_size is None:
        with source[info.entry_offset + info.payload_offset:info.entry_offset + info.entry_size] as payload:
            with _zstandard.ZstdDecompressor().stream_reader(payload) as reader:
                while chunk := reader.read(COPY_CHUNK_SIZE):
                    yield chunk
        return

    position = info.entry_offset + info.payload_offset
    for index, compressed_size in enumerate(info.compressed_sizes):
        raw_size = min(info.block_size, info.decompressed_size - index * info.block_size)
        compressed = _read_at(source, position, compressed_size)
        position += compressed_size
        if compressed_size < raw_size:
            raw = _zstandard.ZstdDecompressor().decompress(compressed, max_output_size=raw_size)
        else:
            raw = compressed
        if len(raw) != raw_size:
            raise FormatError("NCZ decompression produced an unexpected block size")
        yield raw


def _iter_logical_ncz(source: memoryview, info: NczInfo) -> Iterator[bytes]:
    yield _read_at(source, info.entry_offset, NCZ_PREFIX_SIZE)
    yield from _iter_ncz_payload(source, info)


def convert_nsz_to_dnsz(
    source_path: Path,
    destination_path: Path,
    keys: KeyStore,
    *,
    overwrite: bool = False,
    verify: bool = True,
    reference_dnsp: Optional[Path] = None,
    progress: Optional[Callable[[str], None]] = None,
    cancel: Optional[Event] = None,
    options: Optional[ConversionOptions] = None,
) -> Path:
    source_path = source_path.resolve()
    destination_path = destination_path.resolve()
    if not source_path.is_file():
        raise FileNotFoundError(source_path)
    if source_path == destination_path:
        raise ValueError("the DNSZ output and source must differ")
    effective_overwrite = overwrite or (options is not None and options.overwrite)
    if options is not None and options.in_place:
        raise ConversionError("in-place conversion is not supported for NSZ")
    if destination_path.exists() and not effective_overwrite:
        raise FileExistsError(destination_path)
    destination_path.parent.mkdir(parents=True, exist_ok=True)

    with source_path.open("rb") as input_stream:
        if input_stream.read(4) != PFS0_MAGIC:
            raise FormatError("expected an NSZ/PFS0 file")

    temp_fd, temp_name = tempfile.mkstemp(
        prefix=f".{destination_path.name}.", suffix=".partial", dir=destination_path.parent
    )
    os.close(temp_fd)
    temp_path = Path(temp_name)
    try:
        effective_options = options or ConversionOptions(overwrite=effective_overwrite)
        converter = Converter(
            keys,
            progress=progress,
            cancel=cancel,
            options=effective_options,
        )
        # First normalize NCZ records in a same-size staging copy. Afterwards
        # rebuild the outer PFS0 so any direct .nca entry is free to expand
        # (notably sparse NCAs) without corrupting subsequent entry offsets.
        with tempfile.TemporaryDirectory(prefix="nxconvert-nsz-", dir=destination_path.parent) as tmp:
            work_dir = Path(tmp)
            normalized_source = work_dir / "normalized.nsz"
            converter._copy_source(source_path, normalized_source)
            with source_path.open("rb") as source_stream, mmap.mmap(
                source_stream.fileno(), 0, access=mmap.ACCESS_READ
            ) as source_map:
                source_view = memoryview(source_map)
                try:
                    container = parse_pfs0(source_view)
                    tickets = [
                        entry for entry in container.entries
                        if entry.name.casefold().endswith(".tik")
                    ]
                    converter._load_tickets(source_view, tickets)
                    processed_ncz = 0
                    with normalized_source.open("r+b") as target_stream, mmap.mmap(
                        target_stream.fileno(), 0, access=mmap.ACCESS_WRITE
                    ) as target_map:
                        for entry in container.entries:
                            converter._check_cancelled()
                            if entry.name.casefold().endswith(".ncz"):
                                processed_ncz += 1
                                _patch_ncz_entry(
                                    source_view, target_map,
                                    entry.absolute_offset, entry.size, converter,
                                )
                        flush_mapped_file(target_map)
                    if processed_ncz == 0:
                        raise FormatError("NSZ contains no .ncz entries")
                finally:
                    source_view.release()

            with normalized_source.open("rb") as normalized_stream, mmap.mmap(
                normalized_stream.fileno(), 0, access=mmap.ACCESS_READ
            ) as normalized_map:
                normalized_view = memoryview(normalized_map)
                try:
                    normalized_container = parse_pfs0(normalized_view)
                    converter._build_container_file(
                        normalized_view,
                        normalized_container,
                        temp_path,
                        hfs0=False,
                        temp_dir=work_dir,
                    )
                finally:
                    normalized_view.release()

        # Verify the temporary file before publishing it. An invalid DNSZ must
        # never replace a previously valid destination.
        if verify:
            verify_dnsz(temp_path, reference_dnsp=reference_dnsp, cancel=converter.cancel)
        converter._check_cancelled()
        os.replace(temp_path, destination_path)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise

    return destination_path


def verify_dnsz(dnsz_path: Path, *, reference_dnsp: Optional[Path] = None,
                cancel: Optional[Event] = None) -> None:
    with dnsz_path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
        view = memoryview(mapped)
        try:
            container = parse_pfs0(view)
            reference_entries = None
            reference_view = None
            reference_map = None
            reference_stream = None
            if reference_dnsp is not None:
                reference_stream = reference_dnsp.open("rb")
                reference_map = mmap.mmap(reference_stream.fileno(), 0, access=mmap.ACCESS_READ)
                reference_view = memoryview(reference_map)
                reference_container = parse_pfs0(reference_view)
                reference_entries = {entry.name.casefold(): entry for entry in reference_container.entries}
            try:
                for entry in container.entries:
                    lower_name = entry.name.casefold()
                    if lower_name.endswith(".ncz"):
                        info = _parse_ncz(view, entry.absolute_offset, entry.size)
                        prefix = _read_at(view, entry.absolute_offset, NCZ_PREFIX_SIZE)
                        if prefix[0x200:0x204] != b"DNCA":
                            raise FormatError(f"encrypted DNSZ prefix: {entry.name}")
                        if any(section.crypto_type != 1 or section.key != bytes(16) or section.counter != bytes(16) for section in info.sections):
                            raise FormatError(f"NCZ metadata is still encrypted: {entry.name}")
                        logical_header, logical_fs = parse_nca_header(prefix[:NCA_HEADER_SIZE])
                        validate_nca_extents(logical_header, info.logical_size)
                        if any(
                            fs_entry.end_sector != fs_entry.start_sector and fs_header.encryption_type != 1
                            for fs_entry, fs_header in zip(logical_header.fs_entries, logical_fs)
                        ):
                            raise FormatError(f"NCA section is still encrypted: {entry.name}")
                        reference = None
                        reference_intervals: tuple[tuple[int, int], ...] = ()
                        if reference_entries is not None and reference_view is not None:
                            original_name = entry.name[:-4] + ".nca"
                            reference = reference_entries.get(original_name.casefold())
                            if reference is None:
                                raise FormatError(f"missing reference NCA: {original_name}")
                            if reference.size != info.logical_size:
                                raise FormatError(f"logical size differs from the reference: {entry.name}")
                            reference_header, reference_fs = parse_nca_header(
                                reference_view[reference.absolute_offset : reference.absolute_offset + NCA_HEADER_SIZE]
                            )
                            intervals: list[tuple[int, int]] = [(0, NCA_HEADER_SIZE)]
                            for fs_entry, fs_header in zip(reference_header.fs_entries, reference_fs):
                                if fs_entry.end_sector == fs_entry.start_sector:
                                    continue
                                start = fs_entry.offset + fs_header.hash_region_size
                                end = fs_entry.offset + fs_entry.size
                                if start < end:
                                    intervals.append((start, end))
                            reference_intervals = tuple(intervals)

                        output_hash = hashlib.sha256()
                        logical_size = 0
                        fs_magic_targets = {
                            fs_entry.offset + fs_header.hash_region_size: bytearray()
                            for fs_entry, fs_header in zip(logical_header.fs_entries, logical_fs)
                            if (
                                fs_entry.end_sector != fs_entry.start_sector
                                and fs_header.fs_type == 1
                                and fs_entry.size > fs_header.hash_region_size
                                # These storage layers are interpreted after
                                # raw NCA section decryption.  A PFS0 header is
                                # therefore not expected at the raw hash-target
                                # offset yet (same rule as Converter).
                                and not fs_header.compression.exists
                                and not fs_header.patch.has_indirect
                            )
                        }
                        metadata_targets: dict[int, tuple[MetaDataHashDataInfo, bytearray]] = {}
                        for fs_index, (fs_entry, fs_header) in enumerate(
                            zip(logical_header.fs_entries, logical_fs)
                        ):
                            if fs_entry.end_sector == fs_entry.start_sector:
                                continue
                            Converter._validate_patch(
                                fs_header, fs_entry.size, name=f"{entry.name}/FS{fs_index}"
                            )
                            meta = fs_header.metadata_hash_data_info
                            if not (meta.exists and fs_header.patch.has_indirect):
                                continue
                            absolute_meta = fs_entry.offset + meta.offset
                            if absolute_meta + meta.size > info.logical_size:
                                raise FormatError(f"patch metadata is outside the logical NCZ range: {entry.name}")
                            metadata_targets[absolute_meta] = (meta, bytearray())

                        for chunk in _iter_logical_ncz(view, info):
                            if cancel is not None and cancel.is_set():
                                raise ConversionCancelled("Conversion cancelled")
                            output_hash.update(chunk)
                            chunk_start = logical_size
                            chunk_end = chunk_start + len(chunk)
                            for target in fs_magic_targets:
                                if len(fs_magic_targets[target]) >= 4:
                                    continue
                                start = max(chunk_start, target)
                                end = min(chunk_end, target + 4)
                                if start < end:
                                    fs_magic_targets[target].extend(chunk[start - chunk_start : end - chunk_start])
                            for target, (meta, collected) in metadata_targets.items():
                                if len(collected) >= meta.size:
                                    continue
                                start = max(chunk_start, target)
                                end = min(chunk_end, target + meta.size)
                                if start < end:
                                    collected.extend(chunk[start - chunk_start : end - chunk_start])
                            if reference is not None and reference_view is not None:
                                for interval_start, interval_end in reference_intervals:
                                    compare_start = max(chunk_start, interval_start)
                                    compare_end = min(chunk_end, interval_end)
                                    if compare_start >= compare_end:
                                        continue
                                    chunk_slice = chunk[compare_start - chunk_start : compare_end - chunk_start]
                                    reference_slice = reference_view[
                                        reference.absolute_offset + compare_start : reference.absolute_offset + compare_end
                                    ].tobytes()
                                    if chunk_slice != reference_slice:
                                        raise FormatError(
                                            f"DNSZ data differs from the reference at offset "
                                            f"0x{compare_start:x}: {entry.name}"
                                        )
                            logical_size = chunk_end
                        if logical_size != info.logical_size:
                            raise FormatError(f"inconsistent logical DNSZ size: {entry.name}")
                        for _target, (meta, collected) in metadata_targets.items():
                            if len(collected) != meta.size:
                                raise FormatError(f"truncated DNSZ patch metadata: {entry.name}")
                            meta_plain = bytes(collected)
                            if hashlib.sha256(meta_plain).digest() != meta.hash:
                                raise FormatError(f"invalid DNSZ patch metadata hash: {entry.name}")
                            if meta_plain[8:12] != b"IVFC":
                                raise FormatError(f"DNSZ patch metadata is missing IVFC: {entry.name}")
                            max_layers = int.from_bytes(meta_plain[0x14:0x18], "little")
                            if not 2 <= max_layers <= 7:
                                raise FormatError(
                                    f"DNSZ patch metadata has an invalid layer count: {max_layers}"
                                )
                        if any(value not in (bytearray(b"PFS0"), bytearray(b"HFS0")) for value in fs_magic_targets.values()):
                            raise FormatError(f"invalid decompressed filesystem: {entry.name}")
                    elif lower_name.endswith(".nca") and entry.size >= NCA_HEADER_SIZE:
                        raw_header = _read_at(view, entry.absolute_offset, NCA_HEADER_SIZE)
                        if raw_header[0x200:0x204] != b"DNCA":
                            raise FormatError(f"secondary NCA is still encrypted: {entry.name}")
                        plain_header, plain_fs = parse_nca_header(raw_header)
                        validate_nca_extents(plain_header, entry.size)
                        if any(
                            fs_entry.end_sector != fs_entry.start_sector and fs_header.encryption_type != 1
                            for fs_entry, fs_header in zip(plain_header.fs_entries, plain_fs)
                        ):
                            raise FormatError(f"secondary NCA section is still encrypted: {entry.name}")
                        for fs_entry, fs_header in zip(plain_header.fs_entries, plain_fs):
                            if (
                                fs_entry.end_sector == fs_entry.start_sector
                                or fs_header.fs_type != 1
                                or fs_entry.size <= fs_header.hash_region_size
                                or fs_header.compression.exists
                                or fs_header.patch.has_indirect
                            ):
                                continue
                            magic_offset = entry.absolute_offset + fs_entry.offset + fs_header.hash_region_size
                            if _read_at(view, magic_offset, 4) not in (b"PFS0", b"HFS0"):
                                raise FormatError(f"secondary filesystem is still encrypted: {entry.name}")
                        if reference_entries is not None and reference_view is not None:
                            reference = reference_entries.get(entry.name.casefold())
                            if reference is None or reference.size != entry.size:
                                raise FormatError(f"missing secondary reference NCA: {entry.name}")
                            output_hash = hashlib.sha256()
                            reference_hash = hashlib.sha256()
                            position = 0
                            while position < entry.size:
                                amount = min(COPY_CHUNK_SIZE, entry.size - position)
                                output_hash.update(view[entry.absolute_offset + position : entry.absolute_offset + position + amount])
                                reference_hash.update(reference_view[reference.absolute_offset + position : reference.absolute_offset + position + amount])
                                position += amount
                            if output_hash.digest() != reference_hash.digest():
                                raise FormatError(f"secondary NCA differs from the reference DNCA: {entry.name}")
            finally:
                if reference_view is not None:
                    reference_view.release()
                if reference_map is not None:
                    reference_map.close()
                if reference_stream is not None:
                    reference_stream.close()
        finally:
            view.release()


def expand_dnsz(source: Path, output: Path, cancel: Event) -> None:
    """Expand a verified DNSZ in a private staging directory for the NX writer."""
    if cancel.is_set():
        raise ConversionCancelled("Conversion cancelled")

    with source.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
        with memoryview(mapped) as view:
            container = parse_pfs0(view)
            strings = bytearray()
            table = bytearray()
            entries = []
            offset = 0
            names = set()
            for entry in container.entries:
                compressed = entry.name.casefold().endswith(".ncz")
                name = entry.name[:-4] + ".nca" if compressed else entry.name
                if name.casefold() in names:
                    raise FormatError(f"Duplicate DNSP entry: {name}")
                names.add(name.casefold())
                info = _parse_ncz(view, entry.absolute_offset, entry.size) if compressed else None
                size = info.logical_size if info else entry.size
                table.extend(struct.pack("<QQII", offset, size, len(strings), 0))
                strings.extend(name.encode("utf-8") + b"\0")
                entries.append((entry, info, size))
                offset += size
            strings.extend(bytes(-(0x10 + len(table) + len(strings)) % 16))
            with output.open("xb") as target:
                target.write(struct.pack("<4sIII", PFS0_MAGIC, len(entries), len(strings), 0))
                target.write(table)
                target.write(strings)
                for entry, info, size in entries:
                    start = target.tell()
                    if info:
                        blocks = _iter_logical_ncz(view, info)
                    else:
                        blocks = (_read_at(view, entry.absolute_offset + pos, min(COPY_CHUNK_SIZE, size - pos))
                                  for pos in range(0, size, COPY_CHUNK_SIZE))
                    try:
                        for block in blocks:
                            if cancel.is_set():
                                raise ConversionCancelled("Conversion cancelled")
                            target.write(block)
                    finally:
                        blocks.close()
                    if target.tell() - start != size:
                        raise FormatError(f"Unexpected DNSP entry size: {entry.name}")

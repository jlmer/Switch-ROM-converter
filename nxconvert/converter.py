from __future__ import annotations

from dataclasses import dataclass
import hashlib
import mmap
import os
from pathlib import Path
import shutil
import struct
import tempfile
from threading import Event
from typing import Callable, Optional, Sequence, Set, Tuple

from .binary import BinaryReader, checked_range
from .crypto import aes_ctr_decrypt, aes_ctr_ex_crypt, aes_xts_decrypt
from .errors import ConversionCancelled, ConversionError, FormatError
from .formats import (
    NCA_HEADER_SIZE,
    NCA_FS_HEADER_SIZE,
    SECTOR_SIZE,
    Container,
    ContainerEntry,
    FsHeader,
    NcaHeader,
    parse_hfs0,
    parse_nca_header,
    parse_pfs0,
    validate_nca_extents,
)
from .macos_metadata import is_macos_metadata_name
from .mapped_file import flush_mapped_file
from .storage import parse_bucket_entry_sets, parse_bucket_tree_header, parse_sparse_entries
from .keys import KeyStore

CHUNK_SIZE = 16 * 1024 * 1024
MAX_CONTAINER_DEPTH = 64
ProgressCallback = Callable[[str], None]


@dataclass(frozen=True)
class ConversionOptions:
    overwrite: bool = False
    in_place: bool = False
    chunk_size: int = CHUNK_SIZE

    def __post_init__(self) -> None:
        if self.chunk_size < SECTOR_SIZE or self.chunk_size % SECTOR_SIZE:
            raise ValueError("chunk_size must be at least 0x200 and a multiple of 0x200")


@dataclass(frozen=True)
class _NcaRef:
    name: str
    offset: int
    size: int


class Converter:
    """Convert encrypted NSP/XCI files to the DNSP/DXCI format used by NxEmu."""

    def __init__(
        self,
        keys: KeyStore,
        *,
        progress: Optional[ProgressCallback] = None,
        cancel: Optional[Event] = None,
        options: Optional[ConversionOptions] = None,
    ) -> None:
        self.keys = keys
        self.progress = progress or (lambda _message: None)
        self.cancel = cancel or Event()
        self.options = options or ConversionOptions()
        if self.options.chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        self._total_work = 0
        self._done_work = 0

    def _log(self, message: str) -> None:
        self.progress(message)

    def _check_cancelled(self) -> None:
        if self.cancel.is_set():
            raise ConversionCancelled("conversion cancelled")

    def _copy_source(self, source: Path, destination: Path) -> None:
        self._check_cancelled()
        with source.open("rb") as input_stream, destination.open("wb") as output_stream:
            while block := input_stream.read(self.options.chunk_size):
                self._check_cancelled()
                output_stream.write(block)

    @staticmethod
    def _input_kind(view: memoryview) -> str:
        if len(view) >= 0x104 and view[0x100:0x104].tobytes() == b"HEAD":
            return "xci"
        if len(view) >= 4 and view[:4].tobytes() == b"PFS0":
            return "nsp"
        if len(view) >= 0x104 and view[0x100:0x104].tobytes() == b"DXCI":
            raise FormatError("the file is already a DXCI")
        raise FormatError("unknown format: expected XCI or NSP magic")

    @staticmethod
    def _entry_name_lower(entry: ContainerEntry) -> str:
        return entry.name.casefold()

    def _collect_nsp(self, view) -> tuple[list[ContainerEntry], list[_NcaRef]]:
        root = parse_pfs0(view)
        tickets: list[ContainerEntry] = []
        ncas: list[_NcaRef] = []

        def collect(container: Container, visited: set[tuple[int, int]], depth: int) -> None:
            if depth > MAX_CONTAINER_DEPTH:
                raise FormatError("PFS0 nesting is too deep")
            identity = (container.base_offset, container.declared_size)
            if identity in visited:
                raise FormatError("recursive PFS0 container detected")
            visited.add(identity)
            for entry in container.entries:
                lower = self._entry_name_lower(entry)
                magic = bytes(view[entry.absolute_offset : entry.absolute_offset + 4])
                if lower.endswith(".tik"):
                    tickets.append(entry)
                elif lower.endswith(".nca"):
                    ncas.append(_NcaRef(entry.name, entry.absolute_offset, entry.size))
                elif magic == b"PFS0" and (lower.endswith(".nsp") or lower.endswith(".pfs0")):
                    collect(
                        parse_pfs0(view, entry.absolute_offset, declared_size=entry.size),
                        visited, depth + 1,
                    )

        collect(root, set(), 0)
        return tickets, ncas

    def _collect_hfs0(
        self,
        view,
        base_offset: int,
        declared_size: int,
        *,
        visited: Optional[Set[Tuple[int, int]]] = None,
        depth: int = 0,
    ) -> tuple[list[ContainerEntry], list[_NcaRef]]:
        if depth > MAX_CONTAINER_DEPTH:
            raise FormatError("HFS0 nesting is too deep")
        if visited is None:
            visited = set()
        key = (base_offset, declared_size)
        if key in visited:
            raise FormatError("recursive HFS0 container detected")
        visited.add(key)
        container = parse_hfs0(view, base_offset, declared_size=declared_size)
        tickets: list[ContainerEntry] = []
        ncas: list[_NcaRef] = []
        for entry in container.entries:
            lower = self._entry_name_lower(entry)
            magic = bytes(view[entry.absolute_offset : entry.absolute_offset + 4])
            if lower.endswith(".tik"):
                tickets.append(entry)
            elif lower.endswith(".nca"):
                ncas.append(_NcaRef(entry.name, entry.absolute_offset, entry.size))
            elif magic == b"HFS0":
                sub_tickets, sub_ncas = self._collect_hfs0(
                    view, entry.absolute_offset, entry.size,
                    visited=visited, depth=depth + 1,
                )
                tickets.extend(sub_tickets)
                ncas.extend(sub_ncas)
        return tickets, ncas

    def _collect_xci(self, view) -> tuple[list[ContainerEntry], list[_NcaRef]]:
        reader = BinaryReader.from_bytes(view)
        hfs_offset = reader.u64le(0x130, label="XCI HFS0 offset")
        hfs_header_size = reader.u64le(0x138, label="XCI HFS0 size")
        if hfs_offset < 0x140 or hfs_offset >= len(view):
            raise FormatError("XCI HFS0 offset is outside the file")
        # The field at 0x138 is the HFS0 metadata/header size, not the complete
        # partition extent. The outer file is the only safe upper bound here.
        if hfs_header_size and hfs_header_size > len(view) - hfs_offset:
            self._log("warning: declared HFS0 size exceeds the file; using the file bounds")
        return self._collect_hfs0(view, hfs_offset, len(view) - hfs_offset)

    @staticmethod
    def _ticket_title_key(raw: bytes, name: str) -> tuple[bytes, bytes, int]:
        if len(raw) < 4:
            raise FormatError(f"truncated ticket: {name}")
        signature_type = int.from_bytes(raw[:4], "little")
        data_offsets = {
            0x10000: 0x240,
            0x10003: 0x240,
            0x10001: 0x140,
            0x10004: 0x140,
            0x10002: 0x80,
            0x10005: 0x80,
            # HMAC-SHA1-160: 4-byte type + 0x14 signature + 0x28 padding.
            0x10006: 0x40,
        }
        try:
            data_offset = data_offsets[signature_type]
        except KeyError as exc:
            raise FormatError(f"unknown ticket signature type 0x{signature_type:x}: {name}") from exc
        checked_range(data_offset, 0x170, len(raw), label=f"ticket {name}")
        title_key_type = raw[data_offset + 0x141]
        if title_key_type not in (0, 1):
            raise FormatError(f"ticket {name}: invalid title key type {title_key_type}")
        encrypted_title_key = raw[data_offset + 0x40 : data_offset + 0x50]
        rights_id = raw[data_offset + 0x160 : data_offset + 0x170]
        return rights_id, encrypted_title_key, title_key_type

    def _load_tickets(self, view: memoryview, tickets: list[ContainerEntry]) -> None:
        for ticket in tickets:
            self._check_cancelled()
            raw = bytes(view[ticket.absolute_offset : ticket.absolute_offset + ticket.size])
            rights_id, encrypted_title_key, title_key_type = self._ticket_title_key(raw, ticket.name)
            if title_key_type == 0:
                self.keys.add_encrypted_title_key(rights_id, encrypted_title_key)
                self._log(f"loaded ticket: {ticket.name} (Rights ID {rights_id.hex()})")
            else:
                # Personalized tickets contain an RSA-2048 title-key block,
                # not the 16-byte titlekek-encrypted key used by common
                # tickets. Treating its first 16 bytes as a common key yields
                # deterministic garbage and can hide a perfectly usable key
                # supplied through title.keys. Leave it untouched here: a
                # matching title.keys entry will be used, otherwise content
                # decryption reports the missing Rights ID explicitly.
                self._log(
                    f"skipped personalized ticket: {ticket.name} "
                    f"(Rights ID {rights_id.hex()}; use title.keys)"
                )

    def _advance_progress(self, count: int) -> None:
        self._done_work += count
        if self._total_work:
            percent = min(100, self._done_work * 100 // self._total_work)
            self._log(f"Progress: {percent}%")

    def _crypt_range(
        self,
        mapped: mmap.mmap,
        absolute_offset: int,
        size: int,
        crypt,
    ) -> None:
        checked_range(absolute_offset, size, len(mapped), label="region to decrypt")
        processed = 0
        while processed < size:
            self._check_cancelled()
            chunk_size = min(self.options.chunk_size, size - processed)
            chunk_offset = absolute_offset + processed
            encrypted = mapped[chunk_offset : chunk_offset + chunk_size]
            plain = crypt(encrypted, chunk_offset)
            if len(plain) != chunk_size:
                raise ConversionError("cryptographic primitive returned an invalid output size")
            mapped[chunk_offset : chunk_offset + chunk_size] = plain
            processed += chunk_size
            self._advance_progress(chunk_size)

    @staticmethod
    def _generation_int(generation: bytes) -> int:
        if len(generation) != 4:
            raise FormatError("invalid NCA generation")
        return int.from_bytes(generation, "little")

    def _diag_patch_layout(
        self,
        phase: str,
        ref: _NcaRef,
        header: NcaHeader,
        sections: Sequence[FsHeader],
        *,
        sparse_raw_fs_indices: frozenset[int] = frozenset(),
    ) -> None:
        """Emit diagnostic-only geometry for BKTR/indirect sections."""
        for index, (entry, section) in enumerate(zip(header.fs_entries, sections)):
            if entry.end_sector == entry.start_sector or not section.patch.has_indirect:
                continue
            patch = section.patch
            sparse = section.sparse
            meta = section.metadata_hash_data_info
            self._log(
                f"[P1-DIAG][CONVERTER][{phase}] "
                f"nca='{ref.name}' magic={header.magic.decode('ascii', errors='replace')} "
                f"program_id={header.program_id:016X} content_size=0x{header.content_size:X} "
                f"fs={index} section_offset=0x{entry.offset:X} section_size=0x{entry.size:X} "
                f"encryption_type={section.encryption_type} hash_type={section.hash_type} "
                f"hash_region_size=0x{section.hash_region_size:X} "
                f"indirect_offset=0x{patch.indirect_offset:X} "
                f"indirect_size=0x{patch.indirect_size:X} "
                f"indirect_end=0x{patch.indirect_offset + patch.indirect_size:X} "
                f"aes_ctr_ex_offset=0x{patch.aes_ctr_ex_offset:X} "
                f"aes_ctr_ex_size=0x{patch.aes_ctr_ex_size:X} "
                f"aes_ctr_ex_end=0x{patch.aes_ctr_ex_offset + patch.aes_ctr_ex_size:X} "
                f"sparse_exists={int(sparse.exists)} sparse_flattened={int(index in sparse_raw_fs_indices)} "
                f"sparse_physical_offset=0x{sparse.physical_offset:X} "
                f"sparse_physical_size=0x{sparse.physical_size:X} "
                f"metadata_hash_exists={int(meta.exists)} metadata_hash_offset=0x{meta.offset:X} "
                f"metadata_hash_size=0x{meta.size:X}"
            )

    @staticmethod
    def _validate_patch(fs: FsHeader, section_size: int, *, name: str) -> None:
        patch = fs.patch
        for label, offset, size in (
            ("indirect", patch.indirect_offset, patch.indirect_size),
            ("aes-ctr-ex", patch.aes_ctr_ex_offset, patch.aes_ctr_ex_size),
        ):
            if size:
                checked_range(offset, size, section_size, label=f"{label} patch for {name}")
        if patch.has_ctr_ex and not patch.indirect_size:
            raise FormatError(f"NCA {name}: AES-CTR-EX table requires an indirect table")
        if patch.has_ctr_ex and patch.indirect_offset + patch.indirect_size > patch.aes_ctr_ex_offset:
            raise FormatError(f"NCA {name}: overlapping patch tables")

        meta = fs.metadata_hash_data_info
        if meta.exists:
            checked_range(meta.offset, meta.size, section_size, label=f"metadata hash for {name}")
            if meta.offset % 0x10:
                raise FormatError(f"NCA {name}: metadata hash offset is not aligned for AES")
            # NcaMetaDataHashData is an s64 layer-info offset followed by the
            # 0xE0-byte IntegrityMetaInfo structure. NxEmu/Atmosphere reject any
            # other size, so fail during conversion instead of emitting a DNCA
            # that will only fail when mounted.
            if meta.size != 0xE8:
                raise FormatError(f"NCA {name}: invalid metadata hash size: 0x{meta.size:x}")
            if patch.has_indirect:
                if fs.metadata_hash_type != 1:
                    raise FormatError(f"NCA {name}: invalid patch metadata hash type")
                # Newer BKTR NCAs may carry an indirect table + metadata-hash
                # layer while aes_ctr_ex_size is zero.  The aes_ctr_ex_offset
                # still acts as the boundary after the indirect metadata, so
                # validate the same ordering/alignment constraints without
                # requiring a physical AES-CTR-EX table to exist.
                if patch.indirect_offset % 0x10 or patch.aes_ctr_ex_offset % 0x10:
                    raise FormatError(f"NCA {name}: patch table offset is not aligned for AES")
                if patch.indirect_offset + patch.indirect_size > patch.aes_ctr_ex_offset:
                    raise FormatError(f"NCA {name}: indirect table exceeds the AES-CTR-EX boundary")
                if patch.aes_ctr_ex_size % 0x200:
                    raise FormatError(f"NCA {name}: AES-CTR-EX size is not aligned to 0x200")
                if patch.aes_ctr_ex_offset + patch.aes_ctr_ex_size > meta.offset:
                    raise FormatError(f"NCA {name}: metadata hash overlaps the AES-CTR-EX table")

    @staticmethod
    def _validate_decrypted_patch_metadata(
        mapped: mmap.mmap,
        physical_base: int,
        section: FsHeader,
        *,
        name: str,
    ) -> None:
        """Validate a decrypted patch MetaDataHashData record when present."""
        meta = section.metadata_hash_data_info
        if not (meta.exists and section.patch.has_indirect):
            return
        meta_abs = physical_base + meta.offset
        meta_plain = bytes(mapped[meta_abs : meta_abs + meta.size])
        if hashlib.sha256(meta_plain).digest() != meta.hash:
            raise FormatError(f"NCA {name}: invalid patch metadata hash after decryption")
        if meta_plain[8:12] != b"IVFC":
            raise FormatError(f"NCA {name}: patch metadata is missing IVFC magic after decryption")
        max_layers = int.from_bytes(meta_plain[0x14:0x18], "little")
        # Modern BKTR metadata legitimately uses max_layers == 3.  Keep the
        # full range accepted by Nintendo/Atmosphere instead of assuming the
        # older, deeper hierarchy.
        if not 2 <= max_layers <= 7:
            raise FormatError(
                f"NCA {name}: invalid metadata integrity layer count: {max_layers}"
            )

    def _parse_bktr_regions(
        self,
        table: bytes,
        table_header: bytes,
        data_size: int,
        *,
        name: str,
    ) -> list[tuple[int, int, bool]]:
        """Read AES-CTR-EX BucketTree entries.

        BucketTree can contain an optional L2 index layer. Conversion walks the
        entry sets sequentially, while :mod:`nxconvert.storage` validates the
        complete Nintendo BucketTree layout instead of assuming all sets are
        referenced directly by L1.
        """
        def parse_entry(reader: BinaryReader, pos: int) -> tuple[int, int, bool]:
            offset = reader.i64le(pos, label=f"BKTR entry offset {name}")
            encryption = reader.u8(pos + 8, label=f"BKTR encryption state {name}")
            if encryption not in (0, 1):
                raise FormatError(f"NCA {name}: invalid BKTR encryption state")
            if any(reader.u8(pos + off, label="reserved BKTR entry field") != 0 for off in (9, 10, 11)):
                raise FormatError(f"NCA {name}: nonzero reserved BKTR field")
            generation = reader.i32le(pos + 0xC, label=f"BKTR entry generation {name}")
            if generation < 0:
                raise FormatError(f"NCA {name}: negative BKTR generation")
            return offset, generation, encryption == 0

        result = parse_bucket_entry_sets(
            table,
            table_header,
            entry_size=0x10,
            parse_entry=parse_entry,
            get_virtual_offset=lambda item: item[0],
            virtual_limit=data_size,
            label=f"NCA {name}/AES-CTR-EX",
        )
        if not result or result[0][0] != 0:
            raise FormatError(f"NCA {name}: BKTR AES-CTR-EX does not start at zero")
        return result

    def _decrypt_ctr_ex(
        self,
        mapped: mmap.mmap,
        nca_offset: int,
        header: NcaHeader,
        section: FsHeader,
        fs_index: int,
        key: bytes,
        name: str,
    ) -> None:
        entry = header.fs_entries[fs_index]
        section_offset = entry.offset
        section_size = entry.size
        patch = section.patch
        generation = self._generation_int(section.generation)
        secure = section.secure_value
        physical_base = nca_offset + section_offset

        def crypt_region(size: int, physical: int, counter_offset: int, region_generation: int) -> None:
            self._crypt_range(
                mapped,
                physical,
                size,
                lambda block, absolute: aes_ctr_ex_crypt(
                    block,
                    key,
                    offset=counter_offset + (absolute - physical),
                    generation=region_generation,
                    secure_value=secure,
                ),
            )

        if not patch.has_ctr_ex:
            # Newer BKTR metadata-only sections can legitimately have an
            # indirect table and MetaDataHashDataInfo but no AES-CTR-EX table
            # (aes_ctr_ex_size == 0).  In that form the section is one base-CTR
            # stream, which this branch already knows how to decrypt.
            # Type 6 (AesCtrExSkipLayerHash) deliberately leaves the hash layers
            # in plaintext, just like type 5 does for normal CTR.
            data_start = section.hash_region_size if section.encryption_type == 6 else 0
            if data_start > section_size:
                raise FormatError(f"NCA {name}: CTR-EX hash region is outside the section")
            crypt_region(
                section_size - data_start,
                physical_base + data_start,
                section_offset + data_start,
                generation,
            )
            self._validate_decrypted_patch_metadata(
                mapped, physical_base, section, name=name
            )
            return

        # Patch metadata uses the section's normal/base CTR stream. On modern
        # NCAs with MetaDataHashDataInfo, Nintendo/Atmosphere decrypt one
        # continuous range starting at indirect_offset and extending through
        # the aligned metadata-hash record. Decrypting only the two BKTR tables
        # leaves the embedded IntegrityMetaInfo encrypted and later produces
        # errors such as InvalidNcaHierarchicalIntegrityVerificationLayerCount.
        meta = section.metadata_hash_data_info
        metadata_start: Optional[int] = None
        metadata_end: Optional[int] = None
        if meta.exists and patch.has_indirect:
            metadata_start = patch.indirect_offset
            metadata_end = (meta.offset + meta.size + 0xF) & ~0xF
            checked_range(metadata_start, metadata_end - metadata_start, section_size,
                          label=f"patch metadata for {name}")
            metadata_abs = physical_base + metadata_start
            crypt_region(
                metadata_end - metadata_start,
                metadata_abs,
                section_offset + metadata_start,
                generation,
            )
            table_abs = physical_base + patch.aes_ctr_ex_offset
            table_plain = bytes(mapped[table_abs : table_abs + patch.aes_ctr_ex_size])

            # The metadata-hash descriptor protects the decrypted
            # NcaMetaDataHashData itself. Verify it here so wrong keys/counters
            # are rejected by the converter instead of surfacing later as an
            # unrelated IVFC/BucketTree error in NxEmu.
            self._validate_decrypted_patch_metadata(
                mapped, physical_base, section, name=name
            )
        else:
            # Older patch layouts have no metadata-hash layer. Decrypt the two
            # BKTR metadata tables individually with the same base CTR stream.
            table_abs = physical_base + patch.aes_ctr_ex_offset
            table_raw = mapped[table_abs : table_abs + patch.aes_ctr_ex_size]
            table_plain = aes_ctr_ex_crypt(
                table_raw,
                key,
                offset=section_offset + patch.aes_ctr_ex_offset,
                generation=generation,
                secure_value=secure,
            )
            mapped[table_abs : table_abs + patch.aes_ctr_ex_size] = table_plain

            if patch.has_indirect:
                indirect_abs = physical_base + patch.indirect_offset
                indirect_raw = mapped[indirect_abs : indirect_abs + patch.indirect_size]
                indirect_plain = aes_ctr_ex_crypt(
                    indirect_raw,
                    key,
                    offset=section_offset + patch.indirect_offset,
                    generation=generation,
                    secure_value=secure,
                )
                mapped[indirect_abs : indirect_abs + patch.indirect_size] = indirect_plain

        regions = self._parse_bktr_regions(
            table_plain,
            patch.aes_ctr_ex_header,
            patch.aes_ctr_ex_offset,
            name=name,
        )
        # The indirect BKTR table is stored inside the range described by the
        # AES-CTR-EX table.  It has already been decrypted above with the base
        # generation, so it must not be decrypted a second time when walking
        # the data regions.  A second CTR pass would restore the ciphertext
        # and NxEmu would reject the table with InvalidBucketTreeNodeIndex.
        # Exclude metadata already decrypted with the base CTR stream from
        # the per-entry CTR-EX pass. For old layouts this is only the indirect
        # table; for metadata-hash layouts it is the complete continuous range.
        if metadata_start is not None and metadata_end is not None:
            indirect_start = metadata_start
            indirect_end = metadata_end
        else:
            indirect_start = patch.indirect_offset if patch.has_indirect else None
            indirect_end = (
                patch.indirect_offset + patch.indirect_size
                if patch.has_indirect
                else None
            )
        for index, (region_start, region_generation, encrypted) in enumerate(regions):
            region_end = regions[index + 1][0] if index + 1 < len(regions) else patch.aes_ctr_ex_offset
            if region_end <= region_start:
                raise FormatError(f"NCA {name}: empty or inverted CTR-EX region")
            if not encrypted:
                continue
            ranges = [(region_start, region_end)]
            if indirect_start is not None and indirect_end is not None:
                # Keep the already-decrypted indirect table out of this pass;
                # decrypt the data before and after it independently.
                ranges = []
                if region_start < indirect_start:
                    ranges.append((region_start, min(region_end, indirect_start)))
                if region_end > indirect_end:
                    ranges.append((max(region_start, indirect_end), region_end))
            for data_start, data_end in ranges:
                if section.encryption_type == 6:
                    data_start = max(data_start, section.hash_region_size)
                if data_end <= data_start:
                    continue
                physical = physical_base + data_start
                crypt_region(
                    data_end - data_start,
                    physical,
                    section_offset + data_start,
                    region_generation,
                )

    def _validate_decrypted_fs(self, mapped: mmap.mmap, start: int, size: int, section: FsHeader, name: str) -> None:
        # Compression and indirect patch layers are interpreted *after* raw
        # section decryption by NxEmu. Looking for PFS0/HFS0 before those
        # layers would reject perfectly valid NCAs.
        if (
            section.fs_type != 1
            or size <= section.hash_region_size
            or section.compression.exists
            or section.patch.has_indirect
        ):
            return
        data_start = start + section.hash_region_size
        data_size = size - section.hash_region_size
        magic = mapped[data_start : data_start + 4]
        if magic == b"PFS0":
            parse_pfs0(mapped, data_start, declared_size=data_size)
        elif magic == b"HFS0":
            parse_hfs0(mapped, data_start, declared_size=data_size)
        else:
            raise FormatError(f"NCA {name}: filesystem partition is missing PFS0 or HFS0 magic after decryption")

    @staticmethod
    def _verify_fs_header_hashes(plain_header: bytes, header: NcaHeader, *, name: str) -> None:
        for index, entry in enumerate(header.fs_entries):
            if entry.end_sector == entry.start_sector:
                continue
            expected = header.fs_header_hashes[index]
            # Synthetic/legacy DNCA files produced by early nxConverter builds
            # used zero here. Accept zero, but verify every real NCA hash.
            if not any(expected):
                continue
            start = 0x400 + index * NCA_FS_HEADER_SIZE
            actual = hashlib.sha256(plain_header[start : start + NCA_FS_HEADER_SIZE]).digest()
            if actual != expected:
                raise FormatError(f"NCA {name}: invalid filesystem header {index} hash")

    @staticmethod
    def _finalize_dnca_header(header_data: bytearray, header: NcaHeader) -> None:
        header_data[0x200:0x204] = b"DNCA"
        for index, entry in enumerate(header.fs_entries):
            digest_offset = 0x280 + index * 0x20
            if entry.end_sector == entry.start_sector:
                header_data[digest_offset : digest_offset + 0x20] = bytes(0x20)
                continue
            fs_start = 0x400 + index * NCA_FS_HEADER_SIZE
            digest = hashlib.sha256(
                header_data[fs_start : fs_start + NCA_FS_HEADER_SIZE]
            ).digest()
            header_data[digest_offset : digest_offset + 0x20] = digest

    def _decrypt_nca_header(self, raw_header: bytes) -> bytes:
        if len(raw_header) != NCA_HEADER_SIZE:
            raise FormatError("truncated NCA header")
        raw_magic = raw_header[0x200:0x204]
        if raw_magic in (b"NCA2", b"NCA3", b"DNCA"):
            return raw_header

        header_key = self.keys.require("header_key", size=32)
        # NCA3 encrypts the whole 0xC00 header as one six-sector XTS
        # sequence. NCA2 is different: after decrypting the fixed 0x400
        # header, every 0x200 FS header restarts with XTS sector/tweak 0.
        # Decrypt once as NCA3 to discover the magic, then redo the FS
        # headers with the NCA2 rule when needed.
        plain_header = aes_xts_decrypt(raw_header, header_key, base_sector=0)
        if plain_header[0x200:0x204] == b"NCA2":
            fixed = aes_xts_decrypt(raw_header[:0x400], header_key, base_sector=0)
            rebuilt = bytearray(fixed)
            for fs_index in range(4):
                fs_start = 0x400 + fs_index * NCA_FS_HEADER_SIZE
                fs_end = fs_start + NCA_FS_HEADER_SIZE
                rebuilt.extend(
                    aes_xts_decrypt(raw_header[fs_start:fs_end], header_key, base_sector=0)
                )
            plain_header = bytes(rebuilt)
        return plain_header

    def _decrypt_nca_from_plain_header(
        self,
        mapped: mmap.mmap,
        ref: _NcaRef,
        plain_header: bytes,
        *,
        sparse_raw_fs_indices: frozenset[int] = frozenset(),
    ) -> None:
        header, sections = parse_nca_header(plain_header)
        if header.magic not in (b"NCA2", b"NCA3", b"DNCA"):
            raise FormatError(f"NCA {ref.name}: invalid magic after decryption")
        self._verify_fs_header_hashes(plain_header, header, name=ref.name)
        validate_nca_extents(header, ref.size, sections)
        for index, entry in enumerate(header.fs_entries):
            if entry.end_sector == entry.start_sector:
                continue
            section = sections[index]
            if section.hash_type in (0, 4):
                raise FormatError(f"NCA {ref.name}/FS{index}: unresolved Auto HashType")
            if section.encryption_type == 0:
                raise FormatError(f"NCA {ref.name}/FS{index}: unresolved Auto EncryptionType")
            self._validate_patch(section, entry.size, name=f"{ref.name}/FS{index}")

        self._diag_patch_layout(
            "DECRYPT-INPUT", ref, header, sections,
            sparse_raw_fs_indices=sparse_raw_fs_indices,
        )

        if any(
            section.sparse.exists
            for section, entry in zip(sections, header.fs_entries)
            if entry.end_sector != entry.start_sector
        ):
            raise FormatError(
                f"NCA {ref.name}: SparseInfo must be flattened before decryption"
            )

        already_decrypted = header.magic == b"DNCA"
        header_mut = bytearray(plain_header)
        if already_decrypted:
            if any(
                section.encryption_type != 1
                for section, entry in zip(sections, header.fs_entries)
                if entry.end_sector != entry.start_sector
            ):
                raise FormatError(f"NCA {ref.name}: DNCA still contains an encrypted section")
            self._finalize_dnca_header(header_mut, header)
            mapped[ref.offset : ref.offset + NCA_HEADER_SIZE] = header_mut
            final_header, final_sections = parse_nca_header(bytes(header_mut))
            self._diag_patch_layout(
                "DNCA-WRITTEN", ref, final_header, final_sections,
                sparse_raw_fs_indices=sparse_raw_fs_indices,
            )
            self._log(f"NCA already decrypted: {ref.name}")
            return

        self._log(f"Decrypting NCA: {ref.name}")
        for index, (entry, section) in enumerate(zip(header.fs_entries, sections)):
            self._check_cancelled()
            if entry.end_sector == entry.start_sector:
                continue
            section_abs = ref.offset + entry.offset
            section_size = entry.size
            if section.encryption_type == 1:
                continue
            key = self.keys.content_key(header, section)
            if section.encryption_type == 2:
                data_start = 0
                data_size = section_size
                if data_start % SECTOR_SIZE or data_size % SECTOR_SIZE:
                    raise FormatError(f"NCA {ref.name}: misaligned AES-XTS region")
                data_abs = section_abs + data_start
                base_sector = (entry.offset + data_start) // SECTOR_SIZE
                self._crypt_range(
                    mapped,
                    data_abs,
                    data_size,
                    lambda block, absolute: aes_xts_decrypt(
                        block,
                        key,
                        base_sector=base_sector + (absolute - data_abs) // SECTOR_SIZE,
                    ),
                )
            elif section.encryption_type in (3, 5):
                data_start = 0 if section.encryption_type == 3 else section.hash_region_size
                if data_start > section_size:
                    raise FormatError(f"NCA {ref.name}: FS {index}: hash region is outside the section")
                if data_start % 0x10:
                    raise FormatError(f"NCA {ref.name}: FS {index} data offset is not aligned for AES")
                data_abs = section_abs + data_start
                data_size = section_size - data_start
                self._crypt_range(
                    mapped,
                    data_abs,
                    data_size,
                    lambda block, absolute: aes_ctr_decrypt(
                        block,
                        key,
                        offset=entry.offset + data_start + (absolute - data_abs),
                        generation=section.generation,
                        secure_value=section.secure_value,
                    ),
                )
            elif section.encryption_type in (4, 6):
                self._decrypt_ctr_ex(
                    mapped, ref.offset, header, section, index, key, ref.name
                )
            else:
                raise FormatError(
                    f"NCA {ref.name}: unknown filesystem encryption type {section.encryption_type}"
                )

            # Normalize only after the section completed successfully.
            fs_header_offset = 0x400 + index * NCA_FS_HEADER_SIZE
            header_mut[fs_header_offset + 4] = 1
            # Official fssystem returns sparse sections as raw storage after
            # SparseStorage + filesystem crypto and deliberately does not apply
            # the integrity/filesystem layer at this point. Sparse ZeroStorage
            # ranges are therefore zero *before* crypto and can decrypt to
            # keystream-looking bytes. Requiring a PFS0/RomFS magic from such
            # a raw sparse section is a false positive (notably Shinobi FS0).
            if index not in sparse_raw_fs_indices:
                self._validate_decrypted_fs(
                    mapped, section_abs, section_size, section, ref.name
                )

        # Keep key-generation fields unchanged. 0x206 is KeyGenerationOld, not
        # a "decrypted" flag. Recompute the FsHeader hashes after modifying
        # EncryptionType and publish the plaintext DNCA header last.
        normalized_header, _ = parse_nca_header(bytes(header_mut))
        self._finalize_dnca_header(header_mut, normalized_header)
        mapped[ref.offset : ref.offset + NCA_HEADER_SIZE] = header_mut
        final_header, final_sections = parse_nca_header(bytes(header_mut))
        self._diag_patch_layout(
            "DNCA-WRITTEN", ref, final_header, final_sections,
            sparse_raw_fs_indices=sparse_raw_fs_indices,
        )

    def _decrypt_nca(self, mapped: mmap.mmap, ref: _NcaRef) -> None:
        if ref.size < NCA_HEADER_SIZE:
            raise FormatError(f"NCA {ref.name} is too small")
        checked_range(ref.offset, ref.size, len(mapped), label=f"NCA {ref.name}")
        raw_header = mapped[ref.offset : ref.offset + NCA_HEADER_SIZE]
        plain_header = self._decrypt_nca_header(bytes(raw_header))
        self._decrypt_nca_from_plain_header(mapped, ref, plain_header)

    @staticmethod
    def _nca_dense_size(header: NcaHeader) -> int:
        end = NCA_HEADER_SIZE
        for entry in header.fs_entries:
            if entry.end_sector != entry.start_sector:
                end = max(end, entry.offset + entry.size)
        return end

    @staticmethod
    def _copy_bytes(source, source_offset: int, target, target_offset: int, size: int,
                    *, chunk_size: int = CHUNK_SIZE) -> None:
        checked_range(source_offset, size, len(source), label="copy source")
        processed = 0
        while processed < size:
            count = min(chunk_size, size - processed)
            target[target_offset + processed : target_offset + processed + count] = (
                source[source_offset + processed : source_offset + processed + count]
            )
            processed += count

    def _flatten_sparse_nca_to_file(self, source, ref: _NcaRef, output_path: Path,
                                    plain_header: bytes) -> int:
        """Materialize a raw sparse NCA into its dense *encrypted* virtual view.

        Nintendo applies SparseStorage before filesystem crypto.  Consequently
        sparse holes are zero ciphertext, not zero plaintext.  We therefore
        reconstruct the complete virtual ciphertext first and only then run the
        ordinary NCA decryptor.  This is valid for CTR, XTS and CTR-EX alike.
        """
        header, sections = parse_nca_header(plain_header)
        if header.magic == b"DNCA":
            raise FormatError(
                f"NCA {ref.name}: ambiguous legacy sparse DNCA; convert again from the original NCA"
            )
        validate_nca_extents(header, ref.size, sections)
        self._diag_patch_layout("SPARSE-SOURCE", ref, header, sections)
        dense_size = self._nca_dense_size(header)
        if dense_size < NCA_HEADER_SIZE:
            raise FormatError(f"NCA {ref.name}: invalid logical size")

        # Prepare the dense file as a sparse host file. Holes read as zero,
        # exactly matching SparseStorage's zero backing before crypto.
        with output_path.open("w+b") as stream:
            stream.truncate(dense_size)
            stream.flush()
            dense = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_WRITE)
            try:
                header_mut = bytearray(plain_header)
                struct.pack_into("<Q", header_mut, 0x208, dense_size)

                for index, (entry, section) in enumerate(zip(header.fs_entries, sections)):
                    if entry.end_sector == entry.start_sector:
                        continue
                    if not section.sparse.exists:
                        self._copy_bytes(
                            source,
                            ref.offset + entry.offset,
                            dense,
                            entry.offset,
                            entry.size,
                            chunk_size=self.options.chunk_size,
                        )
                        continue

                    sparse = section.sparse
                    label = f"NCA {ref.name}/FS{index}/Sparse"
                    # Clear SparseInfo in the reconstructed header. All other
                    # layers (patch/compression/integrity) remain in virtual
                    # coordinates and are intentionally preserved.
                    fs_header_offset = 0x400 + index * NCA_FS_HEADER_SIZE
                    header_mut[fs_header_offset + 0x148 : fs_header_offset + 0x178] = bytes(0x30)

                    if not sparse.bucket.size:
                        # Empty BucketTree means the entire sparse virtual
                        # storage is ZeroStorage. Validate the embedded header
                        # instead of accepting arbitrary generation!=0 data.
                        sparse_header = parse_bucket_tree_header(
                            sparse.bucket.header, label=label
                        )
                        if sparse_header.entry_count != 0:
                            raise FormatError(
                                f"{label}: table is missing for {sparse_header.entry_count} entries"
                            )
                        continue

                    table_nca_offset = sparse.physical_offset + sparse.bucket.offset
                    checked_range(
                        table_nca_offset,
                        sparse.bucket.size,
                        ref.size,
                        label=f"table {label}",
                    )
                    table_raw = bytes(
                        source[
                            ref.offset + table_nca_offset :
                            ref.offset + table_nca_offset + sparse.bucket.size
                        ]
                    )
                    table_plain = aes_ctr_ex_crypt(
                        table_raw,
                        self.keys.sparse_metadata_key(header),
                        offset=table_nca_offset,
                        generation=sparse.generation << 16,
                        secure_value=section.secure_value,
                    )
                    entries = parse_sparse_entries(
                        table_plain,
                        sparse.bucket.header,
                        virtual_size=entry.size,
                        physical_size=sparse.physical_size,
                        label=label,
                    )
                    # The physical data storage ends where the BucketTree
                    # metadata begins. A mapping into the table would alias
                    # metadata and data and cannot be a valid SparseStorage.
                    data_limit = sparse.bucket.offset
                    for map_index, sparse_entry in enumerate(entries):
                        virtual_end = (
                            entries[map_index + 1].virtual_offset
                            if map_index + 1 < len(entries)
                            else entry.size
                        )
                        span = virtual_end - sparse_entry.virtual_offset
                        if sparse_entry.storage_index == 1:
                            continue
                        if sparse_entry.physical_offset + span > data_limit:
                            raise FormatError(
                                f"{label}: physical extent overlaps the BucketTree table"
                            )
                        physical_nca_offset = sparse.physical_offset + sparse_entry.physical_offset
                        checked_range(
                            physical_nca_offset,
                            span,
                            ref.size,
                            label=f"physical extent {label}",
                        )
                        self._copy_bytes(
                            source,
                            ref.offset + physical_nca_offset,
                            dense,
                            entry.offset + sparse_entry.virtual_offset,
                            span,
                            chunk_size=self.options.chunk_size,
                        )

                # The header is plaintext at this point; refresh hashes so the
                # normal decryptor can validate the reconstructed header.
                reconstructed_header, _ = parse_nca_header(bytes(header_mut))
                for fs_index, fs_entry in enumerate(reconstructed_header.fs_entries):
                    hash_pos = 0x280 + fs_index * 0x20
                    if fs_entry.end_sector == fs_entry.start_sector:
                        header_mut[hash_pos : hash_pos + 0x20] = bytes(0x20)
                    else:
                        fs_start = 0x400 + fs_index * NCA_FS_HEADER_SIZE
                        header_mut[hash_pos : hash_pos + 0x20] = hashlib.sha256(
                            header_mut[fs_start : fs_start + NCA_FS_HEADER_SIZE]
                        ).digest()
                dense[:NCA_HEADER_SIZE] = header_mut
                flush_mapped_file(dense)

                self._decrypt_nca_from_plain_header(
                    dense,
                    _NcaRef(ref.name, 0, dense_size),
                    bytes(header_mut),
                    sparse_raw_fs_indices=frozenset(
                        index
                        for index, (entry, section) in enumerate(
                            zip(header.fs_entries, sections)
                        )
                        if entry.end_sector != entry.start_sector and section.sparse.exists
                    ),
                )

                # Sparse-only metadata hash records are no longer a live layer
                # once SparseInfo has been flattened. Validate their plaintext
                # record, then remove the dangling descriptor from the DNCA.
                final_header = bytearray(dense[:NCA_HEADER_SIZE])
                changed = False
                for fs_index, (entry, original_section) in enumerate(
                    zip(header.fs_entries, sections)
                ):
                    if not original_section.sparse.exists:
                        continue
                    meta = original_section.metadata_hash_data_info
                    if meta.exists and not original_section.patch.has_indirect:
                        meta_abs = entry.offset + meta.offset
                        checked_range(meta_abs, meta.size, dense_size,
                                      label=f"sparse metadata {ref.name}/FS{fs_index}")
                        meta_plain = bytes(dense[meta_abs : meta_abs + meta.size])
                        if hashlib.sha256(meta_plain).digest() != meta.hash:
                            raise FormatError(
                                f"NCA {ref.name}/FS{fs_index}: invalid sparse metadata hash"
                            )
                        if meta.size >= 12 and meta_plain[8:12] != b"IVFC":
                            raise FormatError(
                                f"NCA {ref.name}/FS{fs_index}: sparse metadata is missing IVFC magic"
                            )
                        fs_start = 0x400 + fs_index * NCA_FS_HEADER_SIZE
                        final_header[fs_start + 5] = 0
                        final_header[fs_start + 0x1A0 : fs_start + 0x1D0] = bytes(0x30)
                        changed = True
                if changed:
                    normalized, _ = parse_nca_header(bytes(final_header))
                    self._finalize_dnca_header(final_header, normalized)
                    dense[:NCA_HEADER_SIZE] = final_header
                    flush_mapped_file(dense)
                final_sparse_header, final_sparse_sections = parse_nca_header(
                    bytes(dense[:NCA_HEADER_SIZE])
                )
                self._diag_patch_layout(
                    "SPARSE-FINAL",
                    _NcaRef(ref.name, 0, dense_size),
                    final_sparse_header,
                    final_sparse_sections,
                )
            finally:
                dense.close()
        return dense_size

    def _convert_nca_to_file(self, source, ref: _NcaRef, output_path: Path) -> int:
        checked_range(ref.offset, ref.size, len(source), label=f"NCA {ref.name}")
        if ref.size < NCA_HEADER_SIZE:
            raise FormatError(f"NCA {ref.name} is too small")
        raw_header = bytes(source[ref.offset : ref.offset + NCA_HEADER_SIZE])
        plain_header = self._decrypt_nca_header(raw_header)
        header, sections = parse_nca_header(plain_header)
        has_sparse = any(
            section.sparse.exists
            for section, entry in zip(sections, header.fs_entries)
            if entry.end_sector != entry.start_sector
        )
        if has_sparse:
            return self._flatten_sparse_nca_to_file(source, ref, output_path, plain_header)

        with output_path.open("w+b") as stream:
            stream.truncate(ref.size)
            stream.flush()
            target = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_WRITE)
            try:
                self._copy_bytes(
                    source, ref.offset, target, 0, ref.size,
                    chunk_size=self.options.chunk_size,
                )
                self._decrypt_nca_from_plain_header(
                    target, _NcaRef(ref.name, 0, ref.size), plain_header
                )
                flush_mapped_file(target)
            finally:
                target.close()
        return ref.size

    def convert_nca_file(self, source_path: Path, output_path: Path) -> Path:
        """Convert one standalone NCA, expanding sparse storage when required."""
        source_path = source_path.resolve()
        output_path = output_path.resolve()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with source_path.open("rb") as stream, mmap.mmap(
            stream.fileno(), 0, access=mmap.ACCESS_READ
        ) as mapped:
            self._convert_nca_to_file(
                mapped, _NcaRef(source_path.name, 0, len(mapped)), output_path
            )
        return output_path

    @staticmethod
    def _container_string_blob(source, container: Container, entry_size: int) -> bytes:
        start = container.base_offset + 0x10 + len(container.entries) * entry_size
        end = container.data_offset
        return bytes(source[start:end])

    def _build_container_file(
        self,
        source,
        container: Container,
        output_path: Path,
        *,
        hfs0: bool,
        temp_dir: Path,
        depth: int = 0,
    ) -> int:
        """Rebuild PFS0/HFS0 recursively, expanding NCA payloads as needed."""
        if depth > MAX_CONTAINER_DEPTH:
            raise FormatError("container nesting is too deep to rebuild")
        entry_size = 0x40 if hfs0 else 0x18
        string_blob = self._container_string_blob(source, container, entry_size)
        payloads: list[tuple[ContainerEntry, Path | None, int, int]] = []
        # tuple: original entry, temporary rebuilt payload or None, source offset, size
        for number, entry in enumerate(container.entries):
            self._check_cancelled()
            if is_macos_metadata_name(entry.name):
                self._log(f"skipped macOS metadata: {entry.name}")
                continue
            lower = entry.name.casefold()
            payload_temp: Path | None = None
            payload_size = entry.size
            magic = bytes(source[entry.absolute_offset : entry.absolute_offset + 4])
            if lower.endswith(".nca"):
                payload_temp = temp_dir / f"payload-{id(container):x}-{number}.dnca"
                payload_size = self._convert_nca_to_file(
                    source,
                    _NcaRef(entry.name, entry.absolute_offset, entry.size),
                    payload_temp,
                )
            elif hfs0 and magic == b"HFS0":
                child = parse_hfs0(source, entry.absolute_offset, declared_size=entry.size)
                payload_temp = temp_dir / f"payload-{id(container):x}-{number}.hfs0"
                payload_size = self._build_container_file(
                    source, child, payload_temp, hfs0=True, temp_dir=temp_dir,
                    depth=depth + 1,
                )
            elif (not hfs0) and magic == b"PFS0" and (
                lower.endswith(".nsp") or lower.endswith(".pfs0")
            ):
                child = parse_pfs0(source, entry.absolute_offset, declared_size=entry.size)
                payload_temp = temp_dir / f"payload-{id(container):x}-{number}.pfs0"
                payload_size = self._build_container_file(
                    source, child, payload_temp, hfs0=False, temp_dir=temp_dir,
                    depth=depth + 1,
                )
            payloads.append((entry, payload_temp, entry.absolute_offset, payload_size))

        header_size = 0x10 + len(container.entries) * entry_size + len(string_blob)
        offsets: list[int] = []
        cursor = 0
        original_previous_end = 0
        for entry, _temp, _source_offset, payload_size in payloads:
            # Preserve the padding that existed between adjacent payloads. This
            # keeps HFS0/PFS0 layout conventions intact while still allowing a
            # preceding NCA to grow. Malformed/out-of-order tables fall back to
            # zero additional gap; overlap was rejected by the parser already.
            gap = max(0, entry.relative_offset - original_previous_end)
            cursor += gap
            offsets.append(cursor)
            cursor += payload_size
            original_previous_end = max(original_previous_end, entry.relative_offset + entry.size)

        data_capacity = container.declared_size - (container.data_offset - container.base_offset)
        original_data_end = max(
            (entry.relative_offset + entry.size for entry in container.entries),
            default=0,
        )
        if original_data_end > data_capacity:
            raise FormatError("container entries extend beyond the declared data")
        trailing_size = data_capacity - original_data_end

        header = bytearray(header_size)
        header[:4] = b"HFS0" if hfs0 else b"PFS0"
        struct.pack_into("<III", header, 4, len(payloads), len(string_blob), 0)
        strings_start = 0x10 + len(payloads) * entry_size
        header[strings_start:] = string_blob

        # First write payloads so HFS0 per-entry hashes can be computed from
        # the final data representation without keeping GiBs in RAM.
        with output_path.open("w+b") as out:
            out.truncate(header_size + cursor + trailing_size)
            for index, (entry, payload_temp, source_offset, payload_size) in enumerate(payloads):
                data_pos = header_size + offsets[index]
                out.seek(data_pos)
                if payload_temp is not None:
                    with payload_temp.open("rb") as payload_stream:
                        shutil.copyfileobj(payload_stream, out, length=self.options.chunk_size)
                else:
                    remaining = payload_size
                    pos = source_offset
                    while remaining:
                        count = min(self.options.chunk_size, remaining)
                        out.write(source[pos : pos + count])
                        pos += count
                        remaining -= count

                table_pos = 0x10 + index * entry_size
                struct.pack_into("<QQI", header, table_pos, offsets[index], payload_size, entry.name_offset)
                if hfs0:
                    hashed_size = min(entry.hashed_size, payload_size)
                    struct.pack_into("<I", header, table_pos + 0x14, hashed_size)
                    if hashed_size:
                        digest = hashlib.sha256()
                        out.flush()
                        out.seek(data_pos)
                        remaining = hashed_size
                        while remaining:
                            block = out.read(min(self.options.chunk_size, remaining))
                            if not block:
                                raise FormatError("rebuilt HFS0 was truncated while hashing")
                            digest.update(block)
                            remaining -= len(block)
                        header[table_pos + 0x20 : table_pos + 0x40] = digest.digest()
                    else:
                        header[table_pos + 0x20 : table_pos + 0x40] = bytes(0x20)
            if trailing_size:
                out.seek(header_size + cursor)
                trailing_source = container.data_offset + original_data_end
                remaining = trailing_size
                pos = trailing_source
                while remaining:
                    count = min(self.options.chunk_size, remaining)
                    out.write(source[pos : pos + count])
                    pos += count
                    remaining -= count
            out.seek(0)
            out.write(header)
            out.flush()
        return header_size + cursor + trailing_size

    def _rebuild_sparse_container(self, input_path: Path, output_path: Path, kind: str) -> None:
        with input_path.open("rb") as stream, mmap.mmap(
            stream.fileno(), 0, access=mmap.ACCESS_READ
        ) as source_map:
            source = memoryview(source_map)
            try:
                if kind == "nsp":
                    tickets, _ = self._collect_nsp(source)
                else:
                    tickets, _ = self._collect_xci(source)
                self._load_tickets(source, tickets)
                with tempfile.TemporaryDirectory(prefix="nxconvert-rebuild-", dir=output_path.parent) as tmp:
                    temp_dir = Path(tmp)
                    if kind == "nsp":
                        root = parse_pfs0(source)
                        self._build_container_file(
                            source, root, output_path, hfs0=False, temp_dir=temp_dir
                        )
                    else:
                        reader = BinaryReader.from_bytes(source)
                        hfs_offset = reader.u64le(0x130, label="XCI HFS0 offset")
                        root = parse_hfs0(source, hfs_offset, declared_size=len(source) - hfs_offset)
                        rebuilt_root = temp_dir / "root.hfs0"
                        root_size = self._build_container_file(
                            source, root, rebuilt_root, hfs0=True, temp_dir=temp_dir
                        )
                        prefix = bytearray(source[:hfs_offset])
                        if len(prefix) < 0x160:
                            raise FormatError("truncated XCI header")
                        prefix[0x100:0x104] = b"DXCI"
                        # Root HFS0 metadata size is its data offset.
                        with rebuilt_root.open("rb") as root_stream:
                            fixed = root_stream.read(0x10)
                        if len(fixed) != 0x10 or fixed[:4] != b"HFS0":
                            raise FormatError("invalid rebuilt root HFS0")
                        entry_count, string_size = struct.unpack_from("<II", fixed, 4)
                        rebuilt_meta = 0x10 + entry_count * 0x40 + string_size
                        if rebuilt_meta > root_size:
                            raise FormatError("invalid rebuilt HFS0 header size")
                        struct.pack_into("<Q", prefix, 0x138, rebuilt_meta)
                        with rebuilt_root.open("rb") as root_stream:
                            root_header = root_stream.read(rebuilt_meta)
                        prefix[0x140:0x160] = hashlib.sha256(root_header).digest()
                        total_size = hfs_offset + root_size
                        # CardHeader::ValidDataEndAddress is a 32-bit page
                        # address.  Bytes 0x11C..0x11F are separate fields
                        # (reserved on old headers; CardHeaderT2 fields on
                        # recent firmware) and must be preserved.
                        valid_data_end = (total_size - 1) // SECTOR_SIZE
                        if valid_data_end > 0xFFFFFFFF:
                            raise FormatError("rebuilt XCI is too large for ValidDataEndAddress")
                        struct.pack_into("<I", prefix, 0x118, valid_data_end)
                        with output_path.open("wb") as out, rebuilt_root.open("rb") as root_stream:
                            out.write(prefix)
                            shutil.copyfileobj(root_stream, out, length=self.options.chunk_size)
            finally:
                source.release()

    def _container_requires_rebuild(self, input_path: Path, kind: str) -> bool:
        with input_path.open("rb") as stream, mmap.mmap(
            stream.fileno(), 0, access=mmap.ACCESS_READ
        ) as mapped:
            if kind == "nsp":
                _tickets, ncas = self._collect_nsp(mapped)
            else:
                _tickets, ncas = self._collect_xci(mapped)
            for ref in ncas:
                plain = self._decrypt_nca_header(bytes(mapped[ref.offset : ref.offset + NCA_HEADER_SIZE]))
                header, sections = parse_nca_header(plain)
                if any(
                    section.sparse.exists
                    for section, entry in zip(sections, header.fs_entries)
                    if entry.end_sector != entry.start_sector
                ):
                    return True
        return False

    def _convert_mapped(self, mapped: mmap.mmap, kind: str) -> None:
        if kind == "nsp":
            tickets, ncas = self._collect_nsp(mapped)
        else:
            tickets, ncas = self._collect_xci(mapped)
            mapped[0x100:0x104] = b"DXCI"
        self._log(f"Processing {kind.upper()} container: {len(ncas)} NCA files, {len(tickets)} tickets")
        self._load_tickets(mapped, tickets)
        self._total_work = sum(ref.size for ref in ncas)
        self._done_work = 0
        for ref in ncas:
            self._decrypt_nca(mapped, ref)
        self._check_cancelled()

    def convert(self, input_path: Path, output_dir: Path) -> Path:
        input_path = input_path.expanduser().resolve()
        output_dir = output_dir.expanduser().resolve()
        if not input_path.is_file():
            raise ConversionError(f"input not found: {input_path}")
        if input_path.stat().st_size == 0:
            raise FormatError("empty input file")
        if input_path.suffix.casefold() == ".nsz":
            if self.options.in_place:
                raise ConversionError("in-place conversion is not supported for NSZ")
            from .ncz_dnsz import convert_nsz_to_dnsz

            output_path = output_dir / f"{input_path.stem}.dnsz"
            return convert_nsz_to_dnsz(
                input_path,
                output_path,
                self.keys,
                overwrite=self.options.overwrite,
                progress=self.progress,
                cancel=self.cancel,
                options=self.options,
            )
        with input_path.open("rb") as input_stream:
            probe = input_stream.read(0x140)
        kind = self._input_kind(memoryview(probe))
        suffix = ".dxci" if kind == "xci" else ".dnsp"

        # Sparse NCAs can be physically smaller than their virtual filesystems.
        # Flattening them changes the NCA size, so their PFS0/HFS0 parents must
        # be rebuilt instead of mmap-modified in place.
        if self._container_requires_rebuild(input_path, kind):
            target_dir = input_path.parent if self.options.in_place else output_dir
            target_dir.mkdir(parents=True, exist_ok=True)
            output_path = (input_path.with_suffix(suffix) if self.options.in_place
                           else target_dir / f"{input_path.stem}{suffix}")
            if output_path.exists() and output_path != input_path and not self.options.overwrite:
                raise ConversionError(
                    f"output already exists: {output_path} (use --overwrite)"
                )
            fd, temp_name = tempfile.mkstemp(
                prefix=f".{output_path.name}.", suffix=".partial", dir=target_dir
            )
            os.close(fd)
            temp_path = Path(temp_name)
            try:
                self._log("Rebuilding container with sparse NCA")
                self._rebuild_sparse_container(input_path, temp_path, kind)
                self._check_cancelled()
                os.replace(temp_path, output_path)
                if self.options.in_place and input_path != output_path:
                    input_path.unlink()
                self._log(f"conversion complete: {output_path}")
                return output_path.resolve()
            except BaseException:
                temp_path.unlink(missing_ok=True)
                raise

        if self.options.in_place:
            converted_path = input_path.with_suffix(suffix)
            if converted_path != input_path and converted_path.exists() and not self.options.overwrite:
                raise ConversionError(
                    f"output already exists: {converted_path} (use --overwrite)"
                )
            self._log(
                "in-place conversion modifies the source file; "
                "errors can leave a partial conversion"
            )
            with input_path.open("r+b") as stream:
                if stream.seek(0, os.SEEK_END) == 0:
                    raise FormatError("empty input file")
                stream.flush()
                mapped = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_WRITE)
                try:
                    self._convert_mapped(mapped, kind)
                    flush_mapped_file(mapped)
                finally:
                    mapped.close()
            if converted_path != input_path:
                os.replace(input_path, converted_path)
            self._log(f"in-place conversion complete: {converted_path}")
            return converted_path

        output_dir.mkdir(parents=True, exist_ok=True)
        output_path = output_dir / f"{input_path.stem}{suffix}"
        if output_path.exists() and not self.options.overwrite:
            raise ConversionError(f"output already exists: {output_path} (use --overwrite)")
        if output_path == input_path:
            raise ConversionError("the input and output must differ")

        fd, temp_name = tempfile.mkstemp(prefix=f".{output_path.name}.", suffix=".partial", dir=output_dir)
        os.close(fd)
        temp_path = Path(temp_name)
        try:
            self._log(f"Copying to temporary file {temp_path.name}")
            self._copy_source(input_path, temp_path)
            with temp_path.open("r+b") as stream:
                if stream.seek(0, os.SEEK_END) == 0:
                    raise FormatError("empty temporary file")
                stream.flush()
                mapped = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_WRITE)
                try:
                    self._convert_mapped(mapped, kind)
                    flush_mapped_file(mapped)
                finally:
                    mapped.close()
            self._check_cancelled()
            # os.replace is atomic on the same filesystem, and the original
            # output remains untouched if parsing/decryption fails.
            os.replace(temp_path, output_path)
            self._log(f"conversion complete: {output_path}")
            return output_path
        except ConversionCancelled:
            self._log("conversion cancelled; partial output removed")
            raise
        except Exception:
            self._log("conversion failed; partial output removed")
            raise
        finally:
            try:
                temp_path.unlink()
            except FileNotFoundError:
                pass

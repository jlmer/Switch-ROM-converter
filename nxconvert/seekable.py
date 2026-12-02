"""Small seekable Zstandard container used by the first NxEmu prototype.

The container deliberately stays boring:

* a Zstandard skippable frame containing JSON metadata;
* independent Zstandard frames for the payload, one per block;
* a compact binary index and a fixed-size footer.

This means a normal Zstandard decoder can still concatenate the payload frames,
while NxEmu can read metadata and fetch only the blocks it needs.  The package
itself (DNSP or DXCI) is not changed.
"""

from __future__ import annotations

import base64
import binascii
import ctypes
import ctypes.util
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
import mmap
import os
from pathlib import Path
import struct
import tempfile
from threading import Lock
from typing import Any, BinaryIO, Mapping, Optional, Union

from .binary import BinaryReader, checked_range
from .errors import ConversionError, FormatError
from .formats import NCA_HEADER_SIZE, parse_hfs0, parse_nca_header, parse_pfs0


SKIPPABLE_MAGIC = 0x184D2A50
METADATA_VARIANT = 0
INDEX_VARIANT = 1
FOOTER_VARIANT = 2

METADATA_MAGIC = b"NXMD"
INDEX_MAGIC = b"NXST"
FOOTER_MAGIC = b"NXEN"
FORMAT_VERSION = 1

METADATA_HEADER = struct.Struct("<4sHHI")
INDEX_HEADER = struct.Struct("<4sHHQQII")
INDEX_ENTRY = struct.Struct("<QQIIII")
FOOTER_PAYLOAD = struct.Struct("<4sHHQQQQQQ8s")
FOOTER_FRAME_SIZE = 8 + FOOTER_PAYLOAD.size

DEFAULT_BLOCK_SIZE = 16 * 1024 * 1024
DEFAULT_LEVEL = 3
DEFAULT_WORKERS = min(4, max(1, os.cpu_count() or 1))
MAX_METADATA_SIZE = 64 * 1024 * 1024
MAX_INDEX_ENTRIES = 10_000_000

ROMFS_HEADER = struct.Struct("<QQQQQQQQQQ")
ROMFS_FILE_ENTRY = struct.Struct("<IIQQII")
NACP_SIZE = 0x4000
NACP_LANGUAGE_ENTRY_SIZE = 0x300
NACP_LANGUAGE_DATA_SIZE = 0x3000
NACP_VERSION_OFFSET = 0x3060
NACP_TITLE_ID_OFFSET = 0x3078
NACP_TITLES_FORMAT_OFFSET = 0x3215
LANGUAGE_NAMES = (
    "AmericanEnglish",
    "BritishEnglish",
    "Japanese",
    "French",
    "German",
    "LatinAmericanSpanish",
    "Spanish",
    "Italian",
    "Dutch",
    "CanadianFrench",
    "Portuguese",
    "Russian",
    "Korean",
    "TraditionalChinese",
    "SimplifiedChinese",
    "BrazilianPortuguese",
    "Polish",
    "Thai",
)
DEFAULT_LANGUAGE_PREFERENCE = (
    "AmericanEnglish",
    "BritishEnglish",
    "LatinAmericanSpanish",
    "CanadianFrench",
    "French",
    "German",
    "Spanish",
    "Italian",
    "Dutch",
    "Portuguese",
    "Russian",
    "Japanese",
    "SimplifiedChinese",
    "TraditionalChinese",
    "Korean",
    "BrazilianPortuguese",
    "Polish",
    "Thai",
)
METADATA_OVERRIDE_KEYS = frozenset({
    "title",
    "titles",
    "program_id",
    "version",
    "icon",
    "icons",
    "patches",
})


class ZstdUnavailableError(ConversionError):
    """The native libzstd library could not be loaded."""


class _Zstd:
    """Minimal ctypes binding for the two one-shot libzstd functions needed here."""

    def __init__(self) -> None:
        candidates = []
        found = ctypes.util.find_library("zstd")
        if found:
            candidates.append(found)
        # Allow a portable checkout to carry the native runtime next to this
        # module. This is particularly useful on Windows, where ctypes cannot
        # rely on a system-wide libzstd installation.
        package_dir = Path(__file__).resolve().parent
        candidates.extend(
            [
                str(package_dir / "zstd.dll"),
                str(package_dir / "libzstd.dll"),
                str(package_dir / "libzstd.so.1"),
                str(package_dir / "libzstd.dylib"),
            ]
        )
        candidates.extend(
            [
                "libzstd.so.1",
                "libzstd.so",
                "libzstd.dylib",
                "/opt/homebrew/lib/libzstd.dylib",
                "/usr/local/lib/libzstd.dylib",
                "zstd.dll",
                "libzstd.dll",
            ]
        )

        library = None
        for candidate in candidates:
            try:
                library = ctypes.CDLL(candidate)
                break
            except OSError:
                continue
        if library is None:
            raise ZstdUnavailableError(
                "libzstd was not found. Install Zstandard (libzstd) to use nxzstd."
            )

        self._library = library
        self._library.ZSTD_compressBound.argtypes = [ctypes.c_size_t]
        self._library.ZSTD_compressBound.restype = ctypes.c_size_t
        self._library.ZSTD_compress.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_int,
        ]
        self._library.ZSTD_compress.restype = ctypes.c_size_t
        self._library.ZSTD_decompress.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        self._library.ZSTD_decompress.restype = ctypes.c_size_t
        self._library.ZSTD_isError.argtypes = [ctypes.c_size_t]
        self._library.ZSTD_isError.restype = ctypes.c_uint
        self._library.ZSTD_getErrorName.argtypes = [ctypes.c_size_t]
        self._library.ZSTD_getErrorName.restype = ctypes.c_char_p

    def _check(self, result: int) -> int:
        if self._library.ZSTD_isError(result):
            name = self._library.ZSTD_getErrorName(result)
            detail = name.decode("ascii", errors="replace") if name else "unknown error"
            raise ConversionError(f"libzstd: {detail}")
        return result

    def compress(self, data: bytes, level: int) -> bytes:
        if not data:
            return b""
        source = ctypes.create_string_buffer(data)
        bound = int(self._library.ZSTD_compressBound(len(data)))
        destination = ctypes.create_string_buffer(bound)
        written = self._check(
            int(
                self._library.ZSTD_compress(
                    destination, bound, source, len(data), level
                )
            )
        )
        return destination.raw[:written]

    def decompress(self, data: bytes, size: int) -> bytes:
        if size == 0:
            return b""
        if not data:
            raise FormatError("empty Zstandard block")
        source = ctypes.create_string_buffer(data)
        destination = ctypes.create_string_buffer(size)
        written = self._check(
            int(self._library.ZSTD_decompress(destination, size, source, len(data)))
        )
        if written != size:
            raise FormatError(
                f"unexpected Zstandard block size: got {written}, expected {size}"
            )
        return destination.raw[:written]


_ZSTD: Optional[_Zstd] = None
_ZSTD_LOCK = Lock()


def _zstd() -> _Zstd:
    global _ZSTD
    if _ZSTD is None:
        with _ZSTD_LOCK:
            if _ZSTD is None:
                _ZSTD = _Zstd()
    return _ZSTD


def _compress_block(task: tuple[bytes, int]) -> bytes:
    """Compress one independent block in a worker thread."""

    raw, level = task
    return _zstd().compress(raw, level)


def zstd_available() -> bool:
    try:
        _zstd()
    except ZstdUnavailableError:
        return False
    return True


def _write_skippable(output: BinaryIO, variant: int, payload: bytes) -> tuple[int, int]:
    if not 0 <= variant <= 0xF:
        raise ValueError("invalid skippable frame variant")
    if len(payload) > 0xFFFFFFFF:
        raise ValueError("skippable frame is too large")
    offset = output.tell()
    output.write(struct.pack("<II", SKIPPABLE_MAGIC + variant, len(payload)))
    output.write(payload)
    return offset, 8 + len(payload)


def _read_skippable(
    source: BinaryIO, offset: int, *, variant: int, frame_size: Optional[int] = None
) -> tuple[bytes, int]:
    source.seek(offset)
    header = source.read(8)
    if len(header) != 8:
        raise FormatError("truncated skippable frame")
    magic, payload_size = struct.unpack("<II", header)
    if magic != SKIPPABLE_MAGIC + variant:
        raise FormatError("unexpected nxzstd frame magic")
    total_size = 8 + payload_size
    if frame_size is not None and total_size != frame_size:
        raise FormatError("inconsistent nxzstd frame size")
    payload = source.read(payload_size)
    if len(payload) != payload_size:
        raise FormatError("truncated skippable frame payload")
    return payload, total_size


def _detect_payload_type(mapped: memoryview) -> str:
    if len(mapped) >= 4 and mapped[:4].tobytes() == b"PFS0":
        return "DNSP"
    if len(mapped) >= 0x104 and mapped[0x100:0x104].tobytes() == b"DXCI":
        return "DXCI"
    raise FormatError("nxzstd expects a decrypted DNSP or DXCI payload")


def _format_title_id(value: int) -> str:
    return f"{value:016X}"


def _nca_header_info(mapped: memoryview, offset: int, size: int) -> dict[str, Any]:
    if size < 0x224:
        return {}
    raw = mapped[offset : offset + min(size, 0x224)]
    if len(raw) < 0x224:
        return {}
    magic = raw[0x200:0x204].tobytes()
    if magic not in (b"NCA2", b"NCA3", b"DNCA"):
        return {}
    content_types = {
        0: "program",
        1: "meta",
        2: "control",
        3: "manual",
        4: "data",
        5: "public_data",
    }
    content_type = raw[0x205]
    program_id = struct.unpack_from("<Q", raw, 0x210)[0]
    result: dict[str, Any] = {
        "content_type": content_types.get(content_type, f"unknown_{content_type}"),
        "title_id": _format_title_id(program_id),
        "title_id_int": program_id,
    }
    return result


def _decode_fixed_text(raw: bytes) -> str:
    return raw.split(b"\0", 1)[0].decode("utf-8", errors="replace").strip()


def _decode_romfs_name(raw: bytes) -> str:
    # RomFS normally stores UTF-16LE names. A few homebrew/custom files use
    # plain UTF-8, so detect the latter before decoding.
    if len(raw) % 2 == 0 and raw[1::2].count(0) >= len(raw) // 4:
        try:
            return raw.decode("utf-16le").rstrip("\0")
        except UnicodeDecodeError:
            pass
    return raw.decode("utf-8", errors="replace").rstrip("\0")


def _romfs_files(mapped: memoryview, offset: int, size: int) -> dict[str, tuple[str, int, int]]:
    if size < ROMFS_HEADER.size:
        raise FormatError("Control RomFS is too small")
    (
        header_size,
        _directory_hash_offset,
        _directory_hash_size,
        _directory_meta_offset,
        _directory_meta_size,
        _file_hash_offset,
        _file_hash_size,
        file_meta_offset,
        file_meta_size,
        data_offset,
    ) = ROMFS_HEADER.unpack_from(mapped, offset)
    if header_size != ROMFS_HEADER.size:
        raise FormatError("invalid Control RomFS header")
    checked_range(file_meta_offset, file_meta_size, size, label="RomFS file metadata")
    checked_range(data_offset, 0, size, label="RomFS data")

    result: dict[str, tuple[str, int, int]] = {}
    position = 0
    while position + ROMFS_FILE_ENTRY.size <= file_meta_size:
        entry_offset = offset + file_meta_offset + position
        _parent, _sibling, file_offset, file_size, _hash, name_size = ROMFS_FILE_ENTRY.unpack_from(
            mapped, entry_offset
        )
        name_end = position + ROMFS_FILE_ENTRY.size + name_size
        if name_end > file_meta_size:
            raise FormatError("truncated RomFS file entry")
        name = _decode_romfs_name(
            mapped[entry_offset + ROMFS_FILE_ENTRY.size : entry_offset + ROMFS_FILE_ENTRY.size + name_size].tobytes()
        )
        checked_range(data_offset + file_offset, file_size, size, label=f"RomFS file {name}")
        result[name.casefold()] = (
            name,
            offset + data_offset + file_offset,
            file_size,
        )
        position = (name_end + 3) & ~3
    return result


def _nca_filesystem(
    mapped: memoryview, member: Mapping[str, Any], filesystem_type: int
) -> tuple[int, int]:
    offset = int(member["offset"])
    size = int(member["size"])
    if size < NCA_HEADER_SIZE:
        raise FormatError("Control or Meta NCA is too small")
    header, fs_headers = parse_nca_header(
        mapped[offset : offset + min(size, NCA_HEADER_SIZE)]
    )
    for fs_entry, fs_header in zip(header.fs_entries, fs_headers):
        if fs_entry.end_sector == fs_entry.start_sector or fs_header.fs_type != filesystem_type:
            continue
        # Metadata extraction is best-effort and only understands a directly
        # addressable plaintext filesystem. Never reinterpret an old sparse,
        # compressed or indirect DNCA as if it were contiguous. New nxConverter
        # outputs flatten SparseInfo before reaching this path.
        if fs_header.sparse.exists:
            raise FormatError("extracting metadata requires a flattened sparse NCA")
        if fs_header.compression.exists or fs_header.patch.has_indirect:
            raise FormatError("extracting metadata requires resolved indirect or compressed NCA layers")
        if fs_header.hash_region_size > fs_entry.size:
            raise FormatError("NCA hash region is outside the section")
        data_offset = offset + fs_entry.offset + fs_header.hash_region_size
        data_size = fs_entry.size - fs_header.hash_region_size
        checked_range(data_offset, data_size, len(mapped), label="filesystem NCA")
        return data_offset, data_size
    raise FormatError("requested filesystem is missing from the NCA")


def _cnmt_info(mapped: memoryview, member: Mapping[str, Any]) -> dict[str, Any]:
    data_offset, data_size = _nca_filesystem(mapped, member, filesystem_type=1)
    package = parse_pfs0(mapped, data_offset, declared_size=data_size)
    cnmt_entry = next(
        (entry for entry in package.entries if entry.name.casefold().endswith(".cnmt")), None
    )
    if cnmt_entry is None or cnmt_entry.size < 0x20:
        raise FormatError("Meta NCA is missing CNMT")
    raw = mapped[cnmt_entry.absolute_offset : cnmt_entry.absolute_offset + cnmt_entry.size]
    title_id = struct.unpack_from("<Q", raw, 0)[0]
    title_version = struct.unpack_from("<I", raw, 8)[0]
    title_type_value = raw[0xC]
    title_types = {0x80: "application", 0x81: "update", 0x82: "aoc"}
    title_type = title_types.get(title_type_value, f"unknown_{title_type_value:02X}")
    table_offset = struct.unpack_from("<H", raw, 0xE)[0]
    content_count = struct.unpack_from("<H", raw, 0x10)[0]
    content_ids: list[str] = []
    for index in range(content_count):
        record_offset = 0x20 + table_offset + index * 0x38
        checked_range(record_offset, 0x38, len(raw), label="CNMT content table")
        content_ids.append(raw[record_offset + 0x20 : record_offset + 0x30].hex())
    return {
        "title_id": _format_title_id(title_id),
        "title_version": title_version,
        "title_type": title_type,
        "content_ids": content_ids,
    }


def _title_role(title_type: Optional[str]) -> Optional[str]:
    return {"application": "base", "update": "update", "aoc": "dlc"}.get(title_type)


def _format_numeric_version(version: int) -> str:
    parts = [(version >> shift) & 0xFF for shift in (24, 16, 8, 0)]
    return f"v{parts[0]}.{parts[1]}.{parts[2]}"


def _nacp_language_data(raw: bytes) -> bytes:
    if len(raw) < NACP_SIZE:
        raise FormatError("truncated control.nacp")
    if raw[NACP_TITLES_FORMAT_OFFSET] != 1:
        return raw[:NACP_LANGUAGE_DATA_SIZE]
    compressed_size = struct.unpack_from("<H", raw, NACP_LANGUAGE_DATA_SIZE)[0]
    compressed_end = NACP_LANGUAGE_DATA_SIZE + 2 + compressed_size
    if compressed_end > len(raw):
        raise FormatError("truncated NACP title table")
    import zlib

    try:
        return zlib.decompress(raw[NACP_LANGUAGE_DATA_SIZE + 2 : compressed_end], -15)
    except zlib.error as exc:
        raise FormatError("invalid NACP title table") from exc


def _nacp_info(raw: bytes) -> dict[str, Any]:
    language_data = _nacp_language_data(raw)
    entry_count = len(language_data) // NACP_LANGUAGE_ENTRY_SIZE
    preferred = tuple(LANGUAGE_NAMES.index(name) for name in DEFAULT_LANGUAGE_PREFERENCE)
    titles = {
        LANGUAGE_NAMES[index]: title
        for index in range(min(entry_count, len(LANGUAGE_NAMES)))
        for title in [
            _decode_fixed_text(
                language_data[
                    index * NACP_LANGUAGE_ENTRY_SIZE : index * NACP_LANGUAGE_ENTRY_SIZE + 0x200
                ]
            )
        ]
        if title
    }
    selected_index = next((index for index in preferred if LANGUAGE_NAMES[index] in titles), None)
    result: dict[str, Any] = {
        "version": _decode_fixed_text(raw[NACP_VERSION_OFFSET : NACP_VERSION_OFFSET + 0x10]),
    }
    if selected_index is not None:
        entry_offset = selected_index * NACP_LANGUAGE_ENTRY_SIZE
        result["title"] = titles[LANGUAGE_NAMES[selected_index]]
        result["developer"] = _decode_fixed_text(
            language_data[entry_offset + 0x200 : entry_offset + NACP_LANGUAGE_ENTRY_SIZE]
        )
    if len(set(titles.values())) > 1:
        result["titles"] = titles
    title_id = struct.unpack_from("<Q", raw, NACP_TITLE_ID_OFFSET)[0]
    if title_id:
        result["program_id"] = _format_title_id(title_id)
    return result


def _icon_payload(mapped: memoryview, selected: tuple[str, int, int]) -> dict[str, str]:
    _name, offset, size = selected
    data = mapped[offset : offset + size].tobytes()
    if data.startswith(b"\xFF\xD8"):
        mime_type = "image/jpeg"
    elif data.startswith(b"\x89PNG\r\n\x1a\n"):
        mime_type = "image/png"
    elif data.startswith((b"GIF87a", b"GIF89a")):
        mime_type = "image/gif"
    else:
        mime_type = "application/octet-stream"
    return {
        "encoding": "base64",
        "mime_type": mime_type,
        "data": base64.b64encode(data).decode("ascii"),
    }


def _icon_infos(
    mapped: memoryview, files: Mapping[str, tuple[str, int, int]]
) -> tuple[Optional[dict[str, str]], Optional[dict[str, dict[str, str]]]]:
    language_by_key = {language.casefold(): language for language in LANGUAGE_NAMES}
    candidates: dict[str, tuple[str, int, int]] = {}
    for key, value in files.items():
        if not key.startswith("icon_") or not key.endswith(".dat"):
            continue
        language = language_by_key.get(key[5:-4])
        if language is not None:
            candidates[language] = value

    if not candidates:
        fallback = next(
            (value for key, value in files.items() if key.startswith("icon_") and key.endswith(".dat")),
            None,
        )
        return (_icon_payload(mapped, fallback), None) if fallback is not None else (None, None)

    selected_language = next(
        (language for language in DEFAULT_LANGUAGE_PREFERENCE if language in candidates),
        next(iter(candidates)),
    )
    selected = _icon_payload(mapped, candidates[selected_language])
    all_icons = {
        language: _icon_payload(mapped, value)
        for language, value in candidates.items()
    }
    fingerprints = {(icon["mime_type"], icon["data"]) for icon in all_icons.values()}
    return selected, (all_icons if len(fingerprints) > 1 else None)


def _control_info(mapped: memoryview, member: Mapping[str, Any]) -> dict[str, Any]:
    data_offset, data_size = _nca_filesystem(mapped, member, filesystem_type=0)
    files = _romfs_files(mapped, data_offset, data_size)
    nacp = files.get("control.nacp") or files.get("control.nacp".casefold())
    if nacp is None:
        raise FormatError("control.nca is missing control.nacp")
    _name, nacp_offset, nacp_size = nacp
    info = _nacp_info(mapped[nacp_offset : nacp_offset + nacp_size].tobytes())
    icon, icons = _icon_infos(mapped, files)
    if icon is not None:
        info["icon"] = icon
    if icons is not None:
        info["icons"] = icons
    return info


def _all_control_metadata(
    mapped: memoryview, members: list[dict[str, Any]]
) -> dict[str, Any]:
    controls = [member for member in members if member.get("kind") == "nca" and member.get("content_type") == "control"]
    if not controls:
        return {}
    infos: dict[str, dict[str, Any]] = {}
    for member in controls:
        try:
            info = _control_info(mapped, member)
        except (FormatError, ValueError):
            continue
        infos[member["path"]] = info

    if not infos:
        return {}
    role_order = {"base": 0, "update": 1, "dlc": 2, "other": 3}
    ordered = sorted(controls, key=lambda item: role_order.get(item.get("role", "other"), 3))
    main_member = next((member for member in ordered if member["path"] in infos), None)
    if main_member is None:
        return {}
    main = infos[main_member["path"]]
    result = {
        key: main[key]
        for key in ("title", "titles", "version", "program_id", "icon", "icons")
        if key in main and main[key]
    }

    patches: list[dict[str, Any]] = []
    for role in ("update", "dlc"):
        role_members = [member for member in members if member.get("role") == role]
        if not role_members:
            continue
        role_controls = [member for member in role_members if member["path"] in infos]
        info = infos[role_controls[0]["path"]] if role_controls else {}
        title_ids = sorted(
            {member.get("title_id") for member in role_members if member.get("title_id")}
        )
        numeric_versions = [
            int(member["title_version"])
            for member in role_members
            if member.get("title_version") is not None
        ]
        numeric_version = max(numeric_versions) if numeric_versions else None
        patch: dict[str, Any] = {
            "role": role,
            "title_ids": title_ids,
            "version": info.get("version") or (
                _format_numeric_version(numeric_version) if numeric_version else None
            ),
            "numeric_version": numeric_version,
            "members": [member["path"] for member in role_members],
        }
        patches.append(patch)
    if patches:
        result["patches"] = patches
    return result


def _package_members(mapped: memoryview, payload_type: str) -> list[dict[str, Any]]:
    if payload_type == "DNSP":
        root = parse_pfs0(mapped)
    else:
        reader = BinaryReader.from_bytes(mapped)
        hfs_offset = reader.u64le(0x130, label="DXCI HFS0 offset")
        if hfs_offset < 0x140 or hfs_offset >= len(mapped):
            raise FormatError("DXCI HFS0 offset is outside the file")
        root = parse_hfs0(mapped, hfs_offset, declared_size=len(mapped) - hfs_offset)

    result: list[dict[str, Any]] = []
    visited: set[tuple[int, int]] = set()

    def walk(container: Any, prefix: str) -> None:
        identity = (container.base_offset, container.declared_size)
        if identity in visited:
            raise FormatError("recursive container in payload")
        visited.add(identity)
        for entry in container.entries:
            path = f"{prefix}/{entry.name}" if prefix else entry.name
            magic = mapped[entry.absolute_offset : entry.absolute_offset + 4].tobytes()
            item: dict[str, Any] = {
                "path": path,
                "offset": entry.absolute_offset,
                "size": entry.size,
            }
            lower = entry.name.casefold()
            if lower.endswith(".nca"):
                item["kind"] = "nca"
                item.update(_nca_header_info(mapped, entry.absolute_offset, entry.size))
            elif magic in (b"PFS0", b"HFS0"):
                item["kind"] = "container"
            else:
                item["kind"] = "file"
            result.append(item)
            if magic == b"PFS0":
                walk(parse_pfs0(mapped, entry.absolute_offset, declared_size=entry.size), path)
            elif magic == b"HFS0":
                walk(parse_hfs0(mapped, entry.absolute_offset, declared_size=entry.size), path)

    walk(root, "")

    # The NCA header is not enough to distinguish an update control/program
    # from its base counterpart: both can carry the base program ID. CNMT
    # records provide the owning title and the numeric update version.
    cnmt_by_content_id: dict[str, dict[str, Any]] = {}
    for item in result:
        if item.get("kind") != "nca" or item.get("content_type") != "meta":
            continue
        try:
            info = _cnmt_info(mapped, item)
        except (FormatError, ValueError):
            continue
        item.update(
            {
                "title_id": info["title_id"],
                "title_type": info["title_type"],
                "title_version": info["title_version"],
            }
        )
        item.pop("title_id_int", None)
        for content_id in info["content_ids"]:
            cnmt_by_content_id[content_id] = info

    for item in result:
        if item.get("kind") != "nca":
            continue
        filename = Path(str(item["path"])).name.casefold()
        content_id = filename.rsplit(".", 1)[0] if "." in filename else filename
        info = cnmt_by_content_id.get(content_id)
        if info is not None:
            item.update(
                {
                    "title_id": info["title_id"],
                    "title_type": info["title_type"],
                    "title_version": info["title_version"],
                }
            )
            role = _title_role(info["title_type"])
            if role is not None:
                item["role"] = role

    title_ids = [
        int(item["title_id"], 16)
        for item in result
        if item.get("kind") == "nca" and "title_id" in item
    ]
    base_candidates = [title_id for title_id in title_ids if title_id & 0x1FFF == 0]
    base_title_id = min(base_candidates) if base_candidates else None
    for item in result:
        title_id = item.get("title_id")
        if not isinstance(title_id, str):
            continue
        if item.get("role") is not None:
            item.pop("title_id_int", None)
            continue
        if base_title_id is None:
            item.pop("title_id_int", None)
            continue
        title_id_int = int(title_id, 16)
        if (title_id_int & 0x1FFF) == 0:
            role = "base"
        elif title_id_int == (base_title_id | 0x800):
            role = "update"
        elif (title_id_int & ~0x7FF) == base_title_id + 0x1000:
            role = "dlc"
        else:
            role = "other"
        item["role"] = role
        item.pop("title_id_int", None)
    return result


def build_metadata(
    source: Path,
    *,
    payload_type: str,
    logical_size: int,
    block_size: int,
    level: int,
    members: list[dict[str, Any]],
    extra: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    nca_members = [member for member in members if member.get("kind") == "nca"]
    metadata_members = [
        {
            key: member[key]
            for key in ("path", "offset", "size", "role", "content_type", "title_id")
            if key in member
        }
        for member in nca_members
    ]
    base_title_ids = [
        int(member["title_id"], 16)
        for member in nca_members
        if member.get("role") == "base" and "title_id" in member
    ]
    base_title_id = min(base_title_ids) if base_title_ids else None
    roles = {member.get("role") for member in nca_members}
    patches: list[dict[str, Any]] = []
    for role in ("base", "update", "dlc", "other"):
        role_members = [member for member in nca_members if member.get("role") == role]
        if not role_members:
            continue
        title_ids = sorted(
            {member["title_id"] for member in role_members if "title_id" in member}
        )
        numeric_versions = [
            int(member["title_version"])
            for member in role_members
            if member.get("title_version") is not None
        ]
        numeric_version = max(numeric_versions) if numeric_versions else None
        component_version = (
            _format_numeric_version(numeric_version)
            if numeric_version and role in {"update", "dlc"}
            else None
        )
        if role in {"update", "dlc"}:
            patches.append(
                {
                    "role": role,
                    "title_ids": title_ids,
                    "version": component_version,
                    "numeric_version": numeric_version,
                    "members": [member["path"] for member in role_members],
                }
            )
    metadata: dict[str, Any] = {
        "format": "NXZSTD",
        "metadata_version": FORMAT_VERSION,
        "payload_type": payload_type,
        "block_size": block_size,
        "logical_size": logical_size,
        "title": source.stem,
        "program_id": _format_title_id(base_title_id) if base_title_id is not None else None,
        "version": None,
        "icon": None,
        "members": metadata_members,
        "patches": patches,
    }
    if extra:
        overrides = dict(extra)
        # Keep accepting the old manifest spelling, but never persist both
        # names: the emulator API calls this value program_id.
        if "title_id" in overrides and "program_id" not in overrides:
            overrides["program_id"] = overrides.pop("title_id")
        unknown = sorted(set(overrides) - METADATA_OVERRIDE_KEYS)
        if unknown:
            raise ValueError(
                "unused or unknown metadata keys: " + ", ".join(unknown)
            )
        metadata.update({key: overrides[key] for key in METADATA_OVERRIDE_KEYS if key in overrides})
    metadata.pop("title_id", None)
    # Structural values are produced by the packer, not trusted from a JSON
    # manifest.  This keeps the reader's index and metadata consistent.
    metadata.update(
        {
            "format": "NXZSTD",
            "metadata_version": FORMAT_VERSION,
            "payload_type": payload_type,
            "block_size": block_size,
            "logical_size": logical_size,
            "members": metadata_members,
        }
    )
    return metadata


def _metadata_bytes(metadata: Mapping[str, Any]) -> bytes:
    try:
        raw = json.dumps(
            metadata, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid JSON metadata: {exc}") from exc
    if len(raw) > MAX_METADATA_SIZE:
        raise ValueError("metadata is too large")
    return METADATA_HEADER.pack(METADATA_MAGIC, FORMAT_VERSION, 0, len(raw)) + raw


def _make_index(entries: list["SeekEntry"], logical_size: int, block_size: int) -> bytes:
    payload = bytearray(
        INDEX_HEADER.pack(
            INDEX_MAGIC,
            FORMAT_VERSION,
            INDEX_ENTRY.size,
            logical_size,
            block_size,
            len(entries),
            0,
        )
    )
    for entry in entries:
        payload.extend(
            INDEX_ENTRY.pack(
                entry.logical_offset,
                entry.physical_offset,
                entry.uncompressed_size,
                entry.compressed_size,
                entry.crc32,
                0,
            )
        )
    return bytes(payload)


@dataclass(frozen=True)
class SeekEntry:
    logical_offset: int
    physical_offset: int
    uncompressed_size: int
    compressed_size: int
    crc32: int


def _make_footer(
    metadata_offset: int,
    metadata_size: int,
    index_offset: int,
    index_size: int,
    logical_size: int,
    block_size: int,
) -> bytes:
    return FOOTER_PAYLOAD.pack(
        FOOTER_MAGIC,
        FORMAT_VERSION,
        0,
        metadata_offset,
        metadata_size,
        index_offset,
        index_size,
        logical_size,
        block_size,
        bytes(8),
    )


def _package_info(source: Path) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
    with source.open("rb") as input_file:
        if source.stat().st_size == 0:
            raise FormatError("empty file")
        with mmap.mmap(input_file.fileno(), 0, access=mmap.ACCESS_READ) as mapped_file:
            mapped = memoryview(mapped_file)
            try:
                payload_type = _detect_payload_type(mapped)
                members = _package_members(mapped, payload_type)
                control_metadata = _all_control_metadata(mapped, members)
            finally:
                mapped.release()
    return payload_type, members, control_metadata


def pack_seekable(
    source: Union[os.PathLike[str], str],
    destination: Union[os.PathLike[str], str],
    *,
    extra_metadata: Optional[Mapping[str, Any]] = None,
    block_size: int = DEFAULT_BLOCK_SIZE,
    level: int = DEFAULT_LEVEL,
    workers: int = DEFAULT_WORKERS,
    overwrite: bool = False,
) -> Path:
    """Pack one DNSP/DXCI file into NXZSTD atomically."""

    source_path = Path(source).resolve()
    destination_path = Path(destination).resolve()
    if not source_path.is_file():
        raise FileNotFoundError(source_path)
    if source_path == destination_path:
        raise ValueError("the output and source payload must differ")
    if destination_path.exists() and not overwrite:
        raise FileExistsError(destination_path)
    if block_size <= 0:
        raise ValueError("block_size must be positive")
    if block_size > 0xFFFFFFFF:
        raise ValueError("block_size is too large")
    if not -22 <= level <= 22:
        raise ValueError("Zstandard level is out of range (-22 to 22)")
    if workers <= 0:
        raise ValueError("workers must be positive")

    payload_type, members, auto_metadata = _package_info(source_path)
    merged_metadata = dict(auto_metadata)
    if extra_metadata:
        merged_metadata.update(dict(extra_metadata))
    logical_size = source_path.stat().st_size
    metadata = build_metadata(
        source_path,
        payload_type=payload_type,
        logical_size=logical_size,
        block_size=block_size,
        level=level,
        members=members,
        extra=merged_metadata,
    )
    metadata_payload = _metadata_bytes(metadata)

    destination_path.parent.mkdir(parents=True, exist_ok=True)
    temp_fd, temp_name = tempfile.mkstemp(
        prefix=f".{destination_path.name}.", suffix=".partial", dir=destination_path.parent
    )
    temp_path = Path(temp_name)
    try:
        with os.fdopen(temp_fd, "w+b") as output, source_path.open("rb") as input_file:
            metadata_offset, metadata_size = _write_skippable(
                output, METADATA_VARIANT, metadata_payload
            )
            entries: list[SeekEntry] = []
            logical_offset = 0
            # Keep only a small bounded window of blocks in memory. Compression
            # happens in parallel, but writes stay ordered so the existing
            # logical index and reader remain unchanged.
            pending: list[tuple[int, int, bytes, Any]] = []
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="nxzstd") as pool:
                eof = False
                while pending or not eof:
                    while not eof and len(pending) < workers:
                        raw = input_file.read(block_size)
                        if not raw:
                            eof = True
                            break
                        pending.append(
                            (
                                logical_offset,
                                len(raw),
                                raw,
                                pool.submit(_compress_block, (raw, level)),
                            )
                        )
                        logical_offset += len(raw)

                    if not pending:
                        break

                    block_offset, raw_size, raw, future = pending.pop(0)
                    compressed = future.result()
                    physical_offset = output.tell()
                    output.write(compressed)
                    entries.append(
                        SeekEntry(
                            logical_offset=block_offset,
                            physical_offset=physical_offset,
                            uncompressed_size=raw_size,
                            compressed_size=len(compressed),
                            crc32=binascii.crc32(raw) & 0xFFFFFFFF,
                        )
                    )

            if logical_offset != logical_size:
                raise ConversionError("the payload changed during compression")
            index_payload = _make_index(entries, logical_size, block_size)
            index_offset, index_size = _write_skippable(
                output, INDEX_VARIANT, index_payload
            )
            _write_skippable(
                output,
                FOOTER_VARIANT,
                _make_footer(
                    metadata_offset,
                    metadata_size,
                    index_offset,
                    index_size,
                    logical_size,
                    block_size,
                ),
            )
            output.flush()
            os.fsync(output.fileno())
        os.replace(temp_path, destination_path)
    finally:
        if temp_path.exists():
            temp_path.unlink()
    return destination_path


class SeekableReader:
    """Reader which opens metadata/index without decompressing the payload."""

    def __init__(self, path: Union[os.PathLike[str], str]) -> None:
        self.path = Path(path)
        self._file = self.path.open("rb")
        try:
            self.metadata, self.entries, self.logical_size, self.block_size = self._load()
        except Exception:
            self._file.close()
            raise

    def __enter__(self) -> "SeekableReader":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        if not self._file.closed:
            self._file.close()

    def _load(self) -> tuple[dict[str, Any], tuple[SeekEntry, ...], int, int]:
        file_size = self.path.stat().st_size
        if file_size < FOOTER_FRAME_SIZE:
            raise FormatError("nxzstd file is too small")

        self._file.seek(file_size - FOOTER_FRAME_SIZE)
        footer_frame = self._file.read(FOOTER_FRAME_SIZE)
        if len(footer_frame) != FOOTER_FRAME_SIZE:
            raise FormatError("truncated nxzstd footer")
        magic, payload_size = struct.unpack_from("<II", footer_frame, 0)
        if magic != SKIPPABLE_MAGIC + FOOTER_VARIANT or payload_size != FOOTER_PAYLOAD.size:
            raise FormatError("missing or invalid nxzstd footer")
        footer = FOOTER_PAYLOAD.unpack_from(footer_frame, 8)
        if footer[0] != FOOTER_MAGIC or footer[1] != FORMAT_VERSION:
            raise FormatError("unsupported nxzstd footer version")
        (
            _magic,
            _version,
            _reserved,
            metadata_offset,
            metadata_size,
            index_offset,
            index_size,
            logical_size,
            block_size,
            _padding,
        ) = footer
        if metadata_offset != 0 or metadata_size < 8 or metadata_size >= file_size:
            raise FormatError("invalid nxzstd metadata region")
        max_metadata_frame_size = 8 + METADATA_HEADER.size + MAX_METADATA_SIZE
        if metadata_size > max_metadata_frame_size:
            raise FormatError("nxzstd metadata is too large")
        if index_offset < metadata_size or index_size < 8:
            raise FormatError("invalid nxzstd index")
        if index_offset + index_size > file_size - FOOTER_FRAME_SIZE:
            raise FormatError("nxzstd index is outside the file")
        if block_size <= 0 or block_size > 0xFFFFFFFF:
            raise FormatError("invalid nxzstd block size")

        metadata_payload, _actual_metadata_size = _read_skippable(
            self._file, metadata_offset, variant=METADATA_VARIANT, frame_size=metadata_size
        )
        if len(metadata_payload) < METADATA_HEADER.size:
            raise FormatError("truncated nxzstd metadata")
        metadata_magic, metadata_version, _flags, json_size = METADATA_HEADER.unpack_from(
            metadata_payload
        )
        if metadata_magic != METADATA_MAGIC or metadata_version != FORMAT_VERSION:
            raise FormatError("unsupported nxzstd metadata")
        if json_size != len(metadata_payload) - METADATA_HEADER.size:
            raise FormatError("invalid nxzstd JSON metadata size")
        try:
            metadata = json.loads(metadata_payload[METADATA_HEADER.size :].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FormatError("invalid nxzstd JSON metadata") from exc
        if not isinstance(metadata, dict):
            raise FormatError("nxzstd metadata must be a JSON object")

        index_payload, _actual_index_size = _read_skippable(
            self._file, index_offset, variant=INDEX_VARIANT, frame_size=index_size
        )
        if len(index_payload) < INDEX_HEADER.size:
            raise FormatError("truncated nxzstd index")
        (
            index_magic,
            index_version,
            entry_size,
            index_logical_size,
            index_block_size,
            count,
            _index_reserved,
        ) = INDEX_HEADER.unpack_from(index_payload)
        if index_magic != INDEX_MAGIC or index_version != FORMAT_VERSION:
            raise FormatError("unsupported nxzstd index version")
        if entry_size != INDEX_ENTRY.size or index_logical_size != logical_size:
            raise FormatError("nxzstd index is inconsistent with the footer")
        if index_block_size != block_size or count > MAX_INDEX_ENTRIES:
            raise FormatError("invalid nxzstd index")
        expected_count = (logical_size + block_size - 1) // block_size if logical_size else 0
        if count != expected_count:
            raise FormatError("nxzstd block count is inconsistent with block_size")
        expected_index_size = INDEX_HEADER.size + count * INDEX_ENTRY.size
        if expected_index_size != len(index_payload):
            raise FormatError("inconsistent nxzstd entry count")

        entries: list[SeekEntry] = []
        previous_logical_end = 0
        payload_start = metadata_size
        payload_end = index_offset
        for index in range(count):
            pos = INDEX_HEADER.size + index * INDEX_ENTRY.size
            logical_offset, physical_offset, raw_size, compressed_size, crc32, _flags = (
                INDEX_ENTRY.unpack_from(index_payload, pos)
            )
            expected_logical_offset = index * block_size
            expected_raw_size = min(block_size, logical_size - expected_logical_offset)
            if (
                logical_offset != previous_logical_end
                or logical_offset != expected_logical_offset
                or raw_size != expected_raw_size
                or raw_size == 0
            ):
                raise FormatError(f"nxzstd entry {index}: invalid logical layout")
            if physical_offset < payload_start or compressed_size == 0:
                raise FormatError(f"nxzstd entry {index}: invalid physical offset")
            if physical_offset + compressed_size > payload_end:
                raise FormatError(f"nxzstd entry {index}: block is outside the payload")
            entries.append(
                SeekEntry(logical_offset, physical_offset, raw_size, compressed_size, crc32)
            )
            previous_logical_end += raw_size
        if previous_logical_end != logical_size:
            raise FormatError("incomplete nxzstd index")
        if metadata.get("logical_size") != logical_size or metadata.get("block_size") != block_size:
            raise FormatError("nxzstd metadata is inconsistent with the index")
        return metadata, tuple(entries), logical_size, block_size

    def _read_entry(self, entry: SeekEntry) -> bytes:
        self._file.seek(entry.physical_offset)
        compressed = self._file.read(entry.compressed_size)
        if len(compressed) != entry.compressed_size:
            raise FormatError("truncated nxzstd block")
        raw = _zstd().decompress(compressed, entry.uncompressed_size)
        if (binascii.crc32(raw) & 0xFFFFFFFF) != entry.crc32:
            raise FormatError("invalid nxzstd block checksum")
        return raw

    def read_range(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset > self.logical_size or size > self.logical_size - offset:
            raise ValueError("logical range is out of bounds")
        if size == 0:
            return b""
        first = offset // self.block_size
        last = (offset + size - 1) // self.block_size
        output = bytearray()
        end = offset + size
        for index in range(first, last + 1):
            entry = self.entries[index]
            raw = self._read_entry(entry)
            begin = max(offset, entry.logical_offset) - entry.logical_offset
            finish = min(end, entry.logical_offset + entry.uncompressed_size) - entry.logical_offset
            output.extend(raw[begin:finish])
        return bytes(output)

    def extract_to(
        self, destination: Union[os.PathLike[str], str], *, overwrite: bool = False
    ) -> Path:
        destination_path = Path(destination).resolve()
        if destination_path.exists() and not overwrite:
            raise FileExistsError(destination_path)
        destination_path.parent.mkdir(parents=True, exist_ok=True)
        temp_fd, temp_name = tempfile.mkstemp(
            prefix=f".{destination_path.name}.", suffix=".partial", dir=destination_path.parent
        )
        temp_path = Path(temp_name)
        try:
            with os.fdopen(temp_fd, "wb") as output:
                for entry in self.entries:
                    output.write(self._read_entry(entry))
                output.flush()
                os.fsync(output.fileno())
            os.replace(temp_path, destination_path)
        finally:
            if temp_path.exists():
                temp_path.unlink()
        return destination_path


def load_metadata(path: os.PathLike[str] | str) -> dict[str, Any]:
    with SeekableReader(path) as reader:
        return dict(reader.metadata)

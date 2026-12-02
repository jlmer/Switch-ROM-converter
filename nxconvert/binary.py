from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Any, Union

from .errors import FormatError


def checked_range(offset: int, size: int, total: int, *, label: str = "range") -> None:
    """Validate an unsigned byte range without relying on wrapped arithmetic."""
    if offset < 0 or size < 0 or offset > total or size > total - offset:
        raise FormatError(f"{label} out of bounds: offset=0x{offset:x}, size=0x{size:x}, total=0x{total:x}")


def checked_add(left: int, right: int, *, label: str = "addition") -> int:
    if left < 0 or right < 0:
        raise FormatError(f"{label} has a negative operand")
    return left + right


def checked_mul(left: int, right: int, *, label: str = "multiplication") -> int:
    if left < 0 or right < 0:
        raise FormatError(f"{label} has a negative operand")
    return left * right


@dataclass(frozen=True)
class BinaryReader:
    """Small bounds-checked reader over bytes or a memoryview."""

    data: Any

    @classmethod
    def from_bytes(cls, data: Union[bytes, bytearray, memoryview]) -> "BinaryReader":
        return cls(data)

    def release(self) -> None:
        if isinstance(self.data, memoryview):
            self.data.release()

    def require(self, offset: int, size: int, *, label: str = "read") -> None:
        checked_range(offset, size, len(self.data), label=label)

    def bytes(self, offset: int, size: int, *, label: str = "read") -> bytes:
        self.require(offset, size, label=label)
        chunk = self.data[offset : offset + size]
        return chunk.tobytes() if hasattr(chunk, "tobytes") else bytes(chunk)

    def u8(self, offset: int, *, label: str = "uint8") -> int:
        self.require(offset, 1, label=label)
        return self.data[offset]

    def u16le(self, offset: int, *, label: str = "uint16") -> int:
        self.require(offset, 2, label=label)
        return struct.unpack_from("<H", self.data, offset)[0]

    def u32le(self, offset: int, *, label: str = "uint32") -> int:
        self.require(offset, 4, label=label)
        return struct.unpack_from("<I", self.data, offset)[0]

    def i32le(self, offset: int, *, label: str = "int32") -> int:
        self.require(offset, 4, label=label)
        return struct.unpack_from("<i", self.data, offset)[0]

    def u64le(self, offset: int, *, label: str = "uint64") -> int:
        self.require(offset, 8, label=label)
        return struct.unpack_from("<Q", self.data, offset)[0]

    def i64le(self, offset: int, *, label: str = "int64") -> int:
        self.require(offset, 8, label=label)
        return struct.unpack_from("<q", self.data, offset)[0]

    def cstring(self, offset: int, limit: int, *, label: str = "string") -> str:
        if limit < 0:
            raise FormatError(f"invalid limit for {label}")
        self.require(offset, limit, label=label)
        chunk = self.data[offset : offset + limit]
        raw = chunk.tobytes() if hasattr(chunk, "tobytes") else bytes(chunk)
        end = raw.find(b"\0")
        if end < 0:
            raise FormatError(f"{label} is missing its NUL terminator")
        try:
            return raw[:end].decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise FormatError(f"{label} is not valid UTF-8") from exc

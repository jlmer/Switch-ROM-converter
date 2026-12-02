from __future__ import annotations

from dataclasses import dataclass, field
import re
from pathlib import Path
from typing import Optional

from .crypto import aes_ecb_decrypt
from .errors import FormatError, KeyErrorNx
from .formats import FsHeader, NcaHeader

_HEX_KEY = re.compile(r"^[0-9a-fA-F]+$")
_RIGHTS_ID = re.compile(r"^[0-9a-fA-F]{32}$")


def _parse_hex(value: str, *, source: str, line_number: int) -> bytes:
    compact = value.strip().replace(" ", "").replace("\t", "")
    if compact.lower().startswith("0x"):
        compact = compact[2:]
    if not compact or len(compact) % 2 or not _HEX_KEY.fullmatch(compact):
        raise FormatError(f"invalid hexadecimal value in {source}:{line_number}")
    try:
        return bytes.fromhex(compact)
    except ValueError as exc:
        raise FormatError(f"invalid hexadecimal value in {source}:{line_number}") from exc


def parse_key_file(path: Path) -> dict[str, bytes]:
    if not path.is_file():
        raise KeyErrorNx(f"key file not found: {path}")
    values: dict[str, bytes] = {}
    try:
        with path.open("r", encoding="utf-8-sig", errors="strict") as stream:
            for line_number, raw_line in enumerate(stream, 1):
                line = raw_line.strip()
                if not line or line.startswith("#") or line.startswith(";"):
                    continue
                if "=" not in line:
                    raise FormatError(f"missing '=' in {path}:{line_number}")
                name, value = (part.strip() for part in line.split("=", 1))
                name = name.lower()
                if not name:
                    raise FormatError(f"empty key name in {path}:{line_number}")
                # Avoid interpreting a comment inside a hexadecimal value as valid input.
                if "#" in value or ";" in value:
                    raise FormatError(f"unsupported inline comment in {path}:{line_number}")
                parsed = _parse_hex(value, source=str(path), line_number=line_number)
                previous = values.get(name)
                if previous is not None and previous != parsed:
                    raise FormatError(f"duplicate key with conflicting values in {path}:{line_number}: {name}")
                values[name] = parsed
    except UnicodeError as exc:
        raise FormatError(f"key file is not valid UTF-8: {path}") from exc
    except OSError as exc:
        raise KeyErrorNx(f"could not read key file: {path}") from exc
    return values


_FIRST_DERIVED_MASTER_KEY = 6
_GENERATION_COUNT = 32


def _try_aes_ecb_decrypt(key: Optional[bytes], data: Optional[bytes]) -> Optional[bytes]:
    if key is None or data is None or len(key) != 16 or len(data) != 16:
        return None
    return aes_ecb_decrypt(key, data)


def derive_missing_master_keys(values: dict[str, bytes]) -> list[str]:
    """Derive master_key_XX entries absent from the key file (same scheme as Eden PR #4607).

    master_kek_XX = AES-ECB-decrypt(tsec_root_key_RR | mariko_kek, master_kek_source_XX | mariko_master_kek_source_XX)
    master_key_XX = AES-ECB-decrypt(master_kek_XX, master_key_source), RR = min(XX, 8) - 6.
    A master_kek_XX already present in the file is used directly. Nothing is derived
    when the required sources are missing, so keys we do not have stay unavailable.
    """
    master_source = values.get("master_key_source")
    if master_source is None:
        return []
    derived: list[str] = []
    for generation in range(_FIRST_DERIVED_MASTER_KEY, _GENERATION_COUNT):
        name = f"master_key_{generation:02x}"
        if name in values:
            continue
        kek = values.get(f"master_kek_{generation:02x}")
        if kek is None:
            root = values.get(f"tsec_root_key_{min(generation, 8) - _FIRST_DERIVED_MASTER_KEY:02x}")
            kek = _try_aes_ecb_decrypt(root, values.get(f"master_kek_source_{generation:02x}"))
        if kek is None:
            kek = _try_aes_ecb_decrypt(
                values.get("mariko_kek"), values.get(f"mariko_master_kek_source_{generation:02x}")
            )
        master = _try_aes_ecb_decrypt(kek, master_source)
        if master is not None:
            values[name] = master
            derived.append(name)
    return derived


@dataclass
class KeyStore:
    values: dict[str, bytes] = field(default_factory=dict)
    title_keys: dict[str, bytes] = field(default_factory=dict)
    encrypted_title_keys: dict[str, bytes] = field(default_factory=dict)

    @classmethod
    def load(cls, prod_keys: Path, title_keys: Optional[Path] = None) -> "KeyStore":
        values = parse_key_file(prod_keys)
        derive_missing_master_keys(values)
        known_title: dict[str, bytes] = {}
        if title_keys is not None:
            if not title_keys.is_file():
                raise KeyErrorNx(f"title key file not found: {title_keys}")
            for name, value in parse_key_file(title_keys).items():
                if _RIGHTS_ID.fullmatch(name):
                    if len(value) != 16:
                        raise FormatError(f"invalid title key size for {name}")
                    known_title[name.lower()] = value
        return cls(values=values, title_keys=known_title)

    def require(self, name: str, *, size: Optional[int] = None) -> bytes:
        value = self.values.get(name.lower())
        if value is None:
            raise KeyErrorNx(f"missing key: {name}")
        if size is not None and len(value) != size:
            raise KeyErrorNx(f"invalid size for {name}: {len(value)} bytes, expected {size}")
        return value

    def add_encrypted_title_key(self, rights_id: bytes, encrypted_title_key: bytes) -> None:
        if len(rights_id) != 16 or len(encrypted_title_key) != 16:
            raise FormatError("ticket: invalid rights ID or title key size")
        key = rights_id.hex()
        previous = self.encrypted_title_keys.get(key)
        if previous is not None and previous != encrypted_title_key:
            raise FormatError(f"conflicting tickets for rights ID {key}")
        self.encrypted_title_keys[key] = encrypted_title_key

    @staticmethod
    def master_key_index(header: NcaHeader) -> int:
        # NCA generations are 1-based in the file and 0-based in prod.keys names.
        return max(header.key_generation_old, header.key_generation, 1) - 1

    def _key_area_key(self, header: NcaHeader) -> bytes:
        index = self.master_key_index(header)
        master = self.require(f"master_key_{index:02x}", size=16)
        source_names = {
            0: "key_area_key_application_source",
            1: "key_area_key_ocean_source",
            2: "key_area_key_system_source",
        }
        try:
            source = self.require(source_names[header.key_area_key_index], size=16)
        except KeyError:
            raise KeyErrorNx(f"invalid key_area_key_index: {header.key_area_key_index}") from None
        kek_source = self.require("aes_kek_generation_source", size=16)
        key_generation_source = self.require("aes_key_generation_source", size=16)
        kek = aes_ecb_decrypt(master, kek_source)
        keygen_key = aes_ecb_decrypt(kek, source)
        return aes_ecb_decrypt(keygen_key, key_generation_source)

    def _title_kek(self, header: NcaHeader) -> bytes:
        master = self.require(f"master_key_{self.master_key_index(header):02x}", size=16)
        return aes_ecb_decrypt(master, self.require("titlekek_source", size=16))

    def decrypt_key_area(self, header: NcaHeader) -> tuple[bytes, bytes, bytes, bytes]:
        plain = aes_ecb_decrypt(self._key_area_key(header), header.encrypted_key_area)
        if len(plain) != 0x100:
            raise KeyErrorNx("invalid decrypted NCA key area size")
        return tuple(plain[i : i + 16] for i in range(0, 0x40, 16))  # type: ignore[return-value]

    def sparse_metadata_key(self, header: NcaHeader) -> bytes:
        """Return the AES-CTR key used to encrypt SparseInfo BucketTree metadata.

        Sparse metadata is always an AES-CTR metadata stream and therefore uses
        the normal CTR/title content key, independently of the filesystem data
        encryption (which may itself be XTS, CTR or CTR-EX).
        """
        rights_id = header.rights_id
        if any(rights_id):
            rights_hex = rights_id.hex()
            if rights_hex in self.encrypted_title_keys:
                return aes_ecb_decrypt(self._title_kek(header), self.encrypted_title_keys[rights_hex])
            if rights_hex in self.title_keys:
                return self.title_keys[rights_hex]
            raise KeyErrorNx(f"missing title key for rights ID {rights_hex}")
        return self.decrypt_key_area(header)[2]

    def content_key(self, header: NcaHeader, section: FsHeader) -> bytes:
        rights_id = header.rights_id
        if any(rights_id):
            rights_hex = rights_id.hex()
            if rights_hex in self.encrypted_title_keys:
                return aes_ecb_decrypt(self._title_kek(header), self.encrypted_title_keys[rights_hex])
            if rights_hex in self.title_keys:
                return self.title_keys[rights_hex]
            raise KeyErrorNx(f"missing title key for rights ID {rights_hex}")

        slots = self.decrypt_key_area(header)
        if section.encryption_type == 2:
            return slots[0] + slots[1]
        # AES-CTR-EX/BKTR uses the normal AES-CTR content key as well.
        # The fourth key-area slot is not the data key used by
        # AesCtrCounterExtendedStorage.
        if section.encryption_type in (3, 4, 5, 6):
            return slots[2]
        raise KeyErrorNx(f"no key for NCA encryption type: {section.encryption_type}")

from __future__ import annotations

from .errors import CryptoError

try:
    import numpy as _np
except ImportError:  # pragma: no cover - optional acceleration only
    _np = None

AES_BLOCK_SIZE = 16


def _load_cipher_api():
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as exc:  # pragma: no cover - exercised only in misconfigured installs
        raise CryptoError("The cryptography dependency is missing. Install it with pip.") from exc
    return Cipher, algorithms, modes


def _validate_aes_key(key: bytes, *, allowed: tuple[int, ...] = (16,)) -> None:
    if len(key) not in allowed:
        sizes = ", ".join(str(size) for size in allowed)
        raise CryptoError(f"invalid AES key size: {len(key)} (expected: {sizes})")


def aes_ecb_decrypt(key: bytes, data: bytes) -> bytes:
    _validate_aes_key(key)
    if len(data) % AES_BLOCK_SIZE:
        raise CryptoError("AES-ECB requires a size divisible by 16 bytes")
    Cipher, algorithms, modes = _load_cipher_api()
    try:
        decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
        return decryptor.update(data) + decryptor.finalize()
    except Exception as exc:
        raise CryptoError("AES-ECB decryption failed") from exc


def aes_ecb_encrypt(key: bytes, data: bytes) -> bytes:
    _validate_aes_key(key)
    if len(data) % AES_BLOCK_SIZE:
        raise CryptoError("AES-ECB requires a size divisible by 16 bytes")
    Cipher, algorithms, modes = _load_cipher_api()
    try:
        encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        return encryptor.update(data) + encryptor.finalize()
    except Exception as exc:
        raise CryptoError("AES-ECB encryption failed") from exc


def nintendo_tweak(sector: int) -> bytes:
    if sector < 0:
        raise CryptoError("negative sector index")
    return sector.to_bytes(16, "big")


def _gf_mul_x(value: bytearray) -> None:
    carry = 0
    # OpenSSL/cryptography's XTS representation treats byte 0 as the
    # least-significant byte of the tweak polynomial.
    for index in range(16):
        new_carry = value[index] >> 7
        value[index] = ((value[index] << 1) & 0xFF) | carry
        carry = new_carry
    if carry:
        value[0] ^= 0x87


def _gf_mul_x_batch(values):
    """Multiply many XTS tweaks by x without a Python loop per byte."""
    shifted = (values << 1) & 0xFF
    shifted[:, 1:] |= values[:, :-1] >> 7
    shifted[:, 0] ^= (values[:, -1] >> 7) * 0x87
    return shifted


def _aes_xts_decrypt_numpy(
    data: bytes,
    key: bytes,
    *,
    base_sector: int,
    sector_size: int,
) -> bytes:
    """Vectorized XTS implementation for the NCA 0x200-byte sector layout."""
    if _np is None:
        raise CryptoError("NumPy acceleration is unavailable")
    if len(data) % sector_size:
        raise CryptoError("AES-XTS requires complete sectors")

    Cipher, algorithms, modes = _load_cipher_api()
    sector_count = len(data) // sector_size
    blocks_per_sector = sector_size // AES_BLOCK_SIZE

    # NCA XTS restarts the tweak at every sector. Generate all per-block
    # tweaks in native NumPy operations instead of iterating over every byte
    # and block in Python.
    initial_tweaks = b"".join(
        nintendo_tweak(base_sector + index) for index in range(sector_count)
    )
    tweak_encryptor = Cipher(algorithms.AES(key[16:]), modes.ECB()).encryptor()
    encrypted_tweaks = tweak_encryptor.update(initial_tweaks) + tweak_encryptor.finalize()
    base_tweaks = _np.frombuffer(encrypted_tweaks, dtype=_np.uint8).reshape(sector_count, 16)
    tweaks = _np.empty((sector_count, blocks_per_sector, AES_BLOCK_SIZE), dtype=_np.uint8)
    current = base_tweaks
    for block_index in range(blocks_per_sector):
        tweaks[:, block_index, :] = current
        current = _gf_mul_x_batch(current)

    source = _np.frombuffer(data, dtype=_np.uint8).reshape(
        sector_count, blocks_per_sector, AES_BLOCK_SIZE
    )
    mixed = _np.bitwise_xor(source, tweaks)
    decryptor = Cipher(algorithms.AES(key[:16]), modes.ECB()).decryptor()
    decrypted_mixed = decryptor.update(mixed.tobytes()) + decryptor.finalize()
    decrypted = _np.frombuffer(decrypted_mixed, dtype=_np.uint8).reshape(
        sector_count, blocks_per_sector, AES_BLOCK_SIZE
    )
    return _np.bitwise_xor(decrypted, tweaks).tobytes()


def aes_xts_decrypt(data: bytes, key: bytes, *, base_sector: int = 0, sector_size: int = 0x200) -> bytes:
    """Decrypt AES-XTS using a batched, full-sector implementation.

    The public cryptography API requires a new XTS context for every tweak.
    NCA files can contain millions of sectors, so we apply XTS using two ECB
    contexts and batch all sectors in the supplied chunk. This is equivalent
    to XTS for complete sectors and avoids millions of Python/OpenSSL setup
    calls.
    """
    if len(key) != 32:
        raise CryptoError("AES-XTS requires a 32-byte key")
    if sector_size <= 0 or sector_size % AES_BLOCK_SIZE:
        raise CryptoError("invalid XTS sector size")
    if len(data) % sector_size:
        raise CryptoError("AES-XTS requires complete sectors")
    Cipher, algorithms, modes = _load_cipher_api()
    try:
        if _np is not None:
            return _aes_xts_decrypt_numpy(
                data,
                key,
                base_sector=base_sector,
                sector_size=sector_size,
            )
        sector_count = len(data) // sector_size
        tweak_encryptor = Cipher(algorithms.AES(key[16:]), modes.ECB()).encryptor()
        initial_tweaks = b"".join(nintendo_tweak(base_sector + index) for index in range(sector_count))
        encrypted_tweaks = tweak_encryptor.update(initial_tweaks) + tweak_encryptor.finalize()

        mixed = bytearray(len(data))
        tweak_copies: list[bytes] = []
        blocks_per_sector = sector_size // AES_BLOCK_SIZE
        for sector_index in range(sector_count):
            tweak = bytearray(encrypted_tweaks[sector_index * AES_BLOCK_SIZE : (sector_index + 1) * AES_BLOCK_SIZE])
            tweak_copies.append(bytes(tweak))
            sector_start = sector_index * sector_size
            for block_index in range(blocks_per_sector):
                block_start = sector_start + block_index * AES_BLOCK_SIZE
                mixed[block_start : block_start + AES_BLOCK_SIZE] = bytes(
                    left ^ right for left, right in zip(
                        data[block_start : block_start + AES_BLOCK_SIZE], tweak
                    )
                )
                _gf_mul_x(tweak)

        decryptor = Cipher(algorithms.AES(key[:16]), modes.ECB()).decryptor()
        decrypted_mixed = decryptor.update(bytes(mixed)) + decryptor.finalize()
        output = bytearray(len(data))
        for sector_index in range(sector_count):
            tweak = bytearray(tweak_copies[sector_index])
            sector_start = sector_index * sector_size
            for block_index in range(blocks_per_sector):
                block_start = sector_start + block_index * AES_BLOCK_SIZE
                output[block_start : block_start + AES_BLOCK_SIZE] = bytes(
                    left ^ right for left, right in zip(
                        decrypted_mixed[block_start : block_start + AES_BLOCK_SIZE], tweak
                    )
                )
                _gf_mul_x(tweak)
    except CryptoError:
        raise
    except Exception as exc:
        raise CryptoError("AES-XTS decryption failed") from exc
    return bytes(output)


def _normal_ctr_block(block_index: int, generation: bytes, secure_value: bytes) -> bytes:
    if len(generation) != 4 or len(secure_value) != 4:
        raise CryptoError("generation and secure_value must be 4 bytes each")
    if block_index < 0:
        raise CryptoError("negative CTR index")
    counter = bytearray(block_index.to_bytes(16, "big"))
    counter[0:4] = secure_value[::-1]
    counter[4:8] = generation[::-1]
    return bytes(counter)


def _ctr_ex_block(block_index: int, generation: int, secure_value: bytes) -> bytes:
    if block_index < 0 or generation < 0 or generation > 0xFFFFFFFF:
        raise CryptoError("invalid CTR-EX parameter")
    if len(secure_value) != 4:
        raise CryptoError("secure_value must be 4 bytes")
    secure_int = int.from_bytes(secure_value, "little")
    upper = (secure_int << 32) | generation
    return upper.to_bytes(8, "big") + block_index.to_bytes(8, "big")


def _aes_ctr_crypt(data: bytes, key: bytes, *, offset: int, counter_block) -> bytes:
    """Apply AES-CTR using cryptography's native C implementation.

    NCA counters use a custom upper half, but their lower half is the normal
    big-endian block counter. Supplying the first custom counter as the CTR IV
    lets the backend handle the whole data block without a Python loop over
    every byte.
    """
    if offset < 0:
        raise CryptoError("negative CTR offset")
    _validate_aes_key(key)
    if not data:
        return b""
    first_block = offset // AES_BLOCK_SIZE
    skip = offset % AES_BLOCK_SIZE
    Cipher, algorithms, modes = _load_cipher_api()
    try:
        encryptor = Cipher(algorithms.AES(key), modes.CTR(counter_block(first_block))).encryptor()
        result = encryptor.update((b"\0" * skip) + data) + encryptor.finalize()
    except Exception as exc:
        raise CryptoError("AES-CTR decryption failed") from exc
    return result[skip:]


def aes_ctr_decrypt(data: bytes, key: bytes, *, offset: int, generation: bytes, secure_value: bytes) -> bytes:
    """Decrypt normal NCA AES-CTR data at its absolute section offset."""
    return _aes_ctr_crypt(
        data,
        key,
        offset=offset,
        counter_block=lambda block: _normal_ctr_block(block, generation, secure_value),
    )


def aes_ctr_ncz_crypt(data: bytes, key: bytes, *, offset: int, counter: bytes) -> bytes:
    """Apply the AES-CTR stream described by one NCZSECTN record.

    NSZ stores a 16-byte counter, but its reference decompressor uses the
    first eight bytes as the fixed CTR prefix and derives the lower 64-bit
    block counter from the absolute NCA byte offset.  This mirrors that wire
    format exactly and is used for the encrypted part of the 0x4000 NCZ
    prefix when a filesystem section starts before 0x4000.
    """
    if len(counter) != AES_BLOCK_SIZE:
        raise CryptoError("invalid NCZ counter")
    fixed_prefix = counter[:8]
    return _aes_ctr_crypt(
        data,
        key,
        offset=offset,
        counter_block=lambda block: fixed_prefix + block.to_bytes(8, "big"),
    )


def aes_ctr_ex_crypt(
    data: bytes,
    key: bytes,
    *,
    offset: int,
    generation: int,
    secure_value: bytes,
) -> bytes:
    """Decrypt a CTR-EX region using its region-relative byte offset."""
    return _aes_ctr_crypt(
        data,
        key,
        offset=offset,
        counter_block=lambda block: _ctr_ex_block(block, generation, secure_value),
    )

"""Synchronize writable mappings without holding the Python GIL."""

import ctypes
import mmap
import os
import sys


# These are the MS_SYNC values from each platform's sys/mman.h.
MS_SYNC = {"darwin": 0x10, "linux": 0x04}

if sys.platform == "win32":
    _flush_view = ctypes.WinDLL("kernel32", use_last_error=True).FlushViewOfFile
    _flush_view.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    _flush_view.restype = ctypes.c_int
elif sys.platform in MS_SYNC:
    _msync = ctypes.CDLL(None, use_errno=True).msync
    _msync.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    _msync.restype = ctypes.c_int


def flush_mapped_file(mapped: mmap.mmap) -> None:
    """Flush a writable file mapping using the same operation as mmap.flush."""
    if sys.platform != "win32" and sys.platform not in MS_SYNC:
        mapped.flush()
        return

    # Keep the exported buffer alive until the native call returns.
    buffer = ctypes.c_char.from_buffer(mapped)
    try:
        address = ctypes.addressof(buffer)
        if sys.platform == "win32":
            if not _flush_view(address, len(mapped)):
                raise ctypes.WinError(ctypes.get_last_error())
        elif _msync(address, len(mapped), MS_SYNC[sys.platform]) != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
    finally:
        del buffer

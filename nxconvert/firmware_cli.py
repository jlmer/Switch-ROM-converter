from __future__ import annotations

import argparse
from pathlib import Path
import signal
import sys
from threading import Event
from typing import Optional

from .cli import _default_key_path
from .errors import ConversionCancelled, NxConvertError
from .firmware import FirmwareConversionOptions, FirmwareConverter
from .keys import KeyStore


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nxfirmware",
        description="Decrypt a Nintendo Switch firmware folder for NxEmu",
    )
    parser.add_argument(
        "input",
        type=Path,
        help="folder containing the firmware .nca files",
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        help="output folder for .dnca files (default: <input>.decrypted)",
    )
    parser.add_argument("--keys", type=Path, help="path to prod.keys")
    parser.add_argument("--title-keys", type=Path, help="optional path to title.keys")
    parser.add_argument("--overwrite", action="store_true", help="replace the existing output folder")
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=16 * 1024 * 1024,
        help="decryption chunk size in bytes",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    key_path = args.keys or _default_key_path()
    if key_path is None:
        print("Error: prod.keys was not found; use --keys /path/to/prod.keys", file=sys.stderr)
        return 2
    title_path = args.title_keys
    if title_path is None:
        candidate = key_path.with_name("title.keys")
        title_path = candidate if candidate.is_file() else None

    try:
        keys = KeyStore.load(key_path, title_path)
        cancel = Event()
        signal.signal(signal.SIGINT, lambda _signum, _frame: cancel.set())
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, lambda _signum, _frame: cancel.set())
        converter = FirmwareConverter(
            keys,
            progress=lambda message: print(message, flush=True),
            cancel=cancel,
            options=FirmwareConversionOptions(
                overwrite=args.overwrite,
                chunk_size=args.chunk_size,
            ),
        )
        output = converter.convert(args.input, args.output_dir)
        print(f"OK: {output}")
        return 0
    except ConversionCancelled:
        print("Firmware conversion cancelled", file=sys.stderr)
        return 130
    except NxConvertError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"System error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

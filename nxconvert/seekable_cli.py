from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
import sys
import time
from typing import Any, Optional

from .errors import NxConvertError
from .seekable import (
    DEFAULT_BLOCK_SIZE,
    DEFAULT_LEVEL,
    DEFAULT_WORKERS,
    SeekableReader,
    pack_seekable,
)


def _size(value: str) -> int:
    value = value.strip().upper()
    multipliers = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3}
    suffix = value[-1:] if value else ""
    if suffix in multipliers and suffix:
        value, multiplier = value[:-1], multipliers[suffix]
    else:
        multiplier = 1
    try:
        result = int(value) * multiplier
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid size: {value!r}") from exc
    if result <= 0:
        raise argparse.ArgumentTypeError("size must be positive")
    return result


def _load_manifest(path: Optional[Path]) -> dict[str, Any]:
    if path is None:
        return {}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"could not read JSON manifest: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError("the JSON manifest must contain an object")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nxzstd",
        description="Build a seekable Zstandard container from DNSP or DXCI",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    pack = commands.add_parser("pack", help="compress a DNSP or DXCI")
    pack.add_argument("input", type=Path, help="decrypted DNSP or DXCI payload")
    pack.add_argument("-o", "--output", type=Path, help=".zst output (defaults to the same base name)")
    pack.add_argument("--block-size", type=_size, default=DEFAULT_BLOCK_SIZE)
    pack.add_argument("--level", type=int, default=DEFAULT_LEVEL)
    pack.add_argument(
        "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        help=f"number of blocks to compress in parallel (default: {DEFAULT_WORKERS})",
    )
    pack.add_argument("--metadata", type=Path, help="additional JSON manifest")
    pack.add_argument("--title", help="title shown in the listing")
    pack.add_argument("--title-id", help="hexadecimal title ID")
    pack.add_argument("--version", help="version shown in the listing")
    pack.add_argument("--icon", type=Path, help="JPEG or PNG icon to include in the metadata")
    pack.add_argument("--overwrite", action="store_true")

    inspect = commands.add_parser("inspect", help="read metadata without decompressing the payload")
    inspect.add_argument("input", type=Path)

    extract = commands.add_parser("extract", help="rebuild the original DNSP or DXCI")
    extract.add_argument("input", type=Path)
    extract.add_argument("-o", "--output", type=Path, required=True)
    extract.add_argument("--overwrite", action="store_true")
    return parser


def _pack(args: argparse.Namespace) -> int:
    extra = _load_manifest(args.metadata)
    if args.title is not None:
        extra["title"] = args.title
    if args.title_id is not None:
        try:
            title_id = int(args.title_id, 16)
        except ValueError as exc:
            raise ValueError("--title-id must be hexadecimal") from exc
        extra["program_id"] = f"{title_id:016X}"
    if args.version is not None:
        extra["version"] = args.version
    if args.icon is not None:
        raw = args.icon.read_bytes()
        extra["icon"] = {
            "encoding": "base64",
            "mime_type": "image/png" if args.icon.suffix.casefold() == ".png" else "image/jpeg",
            "data": base64.b64encode(raw).decode("ascii"),
        }

    output = args.output or args.input.with_suffix(".zst")
    started = time.perf_counter()
    result = pack_seekable(
        args.input,
        output,
        extra_metadata=extra,
        block_size=args.block_size,
        level=args.level,
        workers=args.workers,
        overwrite=args.overwrite,
    )
    elapsed = time.perf_counter() - started
    print(f"OK: {result} ({elapsed:.2f} s, {args.workers} workers)")
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "pack":
            return _pack(args)
        if args.command == "inspect":
            with SeekableReader(args.input) as reader:
                print(json.dumps(reader.metadata, ensure_ascii=False, indent=2, sort_keys=True))
            return 0
        if args.command == "extract":
            with SeekableReader(args.input) as reader:
                result = reader.extract_to(args.output, overwrite=args.overwrite)
            print(f"OK: {result}")
            return 0
        raise ValueError(f"unknown command: {args.command}")
    except (NxConvertError, OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

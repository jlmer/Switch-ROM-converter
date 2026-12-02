from __future__ import annotations

import argparse
from pathlib import Path
import signal
import sys
from threading import Event
from typing import Optional

from .converter import Converter, ConversionOptions
from .errors import ConversionCancelled, NxConvertError
from .keys import KeyStore
from .macos_metadata import is_macos_metadata_name
from .nx_output import convert_game


SUPPORTED_GAME_SUFFIXES = frozenset({".nsp", ".xci", ".nsz"})


def is_game_file(path: Path) -> bool:
    """Supported game file, ignoring Finder and AppleDouble metadata files."""
    return path.suffix.casefold() in SUPPORTED_GAME_SUFFIXES and not is_macos_metadata_name(path.name)


def _default_key_path() -> Optional[Path]:
    candidates = (
        Path.cwd() / "prod.keys",
        Path.home() / ".switch" / "prod.keys",
        Path.home() / ".local" / "share" / "eden" / "keys" / "prod.keys",
    )
    return next((path for path in candidates if path.is_file()), None)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nxconvert-py",
        description="Convert NSP/XCI/NSZ games to decrypted packages or compressed NX archives",
    )
    parser.add_argument(
        "input",
        type=Path,
        help=".nsp/.xci/.nsz file or folder containing games",
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        help="output directory (file: current directory; folder: <input>.decrypted)",
    )
    parser.add_argument("--keys", type=Path, help="path to prod.keys")
    parser.add_argument("--title-keys", type=Path, help="optional path to title.keys")
    parser.add_argument("--format", choices=("normal", "nx"), default="normal",
                        help="normal output or a compressed NX archive")
    parser.add_argument("--overwrite", action="store_true", help="replace existing output")
    parser.add_argument(
        "--in-place",
        "--override",
        dest="in_place",
        action="store_true",
        help="modify the source and rename it to .dnsp/.dxci; errors can leave a partial output",
    )
    parser.add_argument("--chunk-size", type=int, default=16 * 1024 * 1024, help="chunk size in bytes")
    return parser


def _collect_game_files(input_dir: Path) -> list[Path]:
    """Return supported game files recursively in deterministic order."""
    return sorted(
        (
            path
            for path in input_dir.rglob("*")
            if path.is_file() and is_game_file(path)
        ),
        key=lambda path: str(path).casefold(),
    )


def _batch_output_dir(input_dir: Path, requested: Optional[Path]) -> Path:
    if requested is not None:
        return requested.expanduser().resolve()
    return input_dir.with_name(f"{input_dir.name}.decrypted")


def _convert_directory(
    input_dir: Path,
    requested_output_dir: Optional[Path],
    converter: Converter,
    cancel: Event,
    compressed: bool,
) -> int:
    files = _collect_game_files(input_dir)
    if not files:
        raise NxConvertError(
            f"no .nsp, .xci or .nsz files found in {input_dir}"
        )

    output_root = _batch_output_dir(input_dir, requested_output_dir)
    succeeded: list[Path] = []
    failed: list[tuple[Path, Exception]] = []
    total = len(files)

    for index, source in enumerate(files, start=1):
        if cancel.is_set():
            raise ConversionCancelled("conversion cancelled")
        relative_parent = source.parent.relative_to(input_dir)
        destination_dir = source.parent if converter.options.in_place else output_root / relative_parent
        print(f"[{index}/{total}] converting {source}", flush=True)
        try:
            result = convert_game(source, destination_dir, converter, compressed=compressed, phase=print)
        except ConversionCancelled:
            raise
        except (NxConvertError, OSError, ValueError) as exc:
            failed.append((source, exc))
            print(f"Error [{index}/{total}] {source}: {exc}", file=sys.stderr, flush=True)
            continue
        succeeded.append(result)
        print(f"OK [{index}/{total}]: {result}", flush=True)

    print(
        f"Summary: {len(succeeded)} succeeded, {len(failed)} failed, out of {total} files",
        flush=True,
    )
    return 1 if failed else 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    compressed = args.format == "nx"
    if compressed and args.in_place:
        parser.error("--format nx is incompatible with --in-place")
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
        converter = Converter(
            keys,
            progress=lambda message: print(message, flush=True),
            cancel=cancel,
            options=ConversionOptions(
                overwrite=args.overwrite,
                in_place=args.in_place,
                chunk_size=args.chunk_size,
            ),
        )
        input_path = args.input.expanduser().resolve()
        if input_path.is_dir():
            return _convert_directory(input_path, args.output_dir, converter, cancel, compressed)
        output = convert_game(input_path, args.output_dir or Path.cwd(), converter,
                              compressed=compressed, phase=print)
        print(f"OK: {output}")
        return 0
    except ConversionCancelled:
        print("Conversion cancelled", file=sys.stderr)
        return 130
    except NxConvertError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"System error: {exc}", file=sys.stderr)
        return 1

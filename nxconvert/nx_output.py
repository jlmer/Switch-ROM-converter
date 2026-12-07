"""Create and update archives with the native NXFormat command-line writer."""
from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from threading import Event, Thread
from typing import Callable, Iterator

from .converter import Converter
from .errors import ConversionCancelled, ConversionError
from .ncz_dnsz import expand_dnsz


def native_writer() -> Path:
    name = "nxconvert.exe" if os.name == "nt" else "nxconvert"
    root = Path(__file__).resolve().parent
    candidates = (root / "bin" / name, root.parent / "vendor" / "nxformat" / "target" / "release" / name)
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    executable = shutil.which(name)
    if executable:
        return Path(executable)
    raise ConversionError("The NX writer is missing. Build or install Switch ROM Converter with nxconvert.")


def scan_native_content(source: Path) -> frozenset[tuple[str, str]]:
    """Read the content roles and application IDs from the native inventory."""
    result = subprocess.run(
        [str(native_writer()), "scan", str(source)], stdin=subprocess.DEVNULL,
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if result.returncode:
        # Keep the input in the queue so that packing can report its error.
        return frozenset()
    content = set()
    for line in result.stdout.splitlines():
        fields = line.split("\t", 5)
        if len(fields) == 6 and fields[0] == "@CONTENT":
            content.add((fields[2], fields[4]))
    return frozenset(content)


def scan_nx_base(source: Path) -> frozenset[tuple[str, str]]:
    """Only use a single Switch 1 application with a base as an update target."""
    result = subprocess.run(
        [str(native_writer()), "contents", str(source)], stdin=subprocess.DEVNULL,
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if result.returncode:
        return frozenset()
    records = [line.split("\t", 4) for line in result.stdout.splitlines()]
    apps = [(record[1], record[2]) for record in records if len(record) == 3 and record[0] == "@APP"]
    if len(apps) != 1 or apps[0][1] != "Switch1":
        return frozenset()
    app_id = apps[0][0]
    if any(record[0] == "@SNAPSHOT" and record[2:4] == ["base", app_id] for record in records):
        return frozenset({("base", app_id)})
    return frozenset()


def _run_writer(args: list[str | Path], cancel: Event, log: Callable[[str], None],
                progress: Callable[[float], None]) -> None:
    if cancel.is_set():
        raise ConversionCancelled("Conversion cancelled")
    command = [str(native_writer()), *map(str, args), "--frontend"]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as process:
        finished = Event()

        def watch_cancel() -> None:
            while not finished.is_set():
                if cancel.wait(0.1):
                    process.stdin.close()
                    if not finished.wait(5):
                        process.terminate()
                    return

        watcher = Thread(target=watch_cancel, name="nxconvert-cancel")
        watcher.start()
        total = 0
        errors = []
        issues = []
        try:
            for line in process.stdout:
                record, _, value = line.rstrip().partition("\t")
                if record == "@TOTAL" and value.isdecimal():
                    total = int(value)
                elif record == "@PROGRESS" and value.isdecimal() and total:
                    progress(min(99, int(value) * 100 / total))
                elif record == "@ISSUE":
                    severity, _, message = value.partition("\t")
                    if severity == "Error":
                        issues.append(message)
                    log(message)
                elif record:
                    log(line.rstrip())
                    if record.startswith("ERROR:"):
                        errors.append(record.removeprefix("ERROR:").strip())
            status = process.wait()
        finally:
            finished.set()
            watcher.join()
        if cancel.is_set():
            raise ConversionCancelled("Conversion cancelled")
        if status:
            if issues:
                raise ConversionError("\n".join(dict.fromkeys(issues)))
            raise ConversionError(errors[-1] if errors else f"NX writer failed (exit code {status}).")


@contextmanager
def _staged_nx_output(output: Path, overwrite: bool, cancel: Event) -> Iterator[Path]:
    if output.exists() and not overwrite:
        raise ConversionError(f"Output already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".nxconvert-", dir=output.parent) as temporary:
        archive = Path(temporary) / "archive.nx"
        yield archive
        if cancel.is_set():
            raise ConversionCancelled("Conversion cancelled")
        if not archive.is_file():
            raise ConversionError("The NX writer did not produce an archive.")
        if output.exists() and not overwrite:
            raise ConversionError(f"Output already exists: {output}")
        os.replace(archive, output)


def pack_decrypted_game(sources: tuple[Path, ...], output: Path, *, overwrite: bool, cancel: Event,
                        log: Callable[[str], None], progress: Callable[[float], None]) -> Path:
    with _staged_nx_output(output, overwrite, cancel) as archive:
        _run_writer(["pack", *sources, archive], cancel, log, progress)
    return output


def update_nx_archive(source: Path, additions: tuple[Path, ...], output: Path, *, overwrite: bool, cancel: Event,
                      phase: Callable[[str], None], log: Callable[[str], None],
                      progress: Callable[[float], None]) -> Path:
    if source.resolve() == output.resolve():
        raise ConversionError("Choose a separate output for the updated NX archive.")
    with _staged_nx_output(output, overwrite, cancel) as archive:
        phase("Copying NX archive")
        copied = 0
        with source.open("rb") as original, archive.open("wb") as target:
            size = max(os.fstat(original.fileno()).st_size, 1)
            while not cancel.is_set() and (block := original.read(8 * 1024 * 1024)):
                target.write(block)
                copied += len(block)
                progress(15 * copied / size)
        phase("Adding updates and DLC")
        _run_writer(["add", archive, *additions], cancel, log, lambda percent: progress(15 + percent * 0.75))
        phase("Verifying updated NX")
        progress(90)
        _run_writer(["verify", archive], cancel, log, progress)
    return output


def convert_game(source: Path, destination: Path, converter: Converter, *, compressed: bool,
                 phase: Callable[[str], None] = lambda _: None,
                 progress: Callable[[float], None] = lambda _: None) -> Path:
    if not compressed:
        return converter.convert(source, destination)
    if converter.options.in_place:
        raise ConversionError("Compressed NX output requires keeping the source file.")

    native_writer()
    destination = destination.resolve()
    output = destination / (source.stem + ".nx")
    if output.exists() and not converter.options.overwrite:
        raise ConversionError(f"Output already exists: {output}")
    destination.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix=".nxconvert-", dir=destination) as temporary:
        decrypted = prepare_nx_source(source, Path(temporary), converter, phase=phase)
        phase("Compressing to NX")
        return pack_decrypted_game((decrypted,), output, overwrite=converter.options.overwrite,
                                   cancel=converter.cancel, log=converter.progress, progress=progress)


def prepare_nx_source(source: Path, staging: Path, converter: Converter, *,
                      phase: Callable[[str], None]) -> Path:
    phase("Decrypting and validating")
    decrypted = converter.convert(source, staging)
    if decrypted.suffix != ".dnsz":
        return decrypted
    phase("Expanding compressed input")
    expanded = decrypted.with_suffix(".dnsp")
    expand_dnsz(decrypted, expanded, converter.cancel)
    decrypted.unlink()
    return expanded

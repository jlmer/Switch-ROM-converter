"""UI-only input planning and conversion events; the CLI engines stay unchanged."""
from __future__ import annotations

from collections import deque
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
import re
import tempfile
import unicodedata
from threading import Event, Lock
from typing import Callable, Optional
from zipfile import BadZipFile, ZipFile, ZipInfo

from .cli import is_game_file
from .converter import ConversionOptions, Converter
from .errors import ConversionCancelled, NxConvertError
from .firmware import FirmwareConversionOptions, FirmwareConverter
from .keys import KeyStore
from .macos_metadata import is_macos_metadata_name
from .nx_output import (
    convert_game, pack_decrypted_game, prepare_nx_source, scan_native_content, scan_nx_base, update_nx_archive,
)

DECRYPTED_SUFFIXES = {".dnsp", ".dxci", ".nx"}
NCA_SUFFIXES = {".nca", ".dnca"}
OUTPUT_SUFFIXES = {".nsp": ".dnsp", ".xci": ".dxci", ".nsz": ".dnsz"}
PERCENT = re.compile(r"progress:\s*(\d+)%", re.I)


@dataclass(frozen=True)
class Job:
    source: Path
    kind: str
    destination: Path
    count: int = 1
    size: int = 0
    compressed: bool = False
    native_content: frozenset[tuple[str, str]] = frozenset()
    companions: tuple[Path, ...] = ()

    @property
    def decrypted(self) -> bool:
        return self.kind == "game" and self.source.suffix.casefold() in DECRYPTED_SUFFIXES

    @property
    def archived(self) -> bool:
        return self.kind == "game" and self.source.suffix.casefold() == ".nx"

    @property
    def label(self) -> str:
        if self.kind != "game":
            return "Firmware"
        return "Game" if self.source.suffix.casefold() == ".nsz" else self.source.suffix[1:].upper()

    @property
    def output(self) -> Path:
        if self.archived:
            return self.destination / (self.source.stem + "-updated.nx")
        if self.kind == "game":
            suffix = ".nx" if self.compressed or self.decrypted else OUTPUT_SUFFIXES[self.source.suffix.casefold()]
            return self.destination / (self.source.stem + suffix)
        return self.destination


@dataclass(frozen=True)
class UiEvent:
    kind: str
    data: dict = field(default_factory=dict)


class UiEventBuffer:
    """Keep control events in order and replace consecutive progress samples."""

    def __init__(self) -> None:
        self._events: deque[UiEvent] = deque()
        self._lock = Lock()

    def put(self, event: UiEvent) -> None:
        with self._lock:
            if event.kind in {"progress", "extract"} and self._events and self._events[-1].kind == event.kind:
                self._events[-1] = event
            else:
                self._events.append(event)

    def pop(self) -> UiEvent | None:
        with self._lock:
            return self._events.popleft() if self._events else None


@dataclass(frozen=True)
class RunOptions:
    prod: Optional[Path]
    title: Optional[Path]
    output: Optional[Path] = None
    in_place: bool = False
    overwrite: bool = False
    compressed: bool = False


@dataclass
class RunResult:
    outputs: list[Path] = field(default_factory=list)
    failures: list[tuple[Path, str]] = field(default_factory=list)
    cancelled: bool = False


def check_cancel(cancel: Event) -> None:
    if cancel.is_set():
        raise ConversionCancelled("Conversion cancelled")


def zip_ncas(archive: ZipFile) -> list[ZipInfo]:
    """Accept nested firmware dumps, but never ambiguous or unsafe member names."""
    members = []
    names = set()
    for info in archive.infolist():
        if info.is_dir():
            continue
        path = PurePosixPath(info.filename.replace("\\", "/"))
        if path.suffix.casefold() not in NCA_SUFFIXES:
            continue
        if path.is_absolute() or ".." in path.parts or any(":" in part for part in path.parts):
            raise NxConvertError("The ZIP contains an invalid NCA path.")
        name = unicodedata.normalize("NFC", path.stem + ".dnca").casefold()
        if name in names:
            raise NxConvertError(f"Two ZIP entries produce the same output: {path.name}")
        if info.flag_bits & 1:
            raise NxConvertError("Password-protected ZIP files are not supported.")
        names.add(name)
        members.append(info)
    if not members:
        raise NxConvertError("The ZIP does not contain firmware .nca or .dnca files.")
    return sorted(members, key=lambda info: info.filename.casefold())


def _is_game_input(path: Path) -> bool:
    return is_game_file(path) or (
        path.suffix.casefold() in DECRYPTED_SUFFIXES and not is_macos_metadata_name(path.name)
    )


def collect_jobs(paths: list[Path], cancel: Event) -> list[Job]:
    """Scan off the UI thread; preserve game subfolders and deduplicate drops."""
    jobs: list[Job] = []
    seen = set()

    def add(job: Job) -> None:
        identity = job.source.resolve()
        if identity not in seen:
            seen.add(identity)
            if job.archived:
                job = replace(job, native_content=scan_nx_base(job.source))
            elif job.decrypted:
                job = replace(job, native_content=scan_native_content(job.source))
            jobs.append(job)

    def visit(folder: Path, root: Path) -> None:
        check_cancel(cancel)
        entries = sorted(folder.iterdir(), key=lambda item: item.name.casefold())
        ncas = [item for item in entries if item.is_file() and not is_macos_metadata_name(item.name) and item.suffix.casefold() in NCA_SUFFIXES]
        games = [item for item in entries if item.is_file() and _is_game_input(item)]
        if ncas and games:
            raise NxConvertError(f"Ambiguous folder: games and firmware are mixed in {folder}")
        if ncas:
            # Use the engine's own validation for output-name collisions.
            sources = FirmwareConverter._source_files(folder)
            add(Job(folder, "firmware", folder.with_name(folder.name + ".decrypted"),
                    len(sources), sum(item.stat().st_size for item in sources)))
        for item in games:
            destination = root.with_name(root.name + ".decrypted") / folder.relative_to(root)
            add(Job(item, "game", destination, size=item.stat().st_size))
        for item in entries:
            if item.is_dir() and not is_macos_metadata_name(item.name) and not item.is_symlink() and not item.name.endswith((".decrypted", ".partial")):
                visit(item, root)

    for raw in paths:
        check_cancel(cancel)
        path = raw.expanduser().resolve()
        before = len(jobs)
        if path.is_dir():
            visit(path, path)
        elif path.is_file() and _is_game_input(path):
            add(Job(path, "game", path.parent, size=path.stat().st_size))
        elif path.is_file() and path.suffix.casefold() == ".zip":
            try:
                with ZipFile(path) as archive:
                    members = zip_ncas(archive)
                    add(Job(path, "zip", path.with_name(path.stem + ".decrypted"),
                            len(members), sum(info.file_size for info in members)))
            except BadZipFile as exc:
                raise NxConvertError(f"Invalid ZIP: {path.name}") from exc
        else:
            raise NxConvertError(f"Unsupported input: {path.name}. Choose a game, a firmware ZIP or a folder.")
        if len(jobs) == before and not any(job.source == path or path in job.source.parents for job in jobs):
            raise NxConvertError(f"No games or firmware found in {path}")
    return jobs


def _group_nx_games(jobs: list[Job]) -> list[Job]:
    # Only associate single-application packages with exactly one queued base.
    bases = {}
    extras = []
    for job in jobs:
        if not (job.decrypted or job.compressed):
            continue
        ids = {app_id for _, app_id in job.native_content}
        if len(ids) != 1:
            continue
        app_id = ids.pop()
        roles = {role for role, _ in job.native_content}
        if "base" in roles:
            bases.setdefault(app_id, []).append(job)
        elif roles <= {"update", "dlc"}:
            extras.append((job, app_id))

    grouped = {}
    attached = set()
    for job, app_id in extras:
        if len(bases.get(app_id, ())) == 1:
            base = bases[app_id][0]
            grouped.setdefault(base.source, []).append(job)
            attached.add(job.source)

    return [
        replace(job, companions=tuple(item.source for item in grouped[job.source]),
                size=job.size + sum(item.size for item in grouped[job.source]))
        if job.source in grouped else job
        for job in jobs if job.source not in attached
    ]


def _needs_nx_grouping(jobs: list[Job]) -> bool:
    nx_jobs = [job for job in jobs if job.compressed]
    return len(nx_jobs) > 1 and any(not job.decrypted for job in nx_jobs)


def _check_outputs(planned: list[Job], inputs: list[Job], *, pending_nx: bool = False) -> None:
    protected = {unicodedata.normalize("NFC", str(path)).casefold()
                 for item in inputs for path in (item.source, *item.source.parents)}
    outputs = {}
    for job in planned:
        if job.archived and not job.companions:
            continue
        output = job.output
        portable_name = unicodedata.normalize("NFC", str(output)).casefold()
        if portable_name in outputs and not (pending_nx and job.compressed and outputs[portable_name].compressed):
            raise NxConvertError(f"Several inputs produce the same output: {output}")
        outputs[portable_name] = job
        if portable_name in protected:
            raise NxConvertError("An output would replace another input in the queue.")


def resolve_jobs(jobs: list[Job], options: RunOptions) -> list[Job]:
    """Resolve destinations, deferring NX collisions until the package roles are known."""
    compressed = options.compressed or any(job.archived for job in jobs)
    jobs = [
        replace(job, compressed=job.decrypted or (compressed and job.kind == "game"))
        for job in jobs
    ]
    pending_nx = _needs_nx_grouping(jobs)
    grouped_jobs = jobs if pending_nx else _group_nx_games(jobs)
    planned = []
    game_root = None
    if options.output:
        game_parents = [str(job.source.parent) for job in grouped_jobs if job.kind == "game"]
        if game_parents:
            import os
            try:
                game_root = Path(os.path.commonpath(game_parents))
            except ValueError:  # Different Windows drives: collision check below still applies.
                pass
    for job in grouped_jobs:
        if options.in_place and (job.compressed or job.kind != "game" or job.source.suffix.casefold() == ".nsz"):
            raise NxConvertError("Replacing input files is only supported for NSP and XCI games.")
        destination = job.destination
        if options.in_place:
            destination = job.source.parent
        elif options.output:
            if job.kind == "game":
                relative = job.source.parent.relative_to(game_root) if game_root else Path()
                destination = options.output / relative
            else:
                destination = options.output / (job.source.stem if job.kind == "zip" else job.source.name)
        resolved = replace(job, destination=destination.resolve())
        if job.kind != "game":
            if resolved.output == job.source or resolved.output in job.source.parents or job.source in resolved.output.parents:
                raise NxConvertError("The firmware output must be outside the input folder.")
        planned.append(resolved)
    _check_outputs(planned, jobs, pending_nx=pending_nx)
    return planned


class _GuiFirmwareConverter(FirmwareConverter):
    """Expose per-NCA boundaries without changing the firmware CLI contract."""
    def __init__(self, *args, unit: Callable, **kwargs):
        super().__init__(*args, **kwargs)
        self.unit = unit
        self.unit_index = 0

    def _decrypt_one(self, source: Path, staging_dir: Path) -> None:
        self.unit_index += 1
        self._nca_converter._done_work = 0
        self._nca_converter._total_work = source.stat().st_size
        self.unit(self.unit_index, source.name, False)
        super()._decrypt_one(source, staging_dir)
        self.unit(self.unit_index, source.name, True)


def _prepare_nx_jobs(jobs: list[Job], keys: KeyStore, staging: ExitStack, cancel: Event,
                     emit: Callable[[UiEvent], None], result: RunResult) -> tuple[list[Job], dict[Path, Path]]:
    pending = [job for job in jobs if job.compressed and not job.decrypted]
    prepared = {}
    scanned = {}
    for index, job in enumerate(pending):
        check_cancel(cancel)
        emit(UiEvent("prepare_nx", {"job": job, "number": index + 1, "count": len(pending)}))

        def log(message: str) -> None:
            match = PERCENT.search(message)
            if match:
                percent = min(float(match.group(1)), 99)
                overall = 60 * (index + percent / 100) / len(pending)
                emit(UiEvent("progress", {"overall": overall, "percent": percent}))
            else:
                emit(UiEvent("log", {"message": message}))

        try:
            job.destination.mkdir(parents=True, exist_ok=True)
            directory = Path(staging.enter_context(
                tempfile.TemporaryDirectory(prefix=".nxconvert-", dir=job.destination)
            ))
            converter = Converter(keys, progress=log, cancel=cancel, options=ConversionOptions())
            decrypted = prepare_nx_source(
                job.source, directory, converter, phase=lambda name: emit(UiEvent("phase", {"name": name}))
            )
            check_cancel(cancel)
            scanned[job.source] = replace(job, native_content=scan_native_content(decrypted))
            prepared[job.source] = decrypted
        except ConversionCancelled:
            raise
        except Exception as exc:
            result.failures.append((job.source, str(exc)))
            log(f"Error: {job.source.name}: {exc}")

    remaining = [scanned.get(job.source, job) for job in jobs
                 if not job.compressed or job.decrypted or job.source in prepared]
    return _group_nx_games(remaining), prepared


def run_jobs(jobs: list[Job], options: RunOptions, cancel: Event,
             emit: Callable[[UiEvent], None], *,
             confirm_overwrite: Callable[[list[Path]], bool] | None = None) -> RunResult:
    """Prepare and run the conversion plan off the UI thread."""
    result = RunResult()
    keys = None
    if any(not job.decrypted for job in jobs):
        if options.prod is None:
            raise NxConvertError("Decryption keys are required for these inputs.")
        keys = KeyStore.load(options.prod, options.title)

    with ExitStack() as staging:
        plan = jobs
        prepared = {}
        preparation = 0
        approved_outputs: set[Path] = set()
        try:
            if _needs_nx_grouping(jobs):
                plan, prepared = _prepare_nx_jobs(jobs, keys, staging, cancel, emit, result)
                _check_outputs(plan, jobs)
                preparation = 60
            check_cancel(cancel)
            emit(UiEvent("plan_resolved", {"jobs": tuple(plan)}))
            if confirm_overwrite and not options.overwrite:
                conflicts = [job.output for job in plan
                             if (not job.archived or job.companions) and job.output.exists()]
                if conflicts:
                    if not confirm_overwrite(conflicts):
                        result.cancelled = True
                        return result
                    approved_outputs.update(conflicts)
        except ConversionCancelled:
            result.cancelled = True
            return result
        return _run_plan(plan, prepared, keys, options, cancel, emit, result, preparation, approved_outputs)


def _run_plan(jobs: list[Job], prepared: dict[Path, Path], keys: KeyStore | None, options: RunOptions,
              cancel: Event, emit: Callable[[UiEvent], None], result: RunResult, preparation: int,
              approved_outputs: set[Path]) -> RunResult:
    total_units = sum(job.count for job in jobs)
    completed_units = 0

    def overall(units: float) -> float:
        return preparation + (100 - preparation) * units / total_units

    for index, job in enumerate(jobs):
        if cancel.is_set():
            result.cancelled = True
            break
        state = {"unit": 1, "name": job.source.name, "percent": 0.0}
        emit(UiEvent("job_start", {"index": index, "job": job}))

        def update(percent: float) -> None:
            state["percent"] = max(state["percent"], min(percent, 100))
            units = completed_units + state["unit"] - 1 + state["percent"] / 100
            emit(UiEvent("progress", {"overall": min(overall(units), 99.9), "percent": state["percent"],
                                      "unit": state["unit"], "count": job.count, "name": state["name"]}))

        def log(message: str) -> None:
            match = PERCENT.search(message)
            if match:
                percent = min(float(match.group(1)), 99)
                update(percent * 0.6 if job.compressed else percent)
            else:
                emit(UiEvent("log", {"message": message}))

        def unit(number: int, name: str, done: bool) -> None:
            state.update(unit=number, name=name, percent=0.0 if not done else 100.0)
            update(state["percent"])
            emit(UiEvent("unit", {"number": number, "count": job.count, "name": name, "done": done}))

        try:
            check_cancel(cancel)
            overwrite = options.overwrite or job.output in approved_outputs
            if job.archived:
                if not job.native_content:
                    raise NxConvertError("Choose a valid NX archive containing one Switch base game.")
                if not job.companions:
                    raise NxConvertError("No matching update or DLC. Queue the add-ons and one base for this game.")
                sources = tuple(prepared.get(path, path) for path in job.companions)
                output = update_nx_archive(
                    job.source, sources, job.output, overwrite=overwrite, cancel=cancel,
                    phase=lambda name: emit(UiEvent("phase", {"name": name})), log=log, progress=update,
                )
            elif job.decrypted or job.source in prepared:
                emit(UiEvent("phase", {"name": "Compressing to NX"}))
                if job.native_content and not any(role == "base" for role, _ in job.native_content):
                    raise NxConvertError("This update or DLC requires a base game. Queue exactly one matching base game or NX archive.")
                if job.companions:
                    log("Packing with: " + ", ".join(path.name for path in job.companions))
                sources = tuple(prepared.get(path, path) for path in (job.source, *job.companions))
                output = pack_decrypted_game(sources, job.output, overwrite=overwrite,
                                             cancel=cancel, log=log, progress=update)
            elif job.kind == "game":
                unit(1, job.source.name, False)
                converter = Converter(keys, progress=log, cancel=cancel,
                                      options=ConversionOptions(in_place=options.in_place, overwrite=overwrite))
                output = convert_game(
                    job.source, job.destination, converter, compressed=job.compressed,
                    phase=lambda name: emit(UiEvent("phase", {"name": name})),
                    progress=lambda percent: update(60 + percent * 0.39),
                )
            else:
                converter = _GuiFirmwareConverter(keys, progress=log, cancel=cancel, unit=unit,
                                                  options=FirmwareConversionOptions(overwrite=overwrite))
                if job.kind == "zip":
                    job.destination.parent.mkdir(parents=True, exist_ok=True)
                    with tempfile.TemporaryDirectory(prefix=".switch-rom-firmware-", dir=job.destination.parent) as temporary:
                        extracted = Path(temporary)
                        with ZipFile(job.source) as archive:
                            members = zip_ncas(archive)
                            total_bytes = sum(info.file_size for info in members)
                            done_bytes = 0
                            for member in members:
                                check_cancel(cancel)
                                name = PurePosixPath(member.filename.replace("\\", "/")).name
                                emit(UiEvent("log", {"message": f"Extracting: {name}"}))
                                # Only NCA basenames are written into our temporary directory.
                                with archive.open(member) as source, (extracted / name).open("wb") as target:
                                    while True:
                                        check_cancel(cancel)
                                        block = source.read(1024 * 1024)
                                        if not block:
                                            break
                                        target.write(block)
                                        done_bytes += len(block)
                                        emit(UiEvent("extract", {"percent": done_bytes * 100 / max(total_bytes, 1)}))
                        output = converter.convert(extracted, job.destination)
                else:
                    output = converter.convert(job.source, job.destination)
            result.outputs.append(output)
            completed_units += job.count
            emit(UiEvent("job_done", {"index": index, "output": output, "overall": overall(completed_units)}))
        except ConversionCancelled:
            result.cancelled = True
            emit(UiEvent("job_cancelled", {"index": index}))
            break
        except Exception as exc:
            result.failures.append((job.source, str(exc)))
            completed_units += job.count
            emit(UiEvent("job_error", {"index": index, "message": str(exc), "overall": overall(completed_units)}))
    return result

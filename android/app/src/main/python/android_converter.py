"""Android adapter for the desktop converter and its bundled Rust writer."""

from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from zipfile import ZipFile
import re

from nxconvert.converter import ConversionOptions, Converter
from nxconvert.errors import ConversionCancelled, ConversionError
from nxconvert.firmware import FirmwareConverter
from nxconvert.gui_workflow import zip_ncas
from nxconvert.keys import KeyStore
from nxconvert import nx_output

_DECRYPTED_SUFFIXES = {".dnsp", ".dxci"}
_PERCENT = re.compile(r"progress:\s*(\d+)%", re.I)


class Cancellation:
    def __init__(self, callback):
        self.callback = callback

    def is_set(self):
        return self.callback.isCancelled()

    def wait(self, timeout):
        return self.callback.waitForCancellation(round(timeout * 1000))


def convert_firmware(source, target, keys, cancel, log):
    converter = FirmwareConverter(keys, cancel=cancel, progress=log)
    if source.is_dir():
        return converter.convert(source, target)
    with TemporaryDirectory(prefix="firmware-", dir=target.parent.parent) as temp:
        extracted = Path(temp)
        with ZipFile(source) as archive:
            for member in zip_ncas(archive):
                name = PurePosixPath(member.filename.replace("\\", "/")).name
                with archive.open(member) as input_file, (extracted / name).open("wb") as output_file:
                    while block := input_file.read(1024 * 1024):
                        if cancel.is_set():
                            raise ConversionCancelled("Conversion cancelled")
                        output_file.write(block)
        return converter.convert(extracted, target)


def convert_batch(sources, output_dir, prod, title, compressed, writer, callback, private_inputs=False):
    nx_output.native_writer = lambda: Path(writer)
    cancel = Cancellation(callback)
    paths = [Path(source) for source in sources]
    only_decrypted = all(path.is_file() and path.suffix.casefold() in _DECRYPTED_SUFFIXES for path in paths)
    if not only_decrypted and not prod:
        raise ConversionError("Choose prod.keys to convert the encrypted inputs.")
    keys = KeyStore() if only_decrypted else KeyStore.load(Path(prod), Path(title) if title else None)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    grouped = compressed or any(path.suffix.casefold() in _DECRYPTED_SUFFIXES for path in paths)
    decrypt_end = 63 if grouped else 83
    prepared = {}
    results = []

    for index, src in enumerate(paths):
        source_output = output_dir / str(index)
        step = f"Decrypting file {index + 1} of {len(paths)}"

        def log(message):
            match = _PERCENT.search(message)
            if match:
                finished = (index + int(match[1]) / 100) / len(paths)
                callback.report(step, 30 + finished * (decrypt_end - 30))

        converter = Converter(keys, progress=log, cancel=cancel, options=ConversionOptions(in_place=private_inputs))
        callback.report(step, 30 + index * (decrypt_end - 30) / len(paths))
        try:
            if src.is_dir() or src.suffix.casefold() == ".zip":
                callback.report("Converting firmware to DNCA", -1.0)
                firmware = convert_firmware(src, source_output / "firmware", keys, cancel, log)
                results.append((index, str(firmware), []))
            elif src.suffix.casefold() in _DECRYPTED_SUFFIXES:
                prepared[index] = src
            elif grouped:
                prepared[index] = converter.convert(src, source_output)
            else:
                result = converter.convert(src, source_output)
                results.append((index, str(result), [index]))
        except ConversionCancelled:
            raise
        except Exception as error:
            callback.warn(index, str(error))

    if grouped:
        callback.report("Matching game, updates and DLC", 63.0)
        groups = {}
        for index, path in prepared.items():
            if cancel.is_set():
                raise ConversionCancelled("Conversion cancelled")
            try:
                content = nx_output.scan_native_content(path)
            except Exception as error:
                callback.warn(index, str(error))
                continue
            ids = {app for _, app in content}
            roles = {role for role, _ in content}
            if len(ids) != 1 or not roles <= {"base", "update", "dlc"}:
                callback.warn(index, "Could not identify one game in this file.")
                continue
            groups.setdefault(ids.pop(), {})[index] = roles

        for group_number, group in enumerate(groups.values()):
            bases = [index for index, roles in group.items() if "base" in roles]
            if len(bases) != 1:
                reason = "Base game is missing." if not bases else "More than one base game was selected for this title."
                for index in group:
                    callback.warn(index, reason)
                continue
            base = bases[0]
            rows = "\n".join(f"{index}:{role}" for role in ("update", "dlc")
                             for index, roles in group.items() if role in roles)
            callback.showGroup(base, rows)
            sources = (prepared[base], *(prepared[index] for index in group if index != base))
            try:
                archive = nx_output.pack_decrypted_game(
                    sources, output_dir / f"game-{base}.nx", overwrite=False, cancel=cancel,
                    log=lambda _: None, progress=lambda percent: callback.report(
                        "Compressing to NX", 64 + (group_number + percent / 100) * 19 / len(groups)
                    ),
                )
                results.append((base, str(archive), list(group)))
            except ConversionCancelled:
                raise
            except Exception as error:
                callback.warn(base, str(error))

        for index, path in prepared.items():
            if path != paths[index]:
                path.unlink()

    return results

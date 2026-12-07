"""End-to-end check of the packaged UI with generated games and keys."""
from collections.abc import Iterable
from pathlib import Path
from tempfile import TemporaryDirectory
import shutil
import struct
import subprocess
from time import monotonic, sleep
from types import SimpleNamespace

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import zstandard

from .converter import Converter
from .crypto import nintendo_tweak
from .formats import NCA_HEADER_SIZE, parse_nca_header, parse_pfs0
from .ncz_dnsz import NCZ_PREFIX_SIZE, NCZ_SECTION
from .gui import NX_FORMAT, RAW_FORMAT, SwitchRomConverterApp, _new_root
from .gui_workflow import UiEvent, collect_jobs
from .keys import KeyStore
from .nx_output import native_writer


def _make_nsz(source: Path, destination: Path) -> None:
    data = source.read_bytes()
    strings = bytearray()
    table = bytearray()
    payload = bytearray()
    encoded = False
    entries = parse_pfs0(data).entries
    for entry in entries:
        name = entry.name
        body = data[entry.absolute_offset:entry.absolute_offset + entry.size]
        if not encoded and name.endswith(".nca") and len(body) > NCZ_PREFIX_SIZE:
            header, _ = parse_nca_header(body[:0xC00])
            if any(section.offset <= NCZ_PREFIX_SIZE and section.offset + section.size == len(body)
                   for section in header.fs_entries):
                rest = body[NCZ_PREFIX_SIZE:]
                body = (body[:NCZ_PREFIX_SIZE] + b"NCZSECTN" + struct.pack("<Q", 1)
                        + NCZ_SECTION.pack(NCZ_PREFIX_SIZE, len(rest), 1, 0, bytes(16), bytes(16))
                        + zstandard.ZstdCompressor().compress(rest))
                name = Path(name).with_suffix(".ncz").name
                encoded = True
        table.extend(struct.pack("<QQII", len(payload), len(body), len(strings), 0))
        strings.extend(name.encode("ascii") + b"\0")
        payload.extend(body)
    if not encoded:
        raise RuntimeError("The synthetic package has no suitable NCZ member.")
    strings.extend(bytes(-(0x10 + len(table) + len(strings)) % 16))
    destination.write_bytes(struct.pack("<4sIII", b"PFS0", len(entries), len(strings), 0) + table + strings + payload)


def _encrypt_container_headers(data: bytearray, offsets: Iterable[int], destination: Path, header_key: bytes) -> None:
    for start in offsets:
        data[start + 0x200:start + 0x204] = b"NCA3"
        for sector in range(NCA_HEADER_SIZE // 0x200):
            offset = start + sector * 0x200
            cipher = Cipher(algorithms.AES(header_key), modes.XTS(nintendo_tweak(sector))).encryptor()
            data[offset:offset + 0x200] = cipher.update(bytes(data[offset:offset + 0x200])) + cipher.finalize()
    destination.write_bytes(data)


def _encrypt_nsp_headers(source: Path, destination: Path, header_key: bytes) -> None:
    data = bytearray(source.read_bytes())
    offsets = (entry.absolute_offset for entry in parse_pfs0(data).entries)
    _encrypt_container_headers(data, offsets, destination, header_key)


def _nx_command(*args: str | Path, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run([str(native_writer()), *map(str, args)], capture_output=True, text=True, check=check,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def _verify_group_content(output: Path, roles: set[str]) -> None:
    contents = _nx_command("contents", output).stdout
    snapshots = [line for line in contents.splitlines() if line.startswith("@SNAPSHOT\t")]
    if len(snapshots) != len(roles) or {line.split("\t")[2] for line in snapshots} != roles:
        raise RuntimeError(f"Unexpected snapshots in {output.name}: {snapshots}")


def _verify_nx_add(directory: Path, base: Path, update: Path, dlc: Path, unrelated_update: Path) -> None:
    archive = directory / "Add content.nx"
    _nx_command("pack", base, archive)
    _verify_group_content(archive, {"base"})

    _nx_command("add", archive, update, dlc)
    _verify_group_content(archive, {"base", "update", "dlc"})
    _nx_command("verify", archive)

    saved = archive.read_bytes()
    duplicate = _nx_command("add", archive, update, dlc)
    if duplicate.stdout.count("@SKIPPED\t") != 2 or archive.read_bytes() != saved:
        raise RuntimeError("Adding the same update and DLC again must leave the archive unchanged.")

    rejected = _nx_command("add", archive, unrelated_update, check=False)
    if (rejected.returncode == 0 or "native base version is missing or ambiguous" not in rejected.stderr
            or archive.read_bytes() != saved):
        raise RuntimeError(f"Expected a missing matching base and an unchanged archive: {rejected.stderr}")
    _nx_command("verify", archive)


def _verify_legacy_conversion(directory: Path, fixture: Path, header_key: bytes, prod: Path) -> None:
    # Legacy outputs cannot encode the original hash bytes of unused NCA sections (issue #3).
    original = fixture.read_bytes()
    converter = Converter(KeyStore.load(prod))
    collect = converter._collect_xci if fixture.suffix == ".xci" else converter._collect_nsp
    _, ncas = collect(original)
    offsets = [nca.offset for nca in ncas]
    offset = offsets[0]
    header, _ = parse_nca_header(original[offset:offset + NCA_HEADER_SIZE])
    unused = next(i for i, section in enumerate(header.fs_entries) if section.start_sector == section.end_sector)

    first = directory / f"First original{fixture.suffix}"
    second = directory / f"Second original{fixture.suffix}"
    _encrypt_container_headers(bytearray(original), offsets, first, header_key)
    variant = bytearray(original)
    variant[offset + 0x280 + 32 * unused] ^= 1
    _encrypt_container_headers(variant, offsets, second, header_key)
    first_output = converter.convert(first, directory)
    second_output = converter.convert(second, directory)
    if first.read_bytes() == second.read_bytes() or first_output.read_bytes() != second_output.read_bytes():
        raise RuntimeError(f"Expected distinct originals to have identical legacy {first_output.suffix} output.")


def run(fixtures: Path) -> None:
    fixtures = fixtures.resolve()
    key_dir = fixtures / "synthetic-keys"
    key_dir.mkdir(exist_ok=True)
    prod = key_dir / "prod.keys"
    title = key_dir / "title.keys"
    header_key = bytes(range(32))
    prod.write_text(f"header_key = {header_key.hex()}\n", encoding="ascii")
    title.write_text("02" * 16 + " = " + "03" * 16 + "\n", encoding="ascii")
    sources = [fixtures / "Synthetic Game.nsp", fixtures / "Synthetic Card.xci", fixtures / "Synthetic Compressed.nsz"]
    _make_nsz(sources[0], sources[2])

    class TestApp(SwitchRomConverterApp):
        def _load_settings(self):
            pass

        def _discover_keys(self):
            pass

        def _save_settings(self):
            pass

    root, dnd = _new_root()
    try:
        if not dnd:
            raise RuntimeError(f"Native drag-and-drop could not load with Tcl {root.tk.call('info', 'patchlevel')}.")
        app = TestApp(root, dnd)
        def wait_for_worker():
            deadline = monotonic() + 60
            while app.busy and monotonic() < deadline:
                root.update()
                sleep(0.02)

        def verify_results(outputs):
            if app.busy or app.jobs or app.current_step != "results":
                raise RuntimeError(f"Conversion failed: {app.notice.get()} {list(app.logs)}")
            if not all(path.is_file() for path in outputs):
                raise RuntimeError("The reported outputs are missing.")
            text = app.result_list.get("1.0", "end")
            for path in outputs:
                if path.name not in text:
                    raise RuntimeError("An output is missing from the results list.")
                if path.suffix == ".nx":
                    _nx_command("verify", path)
            app.back_button.invoke()
            if app.current_step != "drop" or app.actions is not None:
                raise RuntimeError("The back button did not return to the drop view without a footer.")

        root.update()
        if app.current_step != "keys" or app._keys_ready():
            raise RuntimeError("The app must ask for keys at startup when they are missing.")
        if app.actions is not None:
            raise RuntimeError("The startup key cards must not be clipped by an empty action area.")
        app._on_drop(SimpleNamespace(data="{" + str(sources[0]) + "}"))
        if app.current_step != "keys" or app.jobs:
            raise RuntimeError("Encrypted inputs must wait for keys on the setup screen.")
        keys_event = SimpleNamespace(data=" ".join("{" + str(path) + "}" for path in (prod, title)))
        app._on_drop(keys_event)
        root.update()
        if app.current_step != "drop" or not app._keys_ready() or app.actions is not None:
            raise RuntimeError("Dropping valid keys must open the converter without a footer.")
        if not app.brand_logo.winfo_ismapped() or app.brand_logo.winfo_rootx() >= app.brand_title.winfo_rootx():
            raise RuntimeError("The app logo must appear to the left of the title.")
        if not app.start_button.winfo_ismapped() or app.start_button.cget("state") != "disabled":
            raise RuntimeError("The Convert button must be visible and disabled with an empty queue.")
        option = app.replace_label
        picker = app.format_group
        option_mid_y = option.winfo_rooty() + option.winfo_height() / 2
        picker_mid_y = picker.winfo_rooty() + picker.winfo_height() / 2
        if abs(option_mid_y - picker_mid_y) > 3 or option.winfo_rootx() + option.winfo_width() > picker.winfo_rootx():
            raise RuntimeError("Replace input files and the format button must fit on the same row.")
        if app.keys_button.cget("text") != "Keys ✓":
            raise RuntimeError("Validated keys must show a check mark on the Keys button.")
        app.keys_button.invoke()
        deadline = monotonic() + 1.7
        while monotonic() < deadline:
            root.update()
            sleep(0.02)
        if app.current_step != "keys":
            raise RuntimeError("The manually opened Keys screen must stay open.")
        app._on_drop(keys_event)
        if app.current_step != "keys":
            raise RuntimeError("Dropping keys on the management screen must keep it open.")
        app.actions.winfo_children()[0].invoke()
        root.update()
        if app.current_step != "drop":
            raise RuntimeError("Back to converter must close the Keys screen.")
        for choice, suffixes in ((RAW_FORMAT, (".dnsp", ".dxci", ".dnsz")), (NX_FORMAT, (".nx", ".nx", ".nx"))):
            root.update()
            if not all(button.winfo_ismapped() for button in app.format_buttons.values()):
                raise RuntimeError("Both format options must be visible without opening a menu.")
            windows = set(root.winfo_children())
            app.format_buttons[choice].invoke()
            root.update()
            if app.output_format.get() != choice or set(root.winfo_children()) != windows:
                raise RuntimeError("Clicking a format must select it inline.")
            compressed = choice == NX_FORMAT
            if bool(app.format_hint.winfo_manager()) != compressed:
                raise RuntimeError("The format guidance must only take space when relevant.")
            directory = fixtures / ("compressed" if choice.startswith("Compressed") else "normal")
            directory.mkdir(exist_ok=True)
            inputs = [directory / source.name for source in sources]
            for source, path in zip(sources, inputs):
                shutil.copyfile(source, path)
            outputs = [path.with_suffix(suffix) for path, suffix in zip(inputs, suffixes)]
            for output in outputs:
                output.unlink(missing_ok=True)
            app._handle(UiEvent("scanned", {"jobs": collect_jobs(inputs, app.cancel)}))
            root.update()
            button = app.start_button
            if app.busy or button.cget("state") != "normal":
                raise RuntimeError("The scanned files must wait for the enabled Convert button.")
            if button.winfo_rooty() <= app.drop_canvas.winfo_rooty() or button.winfo_width() < app.drop_canvas.winfo_width() - 2:
                raise RuntimeError("The Convert button must span the width below the drop area.")
            button.invoke()
            wait_for_worker()
            verify_results(outputs)

        app.key_paths = dict.fromkeys(app.key_paths, "")
        app.output_format.set(RAW_FORMAT)
        decrypted = [fixtures / "normal" / source.with_suffix(suffix).name
                     for source, suffix in zip(sources, (".dnsp", ".dxci"))]
        original_bytes = [source.read_bytes() for source in decrypted]
        outputs = [source.with_suffix(".nx") for source in decrypted]
        for output in outputs:
            output.unlink(missing_ok=True)
        event = SimpleNamespace(data=" ".join("{" + str(path) + "}" for path in decrypted))
        app._show_keys()
        app._on_drop(event)
        wait_for_worker()
        if len(app.jobs) != 2 or any(path.exists() for path in outputs):
            raise RuntimeError("Decrypted games must queue on drop and wait for Convert.")
        if (any(button.cget("state") != "disabled" for button in app.format_buttons.values())
                or "updates and DLC" not in app.format_hint.cget("text")):
            raise RuntimeError("The fixed NX format and guidance must be visible for decrypted games.")
        app._start()
        wait_for_worker()
        verify_results(outputs)
        if [source.read_bytes() for source in decrypted] != original_bytes:
            raise RuntimeError("The decrypted sources were changed.")
        invalid = fixtures / "normal" / "Invalid.dnsp"
        invalid.write_bytes(b"invalid")
        outputs[0].unlink()
        app._on_drop(SimpleNamespace(data="{" + str(decrypted[0]) + "} {" + str(invalid) + "}"))
        wait_for_worker()
        app._start()
        wait_for_worker()
        if app.current_step != "results" or [job.source for job in app.jobs] != [invalid]:
            raise RuntimeError("Only failed items should remain in the queue.")
        result_text = app.result_list.get("1.0", "end")
        if f"✓  {outputs[0].name}" not in result_text or "✕  Invalid.dnsp" not in result_text:
            raise RuntimeError("The results must distinguish successful and failed inputs.")
        app.back_button.invoke()
        app._clear_jobs()
        update = fixtures / "Synthetic Update.dnsp"
        grouped_output = outputs[0]
        grouped_output.unlink()
        app._on_drop(SimpleNamespace(data="{" + str(update) + "}"))
        wait_for_worker()
        app._start()
        wait_for_worker()
        if "requires a base game" not in app.result_list.get("1.0", "end"):
            raise RuntimeError("An update-only batch should explain that a base game is required.")
        app.back_button.invoke()
        dlc = fixtures / "Synthetic DLC.dnsp"
        app._on_drop(SimpleNamespace(data="{" + str(decrypted[0]) + "} {" + str(dlc) + "}"))
        wait_for_worker()
        app._start()
        wait_for_worker()
        verify_results([grouped_output])
        _verify_group_content(grouped_output, {"base", "update", "dlc"})

        app._on_drop(keys_event)
        root.update()
        app.format_buttons[NX_FORMAT].invoke()
        directory = fixtures / "combined"
        directory.mkdir(exist_ok=True)
        for base in sources[:2]:
            base_input = directory / base.name
            update_input = directory / update.with_suffix(".nsp").name
            dlc_input = directory / dlc.name
            if base.suffix == ".xci":
                update_input = base_input.with_suffix(".nsp")
                shutil.copyfile(base, base_input)
            else:
                _encrypt_nsp_headers(base, base_input, header_key)
            _encrypt_nsp_headers(update, update_input, header_key)
            shutil.copyfile(dlc, dlc_input)
            output = base_input.with_suffix(".nx")
            output.unlink(missing_ok=True)
            update_output = update_input.with_suffix(".nx")
            if update_output != output:
                update_output.write_bytes(b"existing output")
            dlc_output = dlc_input.with_suffix(".nx")
            dlc_output.unlink(missing_ok=True)

            inputs = (update_input, dlc_input, base_input)
            app._on_drop(SimpleNamespace(data=" ".join("{" + str(path) + "}" for path in inputs)))
            wait_for_worker()
            app.start_button.invoke()
            wait_for_worker()
            verify_results([output])
            _verify_group_content(output, {"base", "update", "dlc"})
            if update_output != output and update_output.read_bytes() != b"existing output":
                raise RuntimeError("The grouped update must leave its existing separate NX archive untouched.")
            if dlc_output.exists():
                raise RuntimeError("The grouped DLC must not produce a separate NX archive.")

        # Exercise the folder drop and keep an orphan update queued (issue #1).
        with TemporaryDirectory(dir=fixtures) as temporary:
            work = Path(temporary).resolve()
            library = work / "Library"
            for folder in ("games", "patches", "extras"):
                (library / folder).mkdir(parents=True)
            blue = library / "games" / "Blue.nsp"
            red = library / "games" / "Red.nsp"
            orphan = library / "patches" / "Orphan.nsp"
            unrelated_update = fixtures / "Synthetic Other Update.nsp"
            for fixture, path in (
                (sources[0], blue),
                (fixtures / "Synthetic Other Game.nsp", red),
                (update, library / "patches" / "Second patch.nsp"),
                (unrelated_update, library / "patches" / "First patch.nsp"),
                (fixtures / "Synthetic Orphan Update.nsp", orphan),
            ):
                _encrypt_nsp_headers(fixture, path, header_key)
            shutil.copyfile(dlc, library / "extras" / "Bonus.dnsp")
            app._on_drop(SimpleNamespace(data="{" + str(library) + "}"))
            wait_for_worker()
            app.start_button.invoke()
            wait_for_worker()
            if app.busy or app.current_step != "results" or [job.source for job in app.jobs] != [orphan]:
                raise RuntimeError(f"Only the orphan update should remain queued: {list(app.logs)}")

            output_root = work / "Library.decrypted"
            expected = {
                output_root / "games" / "Blue.nx": {"base", "update", "dlc"},
                output_root / "games" / "Red.nx": {"base", "update"},
            }
            if set(output_root.rglob("*.nx")) != set(expected):
                raise RuntimeError("The folder must produce exactly one NX per matching base game.")
            for archive, roles in expected.items():
                _verify_group_content(archive, roles)
                _nx_command("verify", archive)

            # Drop an existing NX and encrypted update through the GUI while Raw is selected.
            app.back_button.invoke()
            app._clear_jobs()
            app.format_buttons[RAW_FORMAT].invoke()
            archive = work / "Existing game.nx"
            _nx_command("pack", decrypted[0], archive)
            original = archive.read_bytes()
            encrypted_update = work / "Extra update.nsp"
            _encrypt_nsp_headers(update, encrypted_update, header_key)
            inputs = (encrypted_update, archive, dlc)
            app._on_drop(SimpleNamespace(data=" ".join("{" + str(path) + "}" for path in inputs)))
            wait_for_worker()
            if any(button.cget("state") != "disabled" for button in app.format_buttons.values()):
                raise RuntimeError("An existing NX must switch the queue to the fixed NX format.")
            app.start_button.invoke()
            wait_for_worker()
            updated = work / "Existing game-updated.nx"
            verify_results([updated])
            _verify_group_content(updated, {"base", "update", "dlc"})
            if archive.read_bytes() != original or encrypted_update.with_suffix(".nx").exists():
                raise RuntimeError("An NX update must preserve the original and publish only the updated archive.")

            # A folder with already decrypted add-ons can update an NX without keys.
            app.key_paths = dict.fromkeys(app.key_paths, "")
            app._show_keys()
            inputs = (archive, update, dlc)
            updated.unlink()
            app._on_drop(SimpleNamespace(data=" ".join("{" + str(path) + "}" for path in inputs)))
            wait_for_worker()
            app.start_button.invoke()
            wait_for_worker()
            verify_results([updated])
            _verify_group_content(updated, {"base", "update", "dlc"})

            # The native writer can extend an NX with separately decrypted inputs.
            _verify_nx_add(work, decrypted[0], update, dlc, unrelated_update)
            for source in sources[:2]:
                _verify_legacy_conversion(work, source, header_key, prod)

        (fixtures / "passed").touch()
    finally:
        root.destroy()

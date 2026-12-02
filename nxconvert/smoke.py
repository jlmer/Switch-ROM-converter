"""End-to-end check of the packaged UI with generated games and keys."""
from pathlib import Path
import shutil
import struct
import subprocess
from time import monotonic, sleep
from types import SimpleNamespace

import zstandard

from .formats import parse_nca_header, parse_pfs0
from .ncz_dnsz import NCZ_PREFIX_SIZE, NCZ_SECTION
from .gui import NX_FORMAT, RAW_FORMAT, SwitchRomConverterApp, _new_root
from .gui_workflow import UiEvent, collect_jobs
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


def run(fixtures: Path) -> None:
    fixtures = fixtures.resolve()
    key_dir = fixtures / "synthetic-keys"
    key_dir.mkdir(exist_ok=True)
    prod = key_dir / "prod.keys"
    title = key_dir / "title.keys"
    prod.write_text("header_key = " + "01" * 32 + "\n", encoding="ascii")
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
                    subprocess.run([str(native_writer()), "verify", str(path)], capture_output=True, check=True,
                                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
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
        content = subprocess.run([str(native_writer()), "contents", str(grouped_output)], capture_output=True,
                                 text=True, check=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        snapshots = [line for line in content.stdout.splitlines() if line.startswith("@SNAPSHOT\t")]
        if {line.split("\t")[2] for line in snapshots} != {"base", "update", "dlc"}:
            raise RuntimeError("The archive must contain the base, update and DLC snapshots.")
        (fixtures / "passed").touch()
    finally:
        root.destroy()

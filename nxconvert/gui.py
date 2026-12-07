"""Switch ROM Converter: a responsive desktop front-end for the CLI engines."""
from __future__ import annotations

from base64 import b64encode
from collections import deque
from io import BytesIO
import json
import os
from pathlib import Path
import queue
import sys
from threading import Event, Thread
from time import monotonic
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from PIL import Image

try:
    import customtkinter as ctk
except ImportError:
    ctk = None
try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
except ImportError:
    DND_FILES = None
    TkinterDnD = None

from .errors import NxConvertError
from .keys import KeyStore, parse_key_file
from .gui_workflow import DECRYPTED_SUFFIXES, Job, RunOptions, RunResult, UiEvent, UiEventBuffer, collect_jobs, resolve_jobs, run_jobs

LOGO_PATH = Path(__file__).with_name("assets") / "logo.png"
RAW_FORMAT = "Raw"
NX_FORMAT = "Compressed (NX)"

BG, CARD, TEXT, MUTED = "#DDE6EE", "#F8FBFD", "#172D40", "#4C6276"
BORDER, BLUE, PALE, GREEN, RED = "#CEDBE5", "#0B5F73", "#EAF2F6", "#17734D", "#A82D43"


def _key_roots():
    module = Path(__file__).resolve().parent
    appdata = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    local = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    exe = Path(sys.executable).resolve()
    # Frozen macOS bundle: <dir>/X.app/Contents/MacOS/X -> look beside the .app (and one level up).
    bundle_dirs = tuple(p.parent for p in exe.parents if p.suffix == ".app")
    bundle_dirs += tuple(p.parent for p in bundle_dirs)
    appimage = os.environ.get("APPIMAGE") if sys.platform == "linux" else None
    appimage_dirs = (Path(appimage).resolve().parent,) if appimage else ()
    return (Path.cwd(), *appimage_dirs, *bundle_dirs, module, module.parent.parent, exe.parent,
            Path.home() / ".switch",
            Path.home() / ".local" / "share" / "eden", appdata / "eden",
            appdata / "yuzu", appdata / "Ryujinx" / "system", local / "eden")


def _default_key_path(name, extra_roots=()):
    for root in (*extra_roots, *_key_roots()):
        for path in (root / name, root / "keys" / name):
            if path.is_file():
                return path
    return None


def _settings_file():
    if sys.platform == "darwin":
        root = Path.home() / "Library" / "Application Support" / "Switch ROM Converter"
    elif sys.platform == "win32":
        root = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming")) / "Switch ROM Converter"
    else:
        root = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "switch-rom-converter"
    return root / ".switch-rom-converter.json"


def _new_root():
    # Use the visual backend's root too, so its widgets and window scale together.
    root = ctk.CTk() if ctk is not None else tk.Tk()
    if TkinterDnD is not None:
        try:
            root.TkdndVersion = TkinterDnD._require(root)
            return root, True
        except (tk.TclError, RuntimeError):
            pass
    return root, False


def format_size(size):
    value = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} {unit}"
        value /= 1024
    return ""


class SwitchRomConverterApp:
    def __init__(self, root, dnd_available):
        self.root, self.dnd_available = root, dnd_available
        self.modern = ctk is not None
        self.events = UiEventBuffer()
        self.cancel = Event()
        self.worker = None
        self.busy = self.closing = False
        self.current_step = "keys"
        self.opened_converter = False
        self.editing_keys = False
        self.jobs: list[Job] = []
        self.logs = deque(maxlen=250)
        self.logs_dirty = False
        self.key_paths = {"prod.keys": "", "title.keys": ""}
        self.key_status = {}
        self.settings_path = _settings_file()
        self.output_format = tk.StringVar(root, value=RAW_FORMAT)
        self.in_place = tk.BooleanVar(root, value=False)
        self.notice = tk.StringVar(root)
        self.overall = tk.DoubleVar(root, value=0)
        self.current = tk.DoubleVar(root, value=0)
        self.overall_text = tk.StringVar(root, value="0 %")
        self.current_text = tk.StringVar(root, value="Preparing…")
        self.item_name = tk.StringVar(root)
        self.job_name = tk.StringVar(root)
        self.phase = tk.StringVar(root, value="Preparing")
        self.detail_visible = False
        root.title("Switch ROM Converter")
        root.geometry("490x490")
        root.minsize(490, 490)
        root.configure(background=BG)
        root.protocol("WM_DELETE_WINDOW", self._close)
        if self.modern:
            ctk.set_appearance_mode("light")
        self._style()
        self._shell()
        self._load_settings()
        self._discover_keys()
        self._validate_keys()
        self._show_drop() if self._keys_ready() else self._show_keys()
        root.bind("<Control-o>", lambda _e: self._browse_files() if self.current_step == "drop" and not self.busy else None)
        root.bind("<Escape>", lambda _e: self._cancel() if self.busy else None)
        root.after(50, self._poll)
        root.after(1500, self._watch_keys)

    def _style(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure("Blue.Horizontal.TProgressbar", troughcolor=BORDER, background=BLUE,
                        borderwidth=0, lightcolor=BLUE, darkcolor=BLUE)

    def _frame(self, parent, color=CARD, border=False, **kwargs):
        if self.modern:
            return ctk.CTkFrame(parent, fg_color=color, corner_radius=16,
                                border_width=1 if border else 0, border_color=BORDER, **kwargs)
        return tk.Frame(parent, bg=color, highlightthickness=1 if border else 0,
                        highlightbackground=BORDER, **kwargs)

    def _label(self, parent, text="", size=14, bold=False, color=TEXT, bg=CARD, **kwargs):
        if self.modern:
            kwargs.setdefault("height", size + 4)
            return ctk.CTkLabel(parent, text=text, font=("Segoe UI", size, "bold" if bold else "normal"),
                                text_color=color, fg_color=bg, **kwargs)
        return tk.Label(parent, text=text, font=("Segoe UI", -size, "bold" if bold else "normal"),
                        fg=color, bg=bg, **kwargs)

    def _button(self, parent, text, command, primary=False, *, font_size=14, **kwargs):
        height = kwargs.pop("height", 40)
        if self.modern:
            return ctk.CTkButton(parent, text=text, command=command, height=height, corner_radius=10,
                                fg_color=BLUE if primary else PALE,
                                hover_color="#08495B" if primary else "#D8E9EF",
                                text_color="white" if primary else TEXT,
                                font=("Segoe UI", font_size, "bold" if primary else "normal"), **kwargs)
        kwargs.pop("width", None)
        return tk.Button(parent, text=text, command=command, relief="flat", bd=0, padx=15, pady=10,
                         bg=BLUE if primary else PALE, fg="white" if primary else TEXT,
                         activebackground="#08495B" if primary else "#D8E9EF", cursor="hand2",
                         font=("Segoe UI", -font_size, "bold" if primary else "normal"), **kwargs)

    def _shell(self):
        shell = self._frame(self.root, BG)
        shell.pack(fill="both", expand=True)
        self.body = self._frame(shell, CARD)
        self.body.pack(fill="both", expand=True)
        with Image.open(LOGO_PATH) as file:
            logo = file.convert("RGBA")
        self.window_icons = {}
        for size in (512, 128, 48, 32, 16):
            image = logo.resize((size, size), Image.Resampling.LANCZOS)
            with BytesIO() as png:
                image.save(png, format="PNG")
                self.window_icons[size] = tk.PhotoImage(master=self.root, data=b64encode(png.getvalue()), format="png")
        # Mark the icon as custom so CTk's delayed Windows icon cannot replace it.
        self.root.iconbitmap()
        self.root.iconphoto(True, *self.window_icons.values())

    def _brand_header(self, parent, *, show_keys):
        header = self._frame(parent)
        header.pack(fill="x", pady=(1, 15))
        if show_keys:
            self.keys_button = self._button(header, "Keys", self._open_key_settings, width=70, height=28)
            self.keys_button.pack(side="right", anchor="n")

        self.brand_logo = tk.Label(header, image=self.window_icons[48], bg=CARD, bd=0, highlightthickness=0)
        self.brand_logo.pack(side="left", padx=(0, 12))
        copy = self._frame(header)
        copy.pack(side="left")
        self.brand_title = self._label(copy, "Switch ROM Converter", 24, True)
        self.brand_title.pack(anchor="w")
        if show_keys:
            self._label(copy, "Convert games and firmware", 13, color=MUTED).pack(anchor="w", pady=(2, 0))

    def _page(self, step, title, subtitle):
        self.current_step = step
        previous_details = getattr(self, "detail_box", None)
        if previous_details is not None and previous_details.winfo_exists():
            previous_details.destroy()
        for child in self.body.winfo_children():
            child.destroy()
        self.detail_box = self.start_button = self.drop_canvas = None
        page = self._frame(self.body)
        page.pack(fill="both", expand=True, padx=20, pady=18)
        self.actions = None
        if step in {"progress", "results"} or (step == "keys" and self.opened_converter):
            self.actions = self._frame(page)
            self.actions.pack(side="bottom", fill="x", pady=(8, 0))
        if step in {"drop", "keys"}:
            self._brand_header(page, show_keys=step == "drop")
        if title:
            self._label(page, title, 24, True).pack(anchor="w", pady=(4, 5))
            self._label(page, subtitle, 14, color=MUTED, anchor="w",
                        justify="left", wraplength=350).pack(fill="x", pady=(0, 16))
        return page

    def _notice(self, parent):
        self.notice_label = self._label(parent, textvariable=self.notice, size=12, color=MUTED,
                                        anchor="w", justify="left", wraplength=350)
        self.notice_label.pack(side="bottom", fill="x", pady=(5, 0))

    def _open_key_settings(self):
        self.editing_keys = True
        self._show_keys()

    def _show_keys(self):
        if self.busy:
            return
        self._validate_keys()
        page = self._page("keys", "Decryption keys", "Set up keys for encrypted games and firmware.")
        for name in self.key_paths:
            card = self._frame(page, PALE, border=True)
            card.pack(fill="x", pady=(0, 12))
            info = self._frame(card, PALE)
            info.pack(side="left", fill="both", expand=True, padx=14, pady=14)
            valid, description = self.key_status[name]
            self._label(info, name, 18, True, TEXT, PALE).pack(anchor="w")
            self._label(info, description, 12, color=MUTED if valid else RED, bg=PALE,
                        wraplength=250, justify="left", anchor="w").pack(fill="x", pady=(5, 0))
            badge = tk.Canvas(card, width=30, height=30, bg=PALE, highlightthickness=0, cursor="hand2")
            badge.pack(side="right", padx=16)
            badge.create_oval(1, 1, 29, 29, fill=GREEN if valid else "#E8EDF6", outline="")
            badge.create_text(15, 14, text="✓" if valid else "+", fill="white" if valid else MUTED, font=("Segoe UI", -20))
            def clickable(widget, key=name):
                widget.bind("<Button-1>", lambda _e, n=key: self._browse_key(n))
                for child in widget.winfo_children():
                    clickable(child, key)
            clickable(card)
        self._label(page, "Drop prod.keys and title.keys here,\nor click a card to select them.", 13, color=MUTED).pack(pady=(12, 5))
        if not self.dnd_available:
            self._label(page, "Drag and drop unavailable. Click a card to browse.", 11, color=MUTED, wraplength=350).pack(pady=8)
        if self.opened_converter:
            self._button(self.actions, "Back to converter", self._show_drop, True, height=42).pack(fill="x")
        elif self.dnd_available:
            self._label(page, "You can also drop DNSP, DXCI or NX files here.",
                        12, color=MUTED, wraplength=410).pack(pady=(8, 0))
        self._notice(page)
        self._register_drop()

    def _show_drop(self):
        if self.busy:
            return
        self.opened_converter = True
        self.editing_keys = False
        page = self._page("drop", "", "")
        self._notice(page)
        inner = self._frame(page)
        inner.pack(side="bottom", fill="x", pady=(12, 0))
        formats = self._frame(inner, PALE, border=True)
        self._label(formats, "Options", 12, True, color=MUTED, bg=PALE).pack(anchor="w", padx=10, pady=(6, 0))
        format_row = self._frame(formats, PALE)
        format_row.pack(fill="x", padx=10, pady=(3, 6))
        self.format_group = self._frame(format_row, PALE)
        self.format_group.pack(side="right")
        self._label(self.format_group, "Format:", 13, True, bg=PALE).pack(side="left", padx=(0, 6))
        self.format_buttons = {}
        for value, width in ((RAW_FORMAT, 55), (NX_FORMAT, 125)):
            button = self._button(self.format_group, value, lambda choice=value: self._options_changed(choice),
                                  width=width, height=30, font_size=13)
            if self.modern:
                button.configure(border_width=1, corner_radius=8)
            button.pack(side="left", padx=(0, 4) if value == RAW_FORMAT else 0)
            self.format_buttons[value] = button
        self.format_hint = self._label(formats, "", 12, color=MUTED, bg=PALE, anchor="w", wraplength=410,
                                       justify="left")
        # The checkbox text is drawn by a separate label: on macOS the native/CTk
        # checkbox label stays invisible until the widget is clicked.
        option_row = self._frame(format_row, PALE)
        option_row.pack(side="left")
        if self.modern:
            self.replace_button = ctk.CTkCheckBox(option_row, text="", variable=self.in_place,
                                                 command=self._options_changed, width=24,
                                                 checkbox_width=20, checkbox_height=20, fg_color=BLUE,
                                                 bg_color=PALE)
        else:
            self.replace_button = tk.Checkbutton(option_row, text="", variable=self.in_place,
                                                 command=self._options_changed, bg=PALE, selectcolor=PALE,
                                                 highlightthickness=0, bd=0)
        self.replace_button.pack(side="left")
        self.replace_label = self._label(option_row, "Replace input files", 13, color=TEXT, bg=PALE, anchor="w")
        self.replace_label.pack(side="left", padx=(2, 0))

        def _toggle_replace(_event=None):
            if not self.busy and self.replace_allowed:
                self.in_place.set(not self.in_place.get())
                self._options_changed()

        self.replace_label.bind("<Button-1>", _toggle_replace)
        formats.pack(fill="x")
        workspace = self._frame(page)
        workspace.pack(fill="both", expand=True)
        actions = self._frame(workspace)
        actions.pack(side="bottom", fill="x", pady=(10, 0))
        self.start_button = self._button(actions, "Convert files", self._start, True, height=48, font_size=17)
        self.start_button.pack(fill="x")
        if self.jobs:
            tools = self._frame(actions)
            tools.pack(fill="x", pady=(6, 0))
            self._button(tools, "Clear", self._clear_jobs, width=65, height=26).pack(side="left")
            if self.logs:
                self._button(tools, "Details", self._toggle_details, width=65, height=26).pack(side="left", padx=6)
        self.drop_canvas = tk.Canvas(workspace, height=168, bg=CARD, highlightthickness=0, cursor="hand2", takefocus=True)
        self.drop_canvas.pack(fill="both", expand=True)
        self.drop_canvas.bind("<Configure>", self._draw_drop)
        self.drop_canvas.bind("<Button-1>", lambda _e: self._browse_files() if not self.busy else None)
        self.drop_canvas.bind("<Return>", lambda _e: self._browse_files() if not self.busy else None)
        self._update_controls()
        self._register_drop()

    def _draw_drop(self, _event=None, active=False):
        canvas = self.drop_canvas
        if canvas is None or not canvas.winfo_exists():
            return
        width, height = canvas.winfo_width(), canvas.winfo_height()
        canvas.delete("all")
        canvas.create_rectangle(2, 2, width - 2, height - 2, fill="#DAEDF1" if active else PALE,
                                outline=BLUE if active else "#A0B7C8", dash=(6, 5), width=2)
        compact = height < 148
        x, y = width / 2, height / 2 - (28 if compact else 37)
        canvas.create_line(x - 19, y - 26, x + 8, y - 26, x + 23, y - 11, x + 23, y + 31,
                           x - 19, y + 31, x - 19, y - 26, fill=BLUE, width=3, joinstyle="round", tags="document")
        canvas.create_line(x + 8, y - 26, x + 8, y - 11, x + 23, y - 11, fill=BLUE, width=3, tags="document")
        if compact:
            canvas.scale("document", x, y, 0.68, 0.68)
        heading = "Drop files or folders here" if self.dnd_available else "Click to choose files"
        description = "NSP · XCI · DNSP · DXCI · NX  /  Firmware ZIP or NCA folder"
        if self.jobs:
            count = len(self.jobs)
            heading = f"{count} item{'s' if count != 1 else ''} ready to convert"
            if count == 1:
                description = f"{self.jobs[0].source.name}\nClick Convert files to start."
            else:
                description = "Click Convert files to start, or add more files."
        canvas.create_text(x, y + (36 if compact else 52), text=heading, fill=TEXT, font=("Segoe UI", -16, "bold"))
        canvas.create_text(x, y + (59 if compact else 79), text=description, width=max(10, width - 28), fill=MUTED,
                           font=("Segoe UI", -12), justify="center")

    def _update_controls(self):
        if self.current_step != "drop":
            return
        compressed = self.output_format.get() == NX_FORMAT
        has_archive = any(job.archived for job in self.jobs)
        has_decrypted = any(job.decrypted for job in self.jobs)
        decrypted_only = has_decrypted and all(job.decrypted for job in self.jobs)
        allowed = not compressed and not has_decrypted and all(
            job.kind == "game" and job.source.suffix.casefold() != ".nsz" for job in self.jobs
        )
        if not allowed:
            self.in_place.set(False)
        self.replace_allowed = allowed
        self.replace_button.configure(state="normal" if allowed and not self.busy else "disabled")
        effective_nx = compressed or decrypted_only or has_archive
        can_select_format = not self.busy and not (decrypted_only or has_archive)
        for value, button in self.format_buttons.items():
            selected = value == (NX_FORMAT if effective_nx else RAW_FORMAT)
            fill, ink = (BLUE, "white") if selected else (CARD, TEXT)
            button.configure(state="normal" if can_select_format else "disabled")
            if self.modern:
                button.configure(fg_color=fill, text_color=ink,
                                 text_color_disabled=ink if selected else MUTED,
                                 hover_color="#08495B" if selected else "#D8E9EF",
                                 border_color=BLUE if selected else BORDER)
            else:
                button.configure(bg=fill, fg=ink, disabledforeground=ink if selected else MUTED)
        if compressed or has_decrypted:
            hint = "For one NX archive, drop the base game, updates and DLC together."
            if has_archive:
                hint = "Drop an NX archive with its updates or DLC to create an updated copy."
            elif has_decrypted and not effective_nx:
                hint = "DNSP and DXCI use NX with other decrypted files. " + hint
            self.format_hint.configure(text=hint)
            self.format_hint.pack(fill="x", padx=10, pady=(0, 7))
        else:
            self.format_hint.pack_forget()
        keys_ready = self._keys_ready()
        self.keys_button.configure(text="Keys ✓" if keys_ready else "Keys",
                                   state="disabled" if self.busy else "normal")
        self.keys_button.configure(**({"text_color": GREEN if keys_ready else TEXT} if self.modern
                                      else {"fg": GREEN if keys_ready else TEXT}))
        can_convert = bool(self.jobs) and not self.busy
        self.start_button.configure(state="normal" if can_convert else "disabled")
        if self.modern:
            self.start_button.configure(fg_color=BLUE if can_convert else "#D8E9EF", text_color_disabled=MUTED)

    def _options_changed(self, selection=None):
        if selection is not None:
            self.output_format.set(selection)
        self._update_controls()

    def _browse_files(self):
        if self.busy:
            return
        selected = filedialog.askopenfilenames(parent=self.root, title="Select games or a firmware ZIP",
                                               filetypes=[("Games and firmware", "*.nsp *.xci *.dnsp *.dxci *.nx *.zip"), ("All files", "*.*")])
        if selected:
            self._add_inputs([Path(path) for path in selected])

    def _clear_jobs(self):
        if not self.busy:
            self.jobs.clear()
            self.notice.set("")
            self._show_drop()

    def _add_inputs(self, paths):
        if self.busy:
            return
        self.busy = True
        self.cancel.clear()
        self.notice.set("Scanning files and folders…")
        self._update_controls()
        def scan():
            try:
                self.events.put(UiEvent("scanned", {"jobs": collect_jobs(paths, self.cancel)}))
            except Exception as exc:
                self.events.put(UiEvent("scan_error", {"message": str(exc)}))
        self.worker = Thread(target=scan, name="switch-rom-scan", daemon=True)
        self.worker.start()

    def _register_drop(self):
        if not self.dnd_available or DND_FILES is None:
            return
        def register(widget):
            try:
                widget.drop_target_register(DND_FILES)
                widget.dnd_bind("<<Drop>>", self._on_drop)
                widget.dnd_bind("<<DropEnter>>", self._drag_enter)
                widget.dnd_bind("<<DropLeave>>", self._drag_leave)
            except (AttributeError, tk.TclError):
                pass
            for child in widget.winfo_children():
                register(child)
        register(self.body)

    def _drag_enter(self, _event):
        self._draw_drop(active=True)
        return "refuse_drop" if self.busy else "copy"

    def _drag_leave(self, _event):
        self._draw_drop()
        return "copy"

    def _on_drop(self, event):
        if self.busy:
            return "refuse_drop"
        self._draw_drop()
        try:
            paths = [Path(item) for item in self.root.tk.splitlist(event.data)]
        except (ValueError, tk.TclError):
            self.notice.set("Invalid drop. Try again or use the file picker.")
            return "refuse_drop"
        keys = [path for path in paths if path.name.casefold() in self.key_paths]
        others = [path for path in paths if path not in keys]
        for path in keys:
            self.key_paths[path.name.casefold()] = str(path.resolve())
        if keys:
            self._discover_keys()
            self._validate_keys()
            self._save_settings()
        if self.current_step == "keys" and not self._keys_ready() and others:
            if any(path.suffix.casefold() not in DECRYPTED_SUFFIXES for path in others):
                self.notice.set("Add prod.keys and title.keys before converting these files.")
                return "copy"
        if self.current_step == "keys":
            if others or (self._keys_ready() and not self.editing_keys):
                self.notice.set("")
                self._show_drop()
            elif keys:
                self._show_keys()
        elif self.current_step == "results":
            return "refuse_drop"
        if others:
            self._add_inputs(others)
        return "copy"

    def _load_settings(self):
        try:
            data = json.loads(self.settings_path.read_text(encoding="utf-8"))
            for name in self.key_paths:
                value = data.get(name, "")
                if isinstance(value, str):
                    self.key_paths[name] = value
        except (OSError, ValueError, AttributeError):
            pass

    def _save_settings(self):
        try:
            self.settings_path.parent.mkdir(parents=True, exist_ok=True)
            self.settings_path.write_text(json.dumps(self.key_paths, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError:
            self.notice.set("Keys loaded. Their paths could not be saved.")

    def _discover_keys(self):
        roots = tuple(Path(path).parent for path in self.key_paths.values() if path)
        for name, current in self.key_paths.items():
            if not current or not Path(current).is_file():
                found = _default_key_path(name, roots)
                if found:
                    self.key_paths[name] = str(found)

    def _validate_keys(self):
        for name, raw in self.key_paths.items():
            if not raw or not Path(raw).is_file():
                self.key_status[name] = (False, "Not found — drop the file or click to select.")
                continue
            try:
                if name == "prod.keys":
                    KeyStore.load(Path(raw)).require("header_key", size=32)
                else:
                    import re
                    values = parse_key_file(Path(raw))
                    if any(not re.fullmatch(r"[0-9a-fA-F]{32}", key) or len(value) != 16 for key, value in values.items()):
                        raise NxConvertError("Title keys require 32-character Rights IDs and 16-byte keys.")
                self.key_status[name] = (True, "…" + raw[-70:] if len(raw) > 73 else raw)
            except Exception as exc:
                self.key_status[name] = (False, "Invalid key file — click to select another.")

    def _keys_ready(self):
        return all(self.key_status.get(name, (False, ""))[0] for name in self.key_paths)

    def _browse_key(self, name):
        selected = filedialog.askopenfilename(parent=self.root, title=f"Select {name}",
                                              filetypes=[("Keys", "*.keys"), ("All files", "*.*")])
        if selected:
            self.key_paths[name] = str(Path(selected).resolve())
            self._discover_keys()
            self._validate_keys()
            self._save_settings()
            if self._keys_ready() and not self.editing_keys:
                self.notice.set("")
                self._show_drop()
            else:
                self._show_keys()

    def _watch_keys(self):
        if self.closing:
            return
        if self.current_step == "keys" and not self.busy:
            previous = dict(self.key_status)
            self._discover_keys()
            self._validate_keys()
            ready = self._keys_ready()
            changed = self.key_status != previous
            if ready and (changed or not self.editing_keys):
                self._save_settings()
            if ready and not self.editing_keys:
                self.notice.set("")
                self._show_drop()
            elif changed:
                self._show_keys()
        self.root.after(1500, self._watch_keys)

    def _start(self):
        if self.busy or not self.jobs:
            return
        needs_keys = any(not job.decrypted for job in self.jobs)
        if needs_keys:
            self._discover_keys()
            self._validate_keys()
            if not self._keys_ready():
                self.notice.set("Add prod.keys and title.keys, then return to the converter.")
                self._show_keys()
                return
        options = RunOptions(
            Path(self.key_paths["prod.keys"]) if needs_keys else None,
            Path(self.key_paths["title.keys"]) if needs_keys else None,
            in_place=self.in_place.get(),
            compressed=self.output_format.get() == NX_FORMAT,
        )
        try:
            plan = resolve_jobs(self.jobs, options)
        except (NxConvertError, OSError, ValueError) as exc:
            self.notice.set(str(exc))
            return
        if options.in_place and not messagebox.askyesno("Replace input files",
                "Source files will be modified and renamed.\nAn error or cancellation can leave a partially converted source.\n\nContinue?", parent=self.root):
            return
        self.active_plan = plan
        self.busy = True
        self.cancel.clear()
        self.logs.clear()
        self.logs_dirty = False
        self.notice.set("")
        self.overall.set(0)
        self.current.set(0)
        self.overall_text.set("0 %")
        self.phase.set("Preparing")
        self.job_name.set("Preparing files…")
        self.item_name.set("")
        self.current_text.set("Preparing…")
        self._show_progress()

        def confirm_overwrite(paths):
            answer = queue.Queue(maxsize=1)
            self.events.put(UiEvent("confirm_overwrite", {"paths": paths, "answer": answer}))
            while not self.cancel.is_set():
                try:
                    return answer.get(timeout=0.1)
                except queue.Empty:
                    continue
            return False

        def convert():
            try:
                result = run_jobs(plan, options, self.cancel, self.events.put, confirm_overwrite=confirm_overwrite)
                self.events.put(UiEvent("finished", {"result": result}))
            except Exception as exc:
                self.events.put(UiEvent("fatal", {"message": str(exc)}))
        self.worker = Thread(target=convert, name="switch-rom-conversion", daemon=True)
        self.worker.start()

    def _show_progress(self):
        page = self._page("progress", "Converting", "Processing files…")
        card = self._frame(page, PALE, border=True)
        card.pack(fill="x", pady=(4, 0))
        inner = self._frame(card, PALE)
        inner.pack(fill="x", padx=14, pady=12)
        top = self._frame(inner, PALE)
        top.pack(fill="x")
        icon = tk.Canvas(top, width=46, height=60, bg=PALE, highlightthickness=0)
        icon.pack(side="left", padx=(0, 12))
        icon.create_rectangle(1, 1, 45, 59, fill="#E9F1FF", outline="")
        icon.create_line(12, 12, 27, 12, 35, 20, 35, 46, 12, 46, 12, 12, fill=BLUE, width=2)
        icon.create_line(27, 12, 27, 20, 35, 20, fill=BLUE, width=2)
        names = self._frame(top, PALE)
        names.pack(side="left", fill="both", expand=True)
        self._label(names, textvariable=self.job_name, size=16, bold=True, bg=PALE,
                    wraplength=250, justify="left", anchor="w").pack(fill="x")
        self.meta_text = tk.StringVar(self.root)
        self._label(names, textvariable=self.meta_text, size=12, color=MUTED, bg=PALE,
                    wraplength=250, justify="left", anchor="w").pack(fill="x", pady=(5, 0))
        self._label(inner, "↓", 24, color=BLUE, bg=PALE).pack(pady=(8, 4))
        row = self._frame(inner, PALE)
        row.pack(fill="x")
        self._label(row, textvariable=self.overall_text, size=18, bold=True, bg=PALE).pack(side="right", padx=(12, 0))
        progress = ttk.Progressbar(row, variable=self.overall, maximum=100, style="Blue.Horizontal.TProgressbar")
        progress.pack(side="left", fill="x", expand=True, pady=6, ipady=2)
        self._label(inner, textvariable=self.item_name, size=12, color=MUTED, bg=PALE,
                    wraplength=320, justify="left", anchor="w").pack(fill="x", pady=(6, 2))
        self._label(inner, textvariable=self.current_text, size=12, color=MUTED, bg=PALE,
                    wraplength=320, justify="left", anchor="w").pack(fill="x")
        self._label(page, textvariable=self.phase, size=13, color=MUTED).pack(anchor="w", pady=(10, 0))
        self.detail_visible = False
        self._notice(page)
        self.detail_toggle = self._button(self.actions, "Details", self._toggle_details, width=65, height=32)
        self.detail_toggle.pack(side="left")
        self.cancel_button = self._button(self.actions, "Cancel", self._cancel, width=100, height=40)
        self.cancel_button.pack(side="right")

    def _toggle_details(self):
        if self.detail_box is not None and self.detail_box.winfo_exists():
            self.detail_box.lift()
            return
        self.detail_box = tk.Toplevel(self.root)
        self.detail_box.title("Switch ROM Converter — details")
        self.detail_box.geometry("540x320")
        self.detail_box.transient(self.root)
        self.log_text = tk.Text(self.detail_box, bg=PALE, fg=TEXT, relief="flat", wrap="word",
                                font=("Consolas", 10), padx=12, pady=12, state="disabled")
        self.log_text.pack(fill="both", expand=True)
        self.detail_visible = True
        self._refresh_logs()

    def _refresh_logs(self):
        self.logs_dirty = False
        if self.detail_box is not None and self.detail_box.winfo_exists() and self.detail_visible:
            self.log_text.configure(state="normal")
            self.log_text.delete("1.0", "end")
            self.log_text.insert("end", "\n".join(self.logs))
            self.log_text.see("end")
            self.log_text.configure(state="disabled")

    def _job_status(self, index, status):
        self.phase.set(f"{index + 1} / {len(self.active_plan)}  ·  {status}")

    def _handle(self, event):
        data = event.data
        if event.kind in {"scanned", "scan_error"}:
            self.busy = False
            self.worker = None
            if event.kind == "scanned":
                known = {job.source for job in self.jobs}
                self.jobs.extend(job for job in data["jobs"] if job.source not in known)
                self.notice.set("")
            else:
                self.notice.set(data["message"])
            self._show_drop()
        elif event.kind == "prepare_nx":
            job = data["job"]
            self.job_name.set(job.source.stem)
            self.meta_text.set(f"{job.label}  ·  {format_size(job.size)}")
            self.phase.set(f"Preparing NX input {data['number']} / {data['count']}")
            self.current.set(0)
            self.current_text.set("Preparing…")
        elif event.kind == "plan_resolved":
            self.active_plan = data["jobs"]
        elif event.kind == "confirm_overwrite":
            paths = data["paths"]
            listing = "\n".join(str(path) for path in paths[:5])
            replace_outputs = not self.cancel.is_set() and messagebox.askyesno(
                "Existing output", f"Replace {len(paths)} existing output(s)?\n\n{listing}", parent=self.root
            )
            data["answer"].put_nowait(replace_outputs)
        elif event.kind == "job_start":
            self.current.set(0)
            self.active_job = data["job"]
            name = data['job'].source.stem if data['job'].kind != "firmware" else data['job'].source.name
            self.job_name.set(name[:50] + "…" if len(name) > 53 else name)
            self.meta_text.set(f"{data['job'].label}  ·  {format_size(data['job'].size)}\nFile {data['index'] + 1} / {len(self.active_plan)}")
            self.phase.set("Preparing")
            self._job_status(data["index"], "In progress")
        elif event.kind == "unit":
            self.item_name.set(f"NCA {data['number']} / {data['count']}  ·  {data['name']}" if self.active_job.kind != "game" else "Current game")
            self.phase.set("NCA complete" if data["done"] else "Decrypting and validating")
        elif event.kind == "phase":
            self.phase.set(data["name"])
        elif event.kind == "progress":
            self.current.set(data["percent"])
            self.overall.set(max(self.overall.get(), data["overall"]))
            self.overall_text.set(f"{int(self.overall.get())} %")
            self.current_text.set(f"{data['percent']:.0f} % of the current file")
        elif event.kind == "extract":
            self.current.set(data["percent"])
            self.current_text.set(f"Extracting ZIP: {data['percent']:.0f} %")
            self.phase.set("Extracting firmware")
        elif event.kind == "log":
            message = data["message"]
            self.logs.append(message)
            if message.startswith("Copying to temporary file"):
                self.phase.set("Copying game")
                self.current_text.set("Copying… decryption starts next.")
            elif message.startswith(("Decrypting NCA", "Processing ")):
                self.phase.set("Decrypting and validating")
            elif message.startswith("Rebuilding container"):
                self.phase.set("Rebuilding game")
            self.logs_dirty = True
        elif event.kind in {"job_done", "job_error", "job_cancelled"}:
            status = {"job_done": "✓ Complete", "job_error": "Failed", "job_cancelled": "Cancelled"}[event.kind]
            self._job_status(data["index"], status)
            if "overall" in data:
                self.overall.set(data["overall"])
                self.overall_text.set(f"{int(data['overall'])} %")
            if event.kind == "job_done":
                self.current.set(100)
            if event.kind == "job_error":
                self.logs.append(f"Error: {data['message']}")
                self.logs_dirty = True
        elif event.kind in {"finished", "fatal"}:
            self.busy = False
            self.worker = None
            result = data.get("result", RunResult(failures=[(Path("Conversion"), data.get("message", "Error"))]))
            self.logs.extend(f"{path.name}: {message}" for path, message in result.failures)
            done = set(result.outputs)
            finished = [job for job in self.active_plan if job.output in done]
            finished_sources = {source for job in finished for source in (job.source, *job.companions)}
            self.jobs = [job for job in self.jobs if job.source not in finished_sources]
            if not self.closing:
                self._show_results(result, finished)

    def _show_results(self, result, finished):
        page = self._page("results", "", "")
        self.notice.set("")
        complete = not result.failures and not result.cancelled
        color = GREEN if complete else ("#9B5B14" if result.outputs or result.cancelled else RED)
        badge = tk.Canvas(page, width=58, height=58, bg=CARD, highlightthickness=0)
        badge.pack(pady=(13, 9))
        badge.create_oval(2, 2, 56, 56, fill=color, outline="")
        if complete:
            badge.create_line(16, 29, 25, 38, 42, 21, fill="white", width=4, capstyle="round", joinstyle="round")
        else:
            badge.create_text(29, 29, text="!", fill="white", font=("Segoe UI", -30, "bold"))

        games = sum(job.kind == "game" for job in finished)
        firmware = len(finished) - games
        summary = f"{games} game{'s' if games != 1 else ''} converted"
        if firmware and not games:
            summary = f"{firmware} firmware {'packages' if firmware != 1 else 'package'} converted"
        self._label(page, summary, 23, True).pack(pady=(0, 4))
        outcome = []
        if firmware and games:
            outcome.append(f"{firmware} firmware converted")
        if result.failures:
            outcome.append(f"{len(result.failures)} failed")
        if result.cancelled:
            outcome.append("Conversion cancelled")
        if outcome:
            self._label(page, " · ".join(outcome), 13, color=MUTED).pack(pady=(0, 8))

        self.back_button = self._button(self.actions, "Back to converter", self._show_drop, True, height=42)
        self.back_button.pack(fill="x")
        panel = self._frame(page, PALE, border=True)
        panel.pack(fill="both", expand=True, pady=(13, 6))
        body = self._frame(panel, PALE)
        body.pack(fill="both", expand=True, padx=10, pady=10)
        scrollbar = ttk.Scrollbar(body, orient="vertical")
        scrollbar.pack(side="right", fill="y")
        self.result_list = tk.Text(body, wrap="word", bg=PALE, fg=TEXT, relief="flat", highlightthickness=0,
                                   padx=8, pady=4, spacing3=6, font=("Segoe UI", -14),
                                   yscrollcommand=scrollbar.set)
        self.result_list.pack(side="left", fill="both", expand=True)
        scrollbar.configure(command=self.result_list.yview)
        for tag, tint in (("success", GREEN), ("failure", RED), ("pending", MUTED)):
            self.result_list.tag_configure(tag, foreground=tint)
        for output in result.outputs:
            self.result_list.insert("end", "✓  ", "success")
            self.result_list.insert("end", output.name + "\n")
        planned = {job.source: job for job in self.active_plan}
        for path, error in result.failures:
            self.result_list.insert("end", f"✕  {path.name}\n", "failure")
            if path in planned and planned[path].companions:
                includes = ", ".join(source.name for source in planned[path].companions)
                self.result_list.insert("end", f"With: {includes}\n", "pending")
            self.result_list.insert("end", error + "\n", "pending")
        if result.cancelled:
            failed_sources = {path for path, _ in result.failures}
            for job in self.jobs:
                if job.source not in failed_sources:
                    self.result_list.insert("end", f"○  {job.source.name} — not converted\n", "pending")
        self.result_list.configure(state="disabled")

    def _poll(self):
        if self.closing and not self.busy:
            self.root.destroy()
            return
        # Leave time for input and painting even when a worker emits a burst.
        deadline = monotonic() + 0.008
        delay = 10
        while monotonic() < deadline:
            event = self.events.pop()
            if event is None:
                delay = 50
                break
            self._handle(event)
        if self.logs_dirty:
            self._refresh_logs()
        self.root.after(delay, self._poll)

    def _cancel(self):
        if self.busy:
            self.cancel.set()
            self.notice.set("Cancelling… cleaning up temporary files.")
            if self.current_step == "progress":
                self.cancel_button.configure(state="disabled")

    def _close(self):
        if self.busy:
            self.closing = True
            self._cancel()
            self.root.title("Switch ROM Converter — closing…")
        else:
            self.root.destroy()


NxConvertApp = SwitchRomConverterApp


def main():
    try:
        root, dnd = _new_root()
        SwitchRomConverterApp(root, dnd)
        root.mainloop()
        return 0
    except (RuntimeError, tk.TclError) as exc:
        print(f"GUI error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

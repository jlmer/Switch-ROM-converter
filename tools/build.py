"""Build the native writer and bundle the app for the current desktop platform."""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import platform
import shutil
import tarfile
import subprocess
import sys
import tempfile
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
NAME = "Switch ROM Converter"
BUILD = ROOT / "build"
DIST = ROOT / "dist"
LOGO = ROOT / "nxconvert" / "assets" / "logo.png"
CARGO = ["cargo", "--color", "never"]
MANIFEST = ROOT / "vendor" / "nxformat" / "Cargo.toml"
TARGET = MANIFEST.parent / "target"
CARGO_OPTIONS = ["--manifest-path", str(MANIFEST), "--locked", "--release"]
ARCH = {"aarch64": "arm64", "arm64": "arm64", "amd64": "x64", "x86_64": "x64"}

APPIMAGETOOL_VERSION = "1.9.1"
APPIMAGE_RUNTIME_VERSION = "20251108"
APPIMAGE_ASSETS = {
    "x64": (
        "x86_64",
        "ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0",
        "2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d",
    ),
    "arm64": (
        "aarch64",
        "f0837e7448a0c1e4e650a93bb3e85802546e60654ef287576f46c71c126a9158",
        "00cbdfcf917cc6c0ff6d3347d59e0ca1f7f45a6df1a428a0d6d8a78664d87444",
    ),
}


def download_asset(repository: str, tag: str, target: Path, sha256: str) -> None:
    url = f"https://github.com/AppImage/{repository}/releases/download/{tag}/{target.name}"
    with urlopen(url, timeout=60) as response, target.open("wb") as file:
        shutil.copyfileobj(response, file)
    with target.open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != sha256:
            raise RuntimeError(f"Checksum verification failed for {target.name}.")


def build_appimage(distribution: Path, output: Path, arch: str) -> None:
    machine, tool_digest, runtime_digest = APPIMAGE_ASSETS[arch]
    app_id = "switch-rom-converter"
    with tempfile.TemporaryDirectory(dir=BUILD) as temporary:
        root = Path(temporary)
        tool = root / f"appimagetool-{machine}.AppImage"
        runtime = root / f"runtime-{machine}"
        download_asset("appimagetool", APPIMAGETOOL_VERSION, tool, tool_digest)
        download_asset("type2-runtime", APPIMAGE_RUNTIME_VERSION, runtime, runtime_digest)
        tool.chmod(0o755)
        appdir = root / f"{app_id}.AppDir"
        shutil.copytree(distribution, appdir / "usr" / "lib" / app_id, symlinks=True)
        launcher = appdir / "AppRun"
        launcher.write_text(
            '#!/bin/sh\n' + f'exec "$(dirname "$0")/usr/lib/{app_id}/{NAME}" "$@"\n', encoding="utf-8"
        )
        launcher.chmod(0o755)
        (appdir / f"{app_id}.desktop").write_text(
            f"[Desktop Entry]\nType=Application\nName={NAME}\n"
            f"Exec=AppRun\nIcon={app_id}\nCategories=Utility;\nTerminal=false\n",
            encoding="utf-8",
        )
        shutil.copyfile(LOGO, appdir / f"{app_id}.png")
        (appdir / ".DirIcon").symlink_to(f"{app_id}.png")
        subprocess.run(
            [str(tool), "--appimage-extract-and-run", "--no-appstream", "--runtime-file",
             str(runtime), str(appdir), str(output)],
            env={**os.environ, "ARCH": machine}, check=True,
        )


def build_dmg(distribution: Path, output: Path) -> None:
    with tempfile.TemporaryDirectory(dir=BUILD) as temporary:
        staging = Path(temporary)
        subprocess.run(["ditto", str(distribution), str(staging / distribution.name)], check=True)
        (staging / "Applications").symlink_to("/Applications", target_is_directory=True)
        subprocess.run(["hdiutil", "create", "-ov", "-format", "UDZO", "-volname", NAME,
                        "-srcfolder", str(staging), str(output)], check=True)


def smoke_test(command: list[str], fixtures: Path) -> None:
    marker = fixtures / "passed"
    marker.unlink(missing_ok=True)
    subprocess.run([*command, "--smoke-test", str(fixtures)], cwd=fixtures, check=True, timeout=120)
    if not marker.is_file():
        raise RuntimeError("The packaged application did not finish its smoke test.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test", action="store_true", help="run source tests and smoke-test the packaged GUI")
    args = parser.parse_args()
    macos = sys.platform == "darwin"
    windows = os.name == "nt"
    labels = {"darwin": "macos", "win32": "windows", "linux": "linux"}
    arch = ARCH[platform.machine().lower()]
    platform_name = labels[sys.platform] + "-" + arch
    executable = "nxconvert.exe" if windows else "nxconvert"
    environment = os.environ.copy()
    environment["CARGO_TARGET_DIR"] = str(TARGET)
    cargo_home = Path(environment.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    rustup_home = Path(environment.get("RUSTUP_HOME", Path.home() / ".rustup")).resolve()
    remaps = ["--remap-path-prefix=" + str(local) + "=" + public for local, public in (
        (ROOT, "/source"), (cargo_home, "/cargo"), (rustup_home, "/rustup")
    )]
    environment["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(remaps)
    environment["CARGO_PROFILE_RELEASE_STRIP"] = "symbols"
    subprocess.run([*CARGO, "build", *CARGO_OPTIONS, "--bin", "nxconvert"],
                   cwd=ROOT, env=environment, check=True)

    bundle = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
              "--name", NAME, "--specpath", str(BUILD), "--workpath", str(BUILD / "pyinstaller"),
              "--distpath", str(DIST), "--paths", str(ROOT), "--noupx",
              "--collect-data", "customtkinter", "--collect-data", "tkinterdnd2",
              "--add-binary", f"{TARGET / 'release' / executable}:nxconvert/bin",
              "--add-data", f"{MANIFEST.parent / 'LICENSE'}:licenses",
              "--add-data", f"{LOGO}:nxconvert/assets"]
    if windows or macos:
        bundle.extend(["--windowed", "--icon", str(LOGO)])
    if macos:
        bundle.extend(["--osx-bundle-identifier", "org.switchromconverter.app"])
    subprocess.run([*bundle, str(ROOT / "launch_gui.py")], cwd=ROOT, check=True)

    distribution = DIST / (NAME + ".app" if macos else NAME)
    archive = DIST / f"switch-rom-converter-{platform_name}"
    if macos:
        dmg = archive.with_suffix(".dmg")
        build_dmg(distribution, dmg)
    elif not windows:
        appimage = archive.with_suffix(".AppImage")
        build_appimage(distribution, appimage, arch)

    if args.test:
        fixtures = BUILD / "smoke"
        subprocess.run([*CARGO, "run", *CARGO_OPTIONS, "--example", "converter_fixture", "--", str(fixtures)],
                       cwd=ROOT, env=environment, check=True)
        subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests"], cwd=ROOT, check=True)
        if macos:
            with tempfile.TemporaryDirectory(dir=BUILD) as mount:
                subprocess.run(["hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", mount, str(dmg)],
                               check=True)
                try:
                    volume = Path(mount)
                    if (volume / "Applications").readlink() != Path("/Applications"):
                        raise RuntimeError("The disk image is missing its Applications shortcut.")
                    smoke_test([str(volume / distribution.name / "Contents" / "MacOS" / NAME)], fixtures)
                finally:
                    subprocess.run(["hdiutil", "detach", mount], check=True)
        elif windows:
            smoke_test([str(distribution / (NAME + ".exe"))], fixtures)
        else:
            smoke_test([str(appimage), "--appimage-extract-and-run"], fixtures)

    if macos:
        subprocess.run(["ditto", "-c", "-k", "--norsrc", "--noextattr", "--keepParent",
                        str(distribution), str(archive.with_suffix(".zip"))],
                       check=True)
    elif windows:
        shutil.make_archive(str(archive), "zip", DIST, distribution.name)
    else:
        def omit_owner(info: tarfile.TarInfo) -> tarfile.TarInfo:
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            return info

        with tarfile.open(str(archive) + ".tar.gz", "w:gz") as tar:
            tar.add(distribution, arcname=distribution.name, filter=omit_owner)


if __name__ == "__main__":
    main()

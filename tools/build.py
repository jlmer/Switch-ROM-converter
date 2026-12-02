"""Build the native writer and bundle the app for the current desktop platform."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import platform
import shutil
import tarfile
import subprocess
import sys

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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test", action="store_true", help="run source tests and smoke-test the packaged GUI")
    args = parser.parse_args()
    macos = sys.platform == "darwin"
    windows = os.name == "nt"
    labels = {"darwin": "macos", "win32": "windows", "linux": "linux"}
    platform_name = labels[sys.platform] + "-" + ARCH[platform.machine().lower()]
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
    if args.test:
        fixtures = BUILD / "smoke"
        subprocess.run([*CARGO, "run", *CARGO_OPTIONS, "--example", "converter_fixture", "--", str(fixtures)],
                       cwd=ROOT, env=environment, check=True)
        subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests"], cwd=ROOT, check=True)
        application = distribution / ("Contents/MacOS/" + NAME if macos else NAME + (".exe" if windows else ""))
        marker = fixtures / "passed"
        marker.unlink(missing_ok=True)
        subprocess.run([str(application), "--smoke-test", str(fixtures)], cwd=fixtures, check=True, timeout=120)
        if not marker.is_file():
            raise RuntimeError("The packaged application did not finish its smoke test.")

    archive = DIST / f"switch-rom-converter-{platform_name}"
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

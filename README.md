<p align="center">
  <img src="nxconvert/assets/logo.png" alt="NX ROM Converter logo" width="104">
</p>

<h1 align="center">NX ROM Converter</h1>

Convert your Switch game dumps to `.dnsp`, `.dxci`, or compressed `.nx` archives on Windows, macOS (Apple Silicon), and Linux. The app also converts firmware dumps.

**Legal notice.** NX ROM Converter does not provide keys or dumps. You must supply your own keys and dumps of your games or firmware.

<p align="center">
  <img src="docs/converter.png" alt="NX ROM Converter app showing the drop area and format options" width="460">
</p>

## Downloads

- **Linux.** Download the [x64 AppImage](https://github.com/jlmer/Switch-ROM-converter/releases/latest/download/switch-rom-converter-linux-x64.AppImage) or the [ARM64 AppImage](https://github.com/jlmer/Switch-ROM-converter/releases/latest/download/switch-rom-converter-linux-arm64.AppImage). Make it executable, then open it. If FUSE is unavailable, run it with `--appimage-extract-and-run`.
- **macOS (Apple Silicon).** [Download the DMG](https://github.com/jlmer/Switch-ROM-converter/releases/latest/download/switch-rom-converter-macos-arm64.dmg), open it, and drag the app into Applications.
- **Windows (x64).** [Download the ZIP](https://github.com/jlmer/Switch-ROM-converter/releases/latest/download/switch-rom-converter-windows-x64.zip), extract it, and open the executable.
- **Android (ARM64).** [Download the APK](https://github.com/jlmer/Switch-ROM-converter/releases/latest/download/switch-rom-converter-android-arm64.apk). Requires Android 8 or later.

If you cannot run the Linux AppImage, download and extract the [x64 tar.gz](https://github.com/jlmer/Switch-ROM-converter/releases/latest/download/switch-rom-converter-linux-x64.tar.gz) or [ARM64 tar.gz](https://github.com/jlmer/Switch-ROM-converter/releases/latest/download/switch-rom-converter-linux-arm64.tar.gz). See the [latest release](https://github.com/jlmer/Switch-ROM-converter/releases/latest) for release notes.

## Android

Select game dumps or firmware in the system file picker and choose the output format. Games can be grouped into NX archives, and firmware is converted to DNCA. See the [Android build instructions](android/README.md).

## Quick start

1. Place `prod.keys` and `title.keys` in the application folder, next to the executable, `.AppImage`, or installed `.app`.
2. Open the app and drag your files or folders into the window.
3. Choose **Raw** for `.dnsp` or `.dxci`, or **Compressed (NX)** for `.nx`. Click **Convert files**.

To combine a base game, its updates, and DLC in one `.nx` archive, queue them together and choose **Compressed (NX)**. The app matches updates and DLC to the base game by application ID.

To update an existing archive, queue the `.nx` with its updates or DLC and click **Convert files**. The app creates a verified `-updated.nx` copy in the output location and keeps the original archive.

**Firmware.** The `.nx` format is for games only. A firmware folder or ZIP is converted into a folder of `.dnca` files.

## Support

If you run into a problem, include your operating system and the error message when opening a [GitHub issue](https://github.com/jlmer/Switch-ROM-converter/issues/new). Test builds are available from the [GitHub Actions workflow](https://github.com/jlmer/Switch-ROM-converter/actions/workflows/build.yml).

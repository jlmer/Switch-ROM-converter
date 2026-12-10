# Switch ROM Converter for Android

ARM64 Android prototype. Use **Add** to choose files or a folder. Files opens Android’s file picker directly. When a file was added individually, Android may ask for access to its source folder at conversion time so the app can save beside it. Choose one or more `.nsp` and `.xci` files, provide your own `prod.keys` and optionally `title.keys`, choose Raw or Compressed (NX), then convert. Results are saved in the source folders automatically. In NX mode, add several games or scan a folder and its subfolders. The app groups each game with its updates and DLC by application ID and displays a separate card for each archive. Raw mode writes one output file for each game input. DNSP and DXCI automatically use NX and can be converted without keys. A mixed batch still needs `prod.keys` for the encrypted inputs. Firmware ZIPs and folders of NCA files are always converted to a folder of DNCA files. Conversion runs locally and uses temporary storage. Keep the app open during conversion.

The Android project reads the Python converter and Rust NX writer from a desktop checkout during the build. It does not modify that checkout. The APK requires Android 8 or later on ARM64. It works offline and uses Android’s system picker to grant access to selected files and folders. The app does not supply game dumps or keys.

Enable **Replace original game files** before converting to reclaim storage. After saving, the app checks the new files against the staged output and rechecks the originals before removing them. The file provider must allow deletion. Temporary working space is still required.

## Build

Install Gradle 8.11.1, JDK 17 or 21, Python 3.11, Android SDK 35, NDK 28.2, and the Rust `aarch64-linux-android` target. Run:

```bash
android/tools/build-android.sh
```

Set `GRADLE` if Gradle is outside your PATH. Set `ANDROID_HOME` and `ANDROID_NDK_HOME` for custom SDK paths. The debug APK is written to `android/dist/switch-rom-converter-android-arm64-debug.apk`. Set `ANDROID_BUILD_TYPE=release` to build an unsigned release APK, then sign it with your release keystore using Android SDK Build Tools.

## Emulator smoke test

Generate the desktop synthetic fixtures using its `converter_fixture` Rust example. Run `tools/prepare-test-fixtures.py` with the desktop checkout on `PYTHONPATH`, the generated fixture directory as its first argument, and `app/src/androidTest/assets/fixtures` as its second argument. Use the desktop Python environment to run the fixture adapter.

Run `gradle :app:assembleDebugAndroidTest`, install the production and test APKs on the ARM64 emulator, then run:

```bash
adb shell am instrument -w org.switchromconverter.android.test/org.switchromconverter.android.ConverterSmoke
```

The smoke test checks encrypted NSP and XCI headers with synthetic keys and verifies NX outputs with the bundled native writer, including a base, update, and DLC selected together.

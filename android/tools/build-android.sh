#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "$0")/.." && pwd)"
desktop="${1:-$project_dir/..}"
desktop="$(cd "$desktop" && pwd)"
android_sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
ndk="${ANDROID_NDK_HOME:-$android_sdk/ndk/28.2.13676358}"
toolchain="$(find "$ndk/toolchains/llvm/prebuilt" -mindepth 1 -maxdepth 1 -type d -print -quit)/bin"

cd "$project_dir"
mkdir -p app/src/main/python/nxconvert app/src/main/jniLibs/arm64-v8a app/src/main/assets/licenses dist
for module in __init__ binary cli converter crypto errors firmware formats gui_workflow keys macos_metadata mapped_file ncz_dnsz nx_output seekable storage; do
    cp "$desktop/nxconvert/$module.py" "app/src/main/python/nxconvert/$module.py"
done
cp "$desktop/vendor/nxformat/LICENSE" app/src/main/assets/licenses/nxformat.txt

export CARGO_TARGET_DIR="$project_dir/build/android-rust"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$toolchain/aarch64-linux-android24-clang"
export CC_aarch64_linux_android="$CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"
export AR_aarch64_linux_android="$toolchain/llvm-ar"
cargo build --manifest-path "$desktop/vendor/nxformat/Cargo.toml" --locked --release \
    --target aarch64-linux-android --bin nxconvert
"$toolchain/llvm-strip" -o app/src/main/jniLibs/arm64-v8a/libnxconvert.so \
    "$CARGO_TARGET_DIR/aarch64-linux-android/release/nxconvert"
export ANDROID_HOME="$android_sdk"
case "${ANDROID_BUILD_TYPE:-debug}" in
    debug)
        "${GRADLE:-gradle}" --no-daemon :app:assembleDebug
        cp app/build/outputs/apk/debug/app-debug.apk dist/switch-rom-converter-android-arm64-debug.apk
        ;;
    release)
        "${GRADLE:-gradle}" --no-daemon :app:assembleRelease
        cp app/build/outputs/apk/release/app-release-unsigned.apk dist/switch-rom-converter-android-arm64-unsigned.apk
        ;;
    *)
        echo "ANDROID_BUILD_TYPE must be debug or release." >&2
        exit 2
        ;;
esac

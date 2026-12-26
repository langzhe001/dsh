#!/usr/bin/env bash
# Installs the Android build toolchain for dsh-app into $DEV_ROOT (user-level, no sudo):
# Temurin JDK 17, Flutter stable, Android SDK (cmdline-tools, platform, build-tools, NDK,
# emulator + x86_64 system image). Re-runnable: finished steps are skipped.
set -euo pipefail

DEV_ROOT="${DEV_ROOT:-$HOME/dev}"
[[ $DEV_ROOT == /* ]] || DEV_ROOT="$PWD/$DEV_ROOT"
FLUTTER_VERSION="${FLUTTER_VERSION:-3.47.7}"
FLUTTER_SHA256="${FLUTTER_SHA256:-af7455f540df951184c7953fbe3cf884766e7541dacf8571f9f582db03dd6230}"
# Temurin 17 pinned to one release; SHA-256 from Adoptium's official
# .sha256.txt for that release (adoptium/temurin17-binaries jdk-17.0.21.1+2).
# Bump version and hash together; never scrape a mirror listing for "latest".
JDK_VERSION="${JDK_VERSION:-17.0.21.1_2}"
JDK_SHA256="${JDK_SHA256:-0b0ac5eab6db6abaec68c9913bcddb31321e5da411c45073d520d9c125e6f7b4}"
CMDLINE_TOOLS_BUILD="${CMDLINE_TOOLS_BUILD:-13114758}"
# SHA-256 as published on developer.android.com/studio (command-line tools
# table) for commandlinetools-linux-13114758_latest.zip; Google's SDK
# repository XML only carries the SHA-1 (5fdcc763663eefb86a5b8879697aa6088b041e70).
CMDLINE_TOOLS_SHA256="${CMDLINE_TOOLS_SHA256:-7ec965280a073311c339e571cd5de778b9975026cfcbe79f2b1cdcb1e15317ee}"
SYSTEM_IMAGE="${SYSTEM_IMAGE:-system-images;android-35;google_apis;x86_64}"

JDK_DIR="$DEV_ROOT/jdk-17"
FLUTTER_DIR="$DEV_ROOT/flutter"
SDK_DIR="$DEV_ROOT/android-sdk"
DL="$DEV_ROOT/.downloads"
mkdir -p "$DEV_ROOT" "$DL"

log() { printf '[toolchain %s] %s\n' "$(date +%H:%M:%S)" "$*"; }

# verify_sha256 <expected> <file> <label>: fail closed. A missing/malformed
# pinned hash or a mismatch is an explicit error; the archive is never
# extracted or executed unverified.
verify_sha256() {
  local expected="$1" file="$2" label="$3"
  if [[ ! $expected =~ ^[0-9a-f]{64}$ ]]; then
    log "ERROR: no pinned SHA-256 for $label (got '${expected:-empty}'); refusing to use $file unverified"
    return 1
  fi
  if ! echo "$expected  $file" | sha256sum -c -; then
    log "ERROR: SHA-256 mismatch for $label ($file); refusing to extract it"
    return 1
  fi
}

download_cached() (
  local destination="$1" url="$2" pending_download
  if [ -f "$destination" ]; then return; fi
  pending_download=$(mktemp "$destination.part.XXXXXX")
  trap 'rm -f -- "$pending_download"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  curl -fL --retry 3 -o "$pending_download" "$url"
  mv -T -- "$pending_download" "$destination"
)

install_jdk() {
  if [ -x "$JDK_DIR/bin/java" ] && [ ! -f "$JDK_DIR/.dsh-toolchain-incomplete" ]; then log "JDK present"; return; fi
  # Mirror only transports the pinned file; the pinned SHA-256 decides.
  local base="https://mirrors.tuna.tsinghua.edu.cn/Adoptium/17/jdk/x64/linux/"
  local name="OpenJDK17U-jdk_x64_linux_hotspot_${JDK_VERSION}.tar.gz"
  log "JDK: $name"
  download_cached "$DL/$name" "$base$name"
  verify_sha256 "$JDK_SHA256" "$DL/$name" "Temurin JDK $JDK_VERSION"
  mkdir -p "$JDK_DIR"
  touch "$JDK_DIR/.dsh-toolchain-incomplete"
  tar -xzf "$DL/$name" -C "$JDK_DIR" --strip-components=1
  "$JDK_DIR/bin/java" -version
  rm -f "$JDK_DIR/.dsh-toolchain-incomplete"
}

install_flutter() {
  if [ -x "$FLUTTER_DIR/bin/flutter" ] && [ ! -f "$FLUTTER_DIR/.dsh-toolchain-incomplete" ]; then log "Flutter present"; return; fi
  local name="flutter_linux_${FLUTTER_VERSION}-stable.tar.xz"
  local url="https://storage.flutter-io.cn/flutter_infra_release/releases/stable/linux/$name"
  log "Flutter: $name"
  download_cached "$DL/$name" "$url"
  verify_sha256 "$FLUTTER_SHA256" "$DL/$name" "Flutter $FLUTTER_VERSION"
  mkdir -p "$FLUTTER_DIR"
  touch "$FLUTTER_DIR/.dsh-toolchain-incomplete"
  tar -xJf "$DL/$name" -C "$DEV_ROOT"
  rm -f "$FLUTTER_DIR/.dsh-toolchain-incomplete"
}

install_cmdline_tools() {
  if [ -x "$SDK_DIR/cmdline-tools/latest/bin/sdkmanager" ]; then log "cmdline-tools present"; return; fi
  local name="commandlinetools-linux-${CMDLINE_TOOLS_BUILD}_latest.zip"
  log "cmdline-tools: $name"
  download_cached "$DL/$name" "https://dl.google.com/android/repository/$name"
  verify_sha256 "$CMDLINE_TOOLS_SHA256" "$DL/$name" "Android cmdline-tools $CMDLINE_TOOLS_BUILD"
  rm -rf "$DL/cmdline-tools" && mkdir -p "$SDK_DIR/cmdline-tools"
  (cd "$DL" && unzip -q -o "$name")
  rm -rf "$SDK_DIR/cmdline-tools/latest"
  mv "$DL/cmdline-tools" "$SDK_DIR/cmdline-tools/latest"
}

install_jdk & p1=$!
install_flutter & p2=$!
install_cmdline_tools & p3=$!
install_status=0
for installer_pid in "$p1" "$p2" "$p3"; do
  wait "$installer_pid" || install_status=$?
done
((install_status == 0)) || exit "$install_status"

export JAVA_HOME="$JDK_DIR"
export ANDROID_HOME="$SDK_DIR" ANDROID_SDK_ROOT="$SDK_DIR"
export PATH="$JDK_DIR/bin:$FLUTTER_DIR/bin:$SDK_DIR/cmdline-tools/latest/bin:$SDK_DIR/platform-tools:$SDK_DIR/emulator:$PATH"
export PUB_HOSTED_URL="https://pub.flutter-io.cn" FLUTTER_STORAGE_BASE_URL="https://storage.flutter-io.cn"

# Versions Flutter's Gradle plugin defaults to (compileSdk / NDK).
GRADLE_EXT=$(find "$FLUTTER_DIR/packages/flutter_tools/gradle/src/main" -name 'FlutterExtension.*' -print -quit)
NDK_VERSION=$(grep -oE 'ndkVersion[^"]*"[0-9.]+"' "$GRADLE_EXT" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
COMPILE_SDK=$(grep -oE 'compileSdkVersion[^0-9]*[0-9]+' "$GRADLE_EXT" | grep -oE '[0-9]+$' | head -1)
log "Flutter defaults: compileSdk=$COMPILE_SDK ndk=$NDK_VERSION"

# Building the app requires accepting the Android SDK licenses.
yes | sdkmanager --sdk_root="$SDK_DIR" --licenses >/dev/null || true
sdkmanager --sdk_root="$SDK_DIR" \
  "platform-tools" "platforms;android-${COMPILE_SDK:-36}" "build-tools;${COMPILE_SDK:-36}.0.0" \
  "ndk;${NDK_VERSION}" "cmake;3.22.1" "emulator" "$SYSTEM_IMAGE"

flutter config --no-analytics --android-sdk "$SDK_DIR" --jdk-dir "$JDK_DIR" >/dev/null
flutter precache --android
yes | flutter doctor --android-licenses >/dev/null || true
flutter doctor -v || true

cat > "$(dirname "$0")/env.sh" <<EOF
# Source this to get the dsh-app toolchain on PATH.
export JAVA_HOME="$JDK_DIR"
export ANDROID_HOME="$SDK_DIR"
export ANDROID_SDK_ROOT="$SDK_DIR"
export PUB_HOSTED_URL="https://pub.flutter-io.cn"
export FLUTTER_STORAGE_BASE_URL="https://storage.flutter-io.cn"
export PATH="$JDK_DIR/bin:$FLUTTER_DIR/bin:$SDK_DIR/cmdline-tools/latest/bin:$SDK_DIR/platform-tools:$SDK_DIR/emulator:\$PATH"
EOF
log "done; source tooling/env.sh"

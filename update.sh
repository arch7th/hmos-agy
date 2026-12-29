#!/bin/sh
# hmos-agy update / setup script for HarmonyOS (aarch64).
#
# Since Antigravity CLI 1.6.2 upstream only publishes the glibc dynamic build
# for Linux arm64 (agy_cli_linux_arm64.tar.gz); the old musl static asset is no
# longer available. This script downloads that release, self-signs it (HarmonyOS
# requires an ELF .codesign section), sets up a signed glibc runtime, runs a
# preflight, and installs it as the sibling antigravity.real used by the loader.
#
# Usage:
#   ./update.sh                 # install latest official release
#   ./update.sh 1.6.4           # install a specific version
#   ./update.sh --glibc [ver]   # same as above
#   ./update.sh --musl [ver]    # fall back to a backed-up musl static build
#
# Env:
#   AGY_RUNTIME   glibc runtime directory (default /tmp/agy-runtime)
#   AGY_BIN_DIR   where the agy launcher is installed (default ~/.local/bin)
#   BINARY_SIGN_TOOL  path to OHOS binary-sign-tool (default binary-sign-tool)
#   GLIBC_DEB_URL Debian arm64 libc6 .deb used to build the glibc runtime
set -eu

DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LOADER="$DIR/agy"
TARGET="$DIR/antigravity.real"
BACKUP="$DIR/backup"
RUNTIME="${AGY_RUNTIME:-/tmp/agy-runtime}"
BIN_DIR="${AGY_BIN_DIR:-$HOME/.local/bin}"
MANIFEST_URL="https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/linux_arm64.json"
ASSET="agy_cli_linux_arm64.tar.gz"
SIGNER="${BINARY_SIGN_TOOL:-binary-sign-tool}"
GLIBC_DEB_URL="${GLIBC_DEB_URL:-https://deb.debian.org/debian/pool/main/g/glibc/libc6_2.36-9+deb12u14_arm64.deb}"
GLIBC_DEB_LIBS="libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 librt.so.1 libresolv.so.2"

say() { printf '%s\n' "$*" >&2; }
die() { say "!! $*"; exit 1; }

MODE="glibc"
CASE_VER=""
case "${1:-}" in
  "") ;;
  -h|--help)
    sed -n '10,20p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
    ;;
  --glibc) MODE="glibc"; [ $# -ge 2 ] && CASE_VER="$2" ;;
  --musl)  MODE="musl";  [ $# -ge 2 ] && CASE_VER="$2" ;;
  --*) die "unknown option: $1" ;;
  *) CASE_VER="$1" ;;
esac

mkdir -p "$BACKUP"

# Build the loader if it has not been built yet.
if [ ! -x "$LOADER" ]; then
  [ -f "$DIR/build.sh" ] || die "loader not found: $LOADER"
  say "==> building loader (build.sh)"
  (cd "$DIR" && CC="${CC:-clang}" sh ./build.sh) || die "loader build failed"
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/agy-update.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM

sign_elf() {
  sign_in="$1"; sign_out="$2"; what="$3"
  command -v "$SIGNER" >/dev/null 2>&1 || die "missing $SIGNER (OHOS SDK build-tools/lib)"
  "$SIGNER" sign -selfSign 1 -inFile "$sign_in" -outFile "$sign_out" \
      -signAlg SHA256withECDSA >"$TMP/sign.log" 2>&1 || { cat "$TMP/sign.log" >&2; die "signing $what failed"; }
  chmod 755 "$sign_out"
}

# Build a signed glibc 2.36 runtime (from Debian libc6) in "$1" (must contain glibc/ and ld-linux...)
build_runtime_from_deb() {
  out="$1"
  command -v ar >/dev/null 2>&1 || die "need 'ar' to unpack libc6 .deb"
  say "==> downloading glibc runtime: $GLIBC_DEB_URL"
  mkdir -p "$out/x" "$out/glibc"
  curl -fL --http1.1 --retry 5 --retry-all-errors --retry-delay 2 --max-time 180 -o "$out/libc6.deb" "$GLIBC_DEB_URL" \
      || die "failed to download $GLIBC_DEB_URL"
  (cd "$out" && ar x libc6.deb && tar -xJf data.tar.xz -C x) || die "failed to unpack libc6.deb"
  for l in $GLIBC_DEB_LIBS; do
    [ -f "$out/x/lib/aarch64-linux-gnu/$l" ] || die "missing $l in libc6.deb"
    sign_elf "$out/x/lib/aarch64-linux-gnu/$l" "$out/glibc/$l" "$l"
  done
  sign_elf "$out/x/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1" "$out/ld-linux-aarch64.so.1" "ld-linux"
}

ensure_runtime() {
  if [ ! -f "$RUNTIME/glibc/libc.so.6" ] || [ ! -f "$RUNTIME/glibc/libresolv.so.2" ]; then
    if [ -f "$BACKUP/glibc-runtime.tar.gz" ]; then
      say "==> extracting glibc runtime to $RUNTIME"
      rm -rf "$RUNTIME"
      mkdir -p -m 755 "$RUNTIME"
      tar -xzf "$BACKUP/glibc-runtime.tar.gz" -C "$RUNTIME" || die "failed to extract runtime backup"
      chmod 755 "$RUNTIME/glibc" "$RUNTIME/glibc/"*.so* 2>/dev/null || true
    else
      rm -rf "$TMP/rt"
      build_runtime_from_deb "$TMP/rt"
      # remember the signed runtime for next time
      tar -czf "$BACKUP/glibc-runtime.tar.gz" -C "$TMP/rt" glibc
      cp "$TMP/rt/ld-linux-aarch64.so.1" "$BACKUP/ld-linux-aarch64.so.1.signed"
      rm -rf "$RUNTIME"
      mkdir -p -m 755 "$RUNTIME"
      tar -xzf "$BACKUP/glibc-runtime.tar.gz" -C "$RUNTIME"
      chmod 755 "$RUNTIME/glibc" "$RUNTIME/glibc/"*.so* 2>/dev/null || true
    fi
  fi
  if [ ! -f "$DIR/ld-linux-aarch64.so.1" ]; then
    if [ -f "$BACKUP/ld-linux-aarch64.so.1.signed" ]; then
      cp "$BACKUP/ld-linux-aarch64.so.1.signed" "$DIR/ld-linux-aarch64.so.1"
    else
      rm -rf "$TMP/rt"
      build_runtime_from_deb "$TMP/rt"
      tar -czf "$BACKUP/glibc-runtime.tar.gz" -C "$TMP/rt" glibc
      cp "$TMP/rt/ld-linux-aarch64.so.1" "$BACKUP/ld-linux-aarch64.so.1.signed"
      cp "$TMP/rt/ld-linux-aarch64.so.1" "$DIR/ld-linux-aarch64.so.1"
      if [ ! -f "$RUNTIME/glibc/libc.so.6" ]; then
        rm -rf "$RUNTIME"; mkdir -p -m 755 "$RUNTIME"
        tar -xzf "$BACKUP/glibc-runtime.tar.gz" -C "$RUNTIME"
        chmod 755 "$RUNTIME/glibc" "$RUNTIME/glibc/"*.so* 2>/dev/null || true
      fi
    fi
    chmod 755 "$DIR/ld-linux-aarch64.so.1"
  fi
  rm -f "$DIR/glibc"
  ln -s "$RUNTIME/glibc" "$DIR/glibc"
}

install_wrapper() {
  # Make `agy` runnable from PATH. The wrapper re-creates the /tmp runtime if
  # it was cleaned (after reboot, etc.) and then execs the loader.
  mkdir -p "$BIN_DIR"
  rm -f "$BIN_DIR/agy"
  cat > "$BIN_DIR/agy" <<WRAP
#!/bin/sh
RT="$RUNTIME"
if [ ! -f "\$RT/glibc/libc.so.6" ] || [ ! -f "\$RT/glibc/libresolv.so.2" ]; then
  mkdir -p -m 755 "\$RT"
  tar -xzf "$BACKUP/glibc-runtime.tar.gz" -C "\$RT" 2>/dev/null || true
  chmod 755 "\$RT" "\$RT/glibc" 2>/dev/null || true
  chmod 755 "\$RT/glibc/"*.so* 2>/dev/null || true
fi
exec "$LOADER" "\$@"
WRAP
  chmod 755 "$BIN_DIR/agy"
  say "==> launcher: $BIN_DIR/agy -> $LOADER"
}

preflight_and_install() {
  PAYLOAD="$1"
  LABEL="$2"
  chmod 755 "$PAYLOAD"

  mkdir -p "$TMP/t"
  cp "$LOADER" "$TMP/t/agy"
  cp "$PAYLOAD" "$TMP/t/antigravity.real"
  chmod 755 "$TMP/t/agy" "$TMP/t/antigravity.real"
  [ -f "$DIR/ld-linux-aarch64.so.1" ] && ln -s "$DIR/ld-linux-aarch64.so.1" "$TMP/t/ld-linux-aarch64.so.1" 2>/dev/null || true
  [ -e "$DIR/glibc" ] && ln -s "$(readlink -f "$DIR/glibc" 2>/dev/null || echo "$DIR/glibc")" "$TMP/t/glibc" 2>/dev/null || true

  if ! VER=$(cd /tmp && "$TMP/t/agy" --version 2>&1); then
    say "!! preflight failed ($LABEL):"
    printf '%s\n' "$VER" >&2
    exit 1
  fi
  say "==> preflight ok ($LABEL): $VER"

  cp "$TARGET" "$TMP/old-antigravity.real" 2>/dev/null || true
  rm -f "$TARGET"
  cp "$PAYLOAD" "$TARGET"
  rm -f "$DIR/antigravity"

  if ! NOW=$("$LOADER" --version 2>&1); then
    say "!! post-install self-test failed, rolling back..."
    if [ -f "$TMP/old-antigravity.real" ]; then
      rm -f "$TARGET"
      cp "$TMP/old-antigravity.real" "$TARGET"
    fi
    say "!! rolled back: $("$LOADER" --version 2>&1 || true)"
    exit 1
  fi
  say "==> installed, current version: $NOW"
}

use_musl() {
  if [ -n "$CASE_VER" ]; then
    PKG="$BACKUP/agy_cli_linux_arm64_musl-$CASE_VER.tar.gz"
  else
    PKG=$(ls "$BACKUP"/agy_cli_linux_arm64_musl-*.tar.gz 2>/dev/null | sort | tail -1 || true)
  fi
  [ -n "$PKG" ] && [ -f "$PKG" ] || die "no musl backup package in $BACKUP"

  say "==> using musl backup: $(basename "$PKG")"
  mkdir -p "$TMP/u"
  tar -xzf "$PKG" -C "$TMP/u"
  [ -f "$TMP/u/antigravity" ] || die "no antigravity in archive"
  file "$TMP/u/antigravity" | grep -qi 'static' || die "not a static ELF"

  # pure musl layout: no glibc runtime / interpreter needed
  rm -f "$DIR/glibc" "$DIR/ld-linux-aarch64.so.1"
  preflight_and_install "$TMP/u/antigravity" "musl"
  rm -f "$BIN_DIR/agy"
  ln -s "$LOADER" "$BIN_DIR/agy" 2>/dev/null || true
}

use_glibc() {
  ensure_runtime

  TAG="${CASE_VER:-}"
  URL=""
  SHA512=""
  if [ -z "$TAG" ]; then
    i=1
    while [ "$i" -le 5 ]; do
      body=$(curl -fsSL --http1.1 --retry 3 --retry-all-errors --retry-delay 1 --max-time 25 "$MANIFEST_URL" 2>/dev/null) || body=""
      if [ -n "$body" ]; then
        TAG=$(printf '%s' "$body" | sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
        URL=$(printf '%s' "$body" | sed -n 's/.*"url"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
        SHA512=$(printf '%s' "$body" | sed -n 's/.*"sha512"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
        break
      fi
      sleep 2; i=$((i + 1))
    done
    if [ -z "$TAG" ]; then
      TAG=$(curl -sIL --http1.1 --retry 3 --retry-all-errors --retry-delay 2 --max-time 25 \
            https://github.com/google-antigravity/antigravity-cli/releases/latest 2>/dev/null \
            | grep -i '^location: .*releases/tag/' | tail -1 | sed 's|.*releases/tag/||' | tr -d '\r')
    fi
  fi
  [ -n "$TAG" ] || die "could not determine latest version (network?)"
  [ -n "$URL" ] || URL="https://github.com/google-antigravity/antigravity-cli/releases/download/$TAG/$ASSET"

  say "==> version $TAG"
  say "==> downloading $URL"
  attempt=1
  while :; do
    if [ -s "$TMP/asset.tar.gz" ]; then RESUME="-C -"; else RESUME=""; fi
    # shellcheck disable=SC2086
    if curl -fL --http1.1 --retry 2 --retry-all-errors --retry-delay 2 --max-time 600 $RESUME \
         -o "$TMP/asset.tar.gz" "$URL"; then
      break
    fi
    [ "$attempt" -ge 4 ] && die "download failed: $URL"
    attempt=$((attempt + 1)); sleep 3
  done
  if [ -n "$SHA512" ] && command -v sha512sum >/dev/null 2>&1; then
    got=$(sha512sum "$TMP/asset.tar.gz" | awk '{print $1}')
    [ "$got" = "$SHA512" ] || die "sha512 mismatch (corrupted download)"
    say "==> sha512 ok"
  fi
  tar -xzf "$TMP/asset.tar.gz" -C "$TMP"
  [ -f "$TMP/antigravity" ] || die "no antigravity in archive"
  file "$TMP/antigravity" | grep -Eiq 'aarch64|arm64' || die "not an AArch64 ELF"

  PAYLOAD="$TMP/antigravity"
  if ! file "$PAYLOAD" | grep -qi 'static'; then
    say "==> self-signing (binary-sign-tool -selfSign)"
    sign_elf "$TMP/antigravity" "$TMP/antigravity.signed" "antigravity"
    PAYLOAD="$TMP/antigravity.signed"
  fi

  rm -f "$BACKUP/agy_cli_linux_arm64-$TAG.tar.gz"
  cp "$TMP/asset.tar.gz" "$BACKUP/agy_cli_linux_arm64-$TAG.tar.gz" 2>/dev/null || true
  preflight_and_install "$PAYLOAD" "glibc"
  install_wrapper
}

if [ "$MODE" = "musl" ]; then
  use_musl
else
  use_glibc
fi

#!/usr/bin/env bash
# Build a Debian (.deb) package for the MistRDP Linux desktop client.
#
# Usage:
#   scripts/package-linux-deb.sh --binary <path> --version <X.Y.Z> \
#       --arch <amd64|arm64> --out <output.deb> [--allow-no-shlibs]
#
# --allow-no-shlibs is for packaging tests with non-ELF placeholder binaries only;
# real release builds must resolve their shared-library dependencies via dpkg-shlibdeps.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
ICON_ROOT="$REPO_ROOT/src-tauri/icons"

usage() {
  cat <<'EOF'
Usage: scripts/package-linux-deb.sh --binary <path> --version <X.Y.Z> --arch <amd64|arm64> --out <output.deb> [--allow-no-shlibs]

Options:
  --binary <path>    Compiled mist-rdp executable
  --version <X.Y.Z>  Package version (must match the app version)
  --arch <arch>      Debian architecture: amd64 or arm64
  --out <file.deb>   Destination .deb path
  --allow-no-shlibs  TEST ONLY: fall back to minimal Depends when dpkg-shlibdeps fails
  -h, --help         Show this help
EOF
}

fail() {
  echo "error: $*" >&2
  exit 1
}

BINARY=""
VERSION=""
ARCH=""
OUT=""
ALLOW_NO_SHLIBS=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --binary)
      [ "$#" -ge 2 ] || fail "--binary requires a value"
      BINARY="$2"
      shift 2
      ;;
    --version)
      [ "$#" -ge 2 ] || fail "--version requires a value"
      VERSION="$2"
      shift 2
      ;;
    --arch)
      [ "$#" -ge 2 ] || fail "--arch requires a value"
      ARCH="$2"
      shift 2
      ;;
    --out)
      [ "$#" -ge 2 ] || fail "--out requires a value"
      OUT="$2"
      shift 2
      ;;
    --allow-no-shlibs)
      ALLOW_NO_SHLIBS=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      fail "unknown argument: $1"
      ;;
  esac
done

[ -n "$BINARY" ] || fail "--binary is required"
[ -n "$VERSION" ] || fail "--version is required"
[ -n "$ARCH" ] || fail "--arch is required"
[ -n "$OUT" ] || fail "--out is required"

[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "--version must look like X.Y.Z (got: $VERSION)"
case "$ARCH" in
  amd64|arm64) ;;
  *) fail "--arch must be amd64 or arm64 (got: $ARCH)" ;;
esac

[ -f "$BINARY" ] || fail "binary not found: $BINARY"
[ -x "$BINARY" ] || fail "binary is not executable: $BINARY"

for tool in dpkg-deb du install mktemp; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool not found: $tool"
done

for icon in 32x32.png 128x128.png 128x128@2x.png icon.png; do
  [ -f "$ICON_ROOT/$icon" ] || fail "missing icon source: $ICON_ROOT/$icon"
done
[ -f "$REPO_ROOT/LICENSE" ] || fail "missing license file: $REPO_ROOT/LICENSE"

# Resolve to absolute paths before changing directories anywhere below.
BINARY="$(cd -- "$(dirname -- "$BINARY")" && pwd)/$(basename -- "$BINARY")"
case "$OUT" in
  /*) ;;
  *) OUT="$PWD/$OUT" ;;
esac

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mistrdp-deb.XXXXXX")"
cleanup() {
  rm -rf -- "$TMP_DIR"
}
trap cleanup EXIT

STAGE="$TMP_DIR/root"

install -d -m 0755 \
  "$STAGE/DEBIAN" \
  "$STAGE/usr/bin" \
  "$STAGE/usr/share/applications" \
  "$STAGE/usr/share/icons/hicolor/32x32/apps" \
  "$STAGE/usr/share/icons/hicolor/128x128/apps" \
  "$STAGE/usr/share/icons/hicolor/256x256/apps" \
  "$STAGE/usr/share/icons/hicolor/512x512/apps" \
  "$STAGE/usr/share/doc/mistrdp"

install -m 0755 "$BINARY" "$STAGE/usr/bin/mist-rdp"

install -m 0644 "$ICON_ROOT/32x32.png" "$STAGE/usr/share/icons/hicolor/32x32/apps/mistrdp.png"
install -m 0644 "$ICON_ROOT/128x128.png" "$STAGE/usr/share/icons/hicolor/128x128/apps/mistrdp.png"
install -m 0644 "$ICON_ROOT/128x128@2x.png" "$STAGE/usr/share/icons/hicolor/256x256/apps/mistrdp.png"
install -m 0644 "$ICON_ROOT/icon.png" "$STAGE/usr/share/icons/hicolor/512x512/apps/mistrdp.png"
install -m 0644 "$REPO_ROOT/LICENSE" "$STAGE/usr/share/doc/mistrdp/copyright"

cat > "$STAGE/usr/share/applications/mistrdp.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Version=1.0
Name=MistRDP
GenericName=Remote Desktop Client
Comment=Cross-platform Rust RDP & MistStream remote desktop client
Exec=/usr/bin/mist-rdp %u
Icon=mistrdp
Terminal=false
Categories=Network;RemoteAccess;
Keywords=RDP;Remote Desktop;MistStream;
StartupWMClass=mist-rdp
StartupNotify=true
EOF
chmod 0644 "$STAGE/usr/share/applications/mistrdp.desktop"

# --- Shared library dependencies (exact, from the real ELF binary) -------------
DEPS=""
if command -v dpkg-shlibdeps >/dev/null 2>&1; then
  SHLIBS_DIR="$TMP_DIR/shlibdeps"
  mkdir -p "$SHLIBS_DIR/debian"
  cat > "$SHLIBS_DIR/debian/control" <<'EOF'
Source: mistrdp

Package: mistrdp
Architecture: any
EOF
  set +e
  SHLIBS_OUT="$(cd -- "$SHLIBS_DIR" && dpkg-shlibdeps -O -e "$STAGE/usr/bin/mist-rdp" 2>"$SHLIBS_DIR/stderr.log")"
  SHLIBS_STATUS=$?
  set -e
  if [ "$SHLIBS_STATUS" -eq 0 ] && [ -n "$SHLIBS_OUT" ]; then
    DEPS="${SHLIBS_OUT#shlibs:Depends=}"
    DEPS="${DEPS//$'\r'/}"
    # Trim whitespace and trailing commas so the final Depends has no doubled comma.
    DEPS="${DEPS#"${DEPS%%[![:space:]]*}"}"
    DEPS="${DEPS%"${DEPS##*[![:space:]]}"}"
    DEPS="${DEPS%,}"
    DEPS="${DEPS%"${DEPS##*[![:space:]]}"}"
  fi
  if [ -z "$DEPS" ]; then
    echo "dpkg-shlibdeps could not determine shared library dependencies:" >&2
    if [ -s "$SHLIBS_DIR/stderr.log" ]; then
      sed 's/^/  /' "$SHLIBS_DIR/stderr.log" >&2 || true
    fi
    if [ "$ALLOW_NO_SHLIBS" -eq 1 ]; then
      echo "warning: --allow-no-shlibs is set; using minimal test-only Depends" >&2
      DEPS="libc6, libgtk-3-0t64, libwebkit2gtk-4.1-0, libssl3t64, libasound2t64"
    else
      fail "dpkg-shlibdeps failed; refusing to build a package with missing dependencies (--allow-no-shlibs is test-only)"
    fi
  fi
else
  if [ "$ALLOW_NO_SHLIBS" -eq 1 ]; then
    echo "warning: dpkg-shlibdeps not found; --allow-no-shlibs uses minimal test-only Depends" >&2
    DEPS="libc6, libgtk-3-0t64, libwebkit2gtk-4.1-0, libssl3t64, libasound2t64"
  else
    fail "dpkg-shlibdeps not found (install dpkg-dev)"
  fi
fi

[ -n "$DEPS" ] || fail "resolved dependency list is empty"
FULL_DEPS="$DEPS, libayatana-appindicator3-1 | libappindicator3-1, xdg-utils"

# Size of the installed payload in KiB (control metadata under DEBIAN is excluded).
INSTALLED_SIZE="$(du -sk --exclude=DEBIAN "$STAGE" | cut -f1)"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: mistrdp
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: SHXJ <noreply@shxj.pw>
Homepage: https://github.com/tommy1616/mist-rdp
Installed-Size: ${INSTALLED_SIZE}
Depends: ${FULL_DEPS}
Recommends: gnome-keyring | kwalletmanager | secret-tool
Description: Cross-platform Rust RDP and MistStream remote desktop client
 MistRDP is a graphical remote desktop client written in Rust with the Tauri
 framework. It connects to Windows hosts over RDP and to MistStream hosts for
 low-latency streaming, with saved connection profiles, an encrypted local
 vault, WebDAV sync, LAN host discovery and an automation API.
 .
 This package installs the MistRDP client, desktop entry, icons and docs.
EOF
chmod 0644 "$STAGE/DEBIAN/control"

cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "configure" ]; then
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
        gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
    fi
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database -q /usr/share/applications || true
    fi
fi

exit 0
EOF
chmod 0755 "$STAGE/DEBIAN/postinst"

cat > "$STAGE/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e

case "$1" in
    remove|purge)
        if command -v gtk-update-icon-cache >/dev/null 2>&1; then
            gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
        fi
        if command -v update-desktop-database >/dev/null 2>&1; then
            update-desktop-database -q /usr/share/applications || true
        fi
        ;;
esac

exit 0
EOF
chmod 0755 "$STAGE/DEBIAN/postrm"

mkdir -p -- "$(dirname -- "$OUT")"
rm -f -- "$OUT"

if dpkg-deb --help 2>&1 | grep -q -- '--root-owner-group'; then
  dpkg-deb --root-owner-group --build "$STAGE" "$OUT" >/dev/null
else
  dpkg-deb --build "$STAGE" "$OUT" >/dev/null
fi

echo "Built $OUT"

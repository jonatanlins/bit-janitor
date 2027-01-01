#!/usr/bin/env bash
set -euo pipefail

# Assembles, optionally Developer-ID signs and notarizes (or ad-hoc signs), verifies,
# and archives BitJanitor.app for macOS release builds.
#
# Required env:
#   TAG, ARCH, TARGET, RUNNER_TEMP
# Optional signing/notarization env:
#   APPLE_SIGNING_CERTIFICATE_P12, APPLE_SIGNING_CERTIFICATE_PASSWORD,
#   APPLE_SIGNING_IDENTITY, APPLE_NOTARY_API_KEY, APPLE_NOTARY_KEY_ID,
#   APPLE_NOTARY_ISSUER_ID

: "${TAG:?TAG is required}"
: "${ARCH:?ARCH is required}"
: "${TARGET:?TARGET is required}"
: "${RUNNER_TEMP:?RUNNER_TEMP is required}"

APP="dist/stage/BitJanitor.app"
CONTENTS="$APP/Contents"
# Start clean: one job packages several architectures in turn.
rm -rf "$APP"
mkdir -p "$CONTENTS/MacOS" "$CONTENTS/Resources"

cp "target/${TARGET}/release/bit-janitor" "$CONTENTS/MacOS/bit-janitor"
cp packaging/macos/Info.plist "$CONTENTS/Info.plist"
sh packaging/macos/make-icns.sh assets/bit-janitor.svg "$CONTENTS/Resources/BitJanitor.icns"

KEYCHAIN_PATH=""
CERT_P12=""
KEY_P8=""
NOTARIZE_ZIP=""
ORIG_KEYCHAINS=""

cleanup() {
  if [ -n "$ORIG_KEYCHAINS" ]; then
    # Restore original search list without failing cleanup
    eval "security list-keychain -d user -s $ORIG_KEYCHAINS" >/dev/null 2>&1 || true
  fi
  if [ -n "$KEYCHAIN_PATH" ] && [ -f "$KEYCHAIN_PATH" ]; then
    security delete-keychain "$KEYCHAIN_PATH" >/dev/null 2>&1 || true
  fi
  rm -f "$CERT_P12" "$KEY_P8" "$NOTARIZE_ZIP"
}
trap cleanup EXIT

if [ -n "${APPLE_SIGNING_CERTIFICATE_P12:-}" ] && [ -n "${APPLE_SIGNING_IDENTITY:-}" ]; then
  KEYCHAIN_PATH="$RUNNER_TEMP/build.keychain-db"
  KEYCHAIN_PASS="ci-temp-keychain"
  CERT_P12="$RUNNER_TEMP/cert.p12"
  ORIG_KEYCHAINS="$(security list-keychain -d user | tr '\n' ' ')"

  printf '%s' "$APPLE_SIGNING_CERTIFICATE_P12" | base64 --decode > "$CERT_P12"
  security create-keychain -p "$KEYCHAIN_PASS" "$KEYCHAIN_PATH"
  security set-keychain-settings -lut 21600 "$KEYCHAIN_PATH"
  security unlock-keychain -p "$KEYCHAIN_PASS" "$KEYCHAIN_PATH"
  security import "$CERT_P12" -P "${APPLE_SIGNING_CERTIFICATE_PASSWORD:-}" -A -t cert -f pkcs12 -k "$KEYCHAIN_PATH"
  security list-keychain -d user -s "$KEYCHAIN_PATH"
  security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$KEYCHAIN_PASS" "$KEYCHAIN_PATH"

  codesign --force --deep --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" "$APP"

  if [ -n "${APPLE_NOTARY_API_KEY:-}" ] && [ -n "${APPLE_NOTARY_KEY_ID:-}" ] && [ -n "${APPLE_NOTARY_ISSUER_ID:-}" ]; then
    KEY_P8="$RUNNER_TEMP/AuthKey.p8"
    NOTARIZE_ZIP="$RUNNER_TEMP/notarize.zip"
    printf '%s' "$APPLE_NOTARY_API_KEY" | base64 --decode > "$KEY_P8"
    ditto -c -k --keepParent "$APP" "$NOTARIZE_ZIP"
    xcrun notarytool submit "$NOTARIZE_ZIP" \
      --key "$KEY_P8" \
      --key-id "$APPLE_NOTARY_KEY_ID" \
      --issuer "$APPLE_NOTARY_ISSUER_ID" \
      --wait
    xcrun stapler staple "$APP"
  fi
else
  codesign --force --deep --sign - "$APP"
fi

codesign --verify --deep --strict "$APP"
ditto -c -k --keepParent "$APP" "dist/bit-janitor-${TAG}-${ARCH}-macos.zip"

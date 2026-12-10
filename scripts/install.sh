#!/bin/sh
# install.sh - build tgc, sign it with a stable identity, install to ~/.local/bin.
#
# macOS privacy (TCC) remembers a binary by its code signature. An ad-hoc
# (linker) signature changes with every rebuild, so each reinstall re-prompts
# for "access data from other apps". Signing with a fixed certificate and a
# fixed identifier keeps the designated requirement stable across rebuilds.
#
# Identity: $TGC_SIGN_IDENTITY, else the first keychain identity named
# "tgc Local Code Signing" (a self-signed code-signing certificate is enough).
set -eu

cd "$(dirname "$0")/.."
DEST="${TGC_INSTALL_DIR:-$HOME/.local/bin}"
IDENT="${TGC_SIGN_IDENTITY:-}"

if [ -z "$IDENT" ]; then
    IDENT=$(security find-identity -p codesigning 2>/dev/null \
        | awk '/"tgc Local Code Signing"/ { print $2; exit }')
fi
if [ -z "$IDENT" ]; then
    echo "install.sh: no signing identity; set TGC_SIGN_IDENTITY or create" >&2
    echo "            a \"tgc Local Code Signing\" certificate (see README)." >&2
    exit 12
fi

cargo build --release
BIN_BYTES=$(wc -c < target/release/tgc | tr -d ' ')
MAX_BYTES=3019898
if [ "$BIN_BYTES" -ge "$MAX_BYTES" ]; then
    echo "install.sh: release binary exceeds 2.88 MB budget ($BIN_BYTES bytes)" >&2
    exit 12
fi
mkdir -p "$DEST"
STAGE=$(mktemp "$DEST/.tgc.XXXXXX")
cleanup() { rm -f "$STAGE"; }
trap cleanup EXIT INT TERM
cp target/release/tgc "$STAGE"
chmod 0755 "$STAGE"
codesign --force --sign "$IDENT" --identifier com.local.tgc \
    --options runtime "$STAGE"
mv -f "$STAGE" "$DEST/tgc"
trap - EXIT INT TERM
codesign --verify --strict "$DEST/tgc"
codesign -dr - "$DEST/tgc" 2>&1 | sed -n 's/^designated => /designated: /p'
"$DEST/tgc" --version

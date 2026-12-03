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
mkdir -p "$DEST"
cp target/release/tgc "$DEST/tgc.new"
codesign --force --sign "$IDENT" --identifier com.local.tgc \
    --options runtime "$DEST/tgc.new"
mv -f "$DEST/tgc.new" "$DEST/tgc"
codesign --verify --strict "$DEST/tgc"
codesign -dr - "$DEST/tgc" 2>&1 | sed -n 's/^designated => /designated: /p'
"$DEST/tgc" --version

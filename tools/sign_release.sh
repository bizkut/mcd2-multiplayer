#!/bin/sh
# Signs a draft release, so that consoles accept it as an update. Run it after trying the file on a PS5:
#   tools/sign_release.sh 0.9.8 dist/mcd2-server.elf
# The file must be the one of the draft. The key is made once and kept on no server:
#   openssl ecparam -name prime256v1 -genkey -noout -out update.pem
# Its public half is src/update_key.h. Without the key no console accepts another update: keep a copy.
set -e
version=$1 elf=$2 key=${MCD2_UPDATE_KEY:-$HOME/.config/mcd2-release/update.pem} repo=bizkut/mcd2-multiplayer
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
LC_ALL=C grep -aqF "mcd2-server $version is running." "$elf" || { echo "$elf is not version $version"; exit 1; }
sum=$(openssl dgst -sha256 -r "$elf" | cut -d' ' -f1)
printf 'mcd2-server %s %s %s' "$version" "$(($(wc -c < "$elf")))" "$sum" > "$out/line"
openssl dgst -sha256 -sign "$key" -out "$out/signature" "$out/line"
{ cat "$out/line"; echo; openssl base64 -A -in "$out/signature"; echo; } > "$out/mcd2-server.update"
if [ "$3" ]; then cp "$out/mcd2-server.update" "$3"; exit; fi # only write it
gh release download "v$version" --repo "$repo" --pattern mcd2-server.elf --dir "$out"
cmp "$elf" "$out/mcd2-server.elf"
gh release upload "v$version" "$out/mcd2-server.update" --repo "$repo" --clobber
echo "signed v$version"

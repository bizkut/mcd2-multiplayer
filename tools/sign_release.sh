#!/bin/sh
# Signs a draft release, so that consoles accept it as an update, and adds the list for Payload Manager
# (pldmgr), whose address is releases/latest/download/payloads.json. Run it after trying the file on a PS5:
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
cat > "$out/payloads.json" <<END
{
  "name": "mcd2-server",
  "payloads": [
    {
      "id": "mcd2-server",
      "name": "mcd2-server",
      "filename": "mcd2-server_v$version.elf",
      "url": "https://github.com/$repo/releases/download/v$version/mcd2-server.elf",
      "description": "Online co-op for Minecraft Dungeons II (PPSA16064, version 01.100.100). Unofficial. Load it, then start the game.",
      "version": "v$version",
      "last_update": "$(date -u +%Y-%m-%d)",
      "category": "Games",
      "checksum": "$sum",
      "author": "bizkut",
      "source": "https://github.com/$repo/releases",
      "details_url": "https://raw.githubusercontent.com/$repo/main/README.md"
    }
  ]
}
END
if [ "$3" ]; then cp "$out/mcd2-server.update" "$out/payloads.json" "$3"; exit; fi # only write them into this folder
gh release download "v$version" --repo "$repo" --pattern mcd2-server.elf --dir "$out"
cmp "$elf" "$out/mcd2-server.elf"
gh release upload "v$version" "$out/mcd2-server.update" "$out/payloads.json" --repo "$repo" --clobber
echo "signed v$version"

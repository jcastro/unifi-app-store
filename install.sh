#!/bin/bash
# UniFi App Store. Download a release from GitHub over HTTPS.
# The private launcher uses a temporary URL and the exact ZIP checksum.
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
version=1.7.3
root="UniFi-App-Store-$version"
base="https://github.com/jcastro/unifi-app-store/releases/download/v$version"
[[ $EUID = 0 && -d /data && -d /run/systemd/system ]] || { echo 'Open the gateway console as an administrator.' >&2; exit 1; }
[[ -t 0 && -t 1 ]] || { echo 'Paste this line in an interactive gateway terminal.' >&2; exit 1; }
for tool in curl python3 sha256sum ubnt-device-info; do command -v "$tool" >/dev/null || { echo "Missing $tool on the gateway." >&2; exit 1; }; done
tmp=$(mktemp -d /data/.unifi-app-install.XXXXXXXX)
trap 'cd /data; rm -r -- "$tmp"' EXIT
trap 'exit 1' INT TERM HUP
cd "$tmp"
fetch(){ curl -q --proto '=https' --proto-redir '=https' --max-time 150 --retry 1 --max-filesize 33554432 -fsSL "$1" -o "$2"; }
echo "Downloading UniFi App Store $version on the gateway…"
if ! fetch "$base/$root.zip.sha256" check;then
    echo 'Cannot access the release. Check internet access and the release URL.' >&2
    exit 1
fi
read -r digest file < check
[[ "$file" = "$root.zip" && $digest =~ ^[a-f0-9]{64}$ ]] || { echo "Invalid published checksum." >&2; exit 1; }
fetch "$base/$file" package.zip
echo "$digest  package.zip" | sha256sum -c --quiet
python3 -IB -m zipfile -e package.zip .
cd "$root"
bash ./install-gateway.sh "$@" </dev/tty

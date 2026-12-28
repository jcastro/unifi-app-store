#!/bin/bash
# NetBird for the UCG Fiber. This launcher never calls the store updater.
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
tag=netbird-v0.1.0-beta.1
name=UniFi-NetBird-0.1.0-beta.1.zip
sha=9e8c4ae01dc7a327d2fdcc3fbfc9cdeb8b366c6774948892b216d3d27bc60fb0
if (( $# > 1 )) || [[ $# == 1 && $1 != --check ]]; then echo "Use the preview launcher or --check."; exit 2; fi
[[ $EUID = 0 && -d /data && -d /run/systemd/system && $(uname -m) = aarch64 ]] || { echo "Use a UCG Fiber administrator terminal."; exit 1; }
[[ ${1:-} = --check || ( -t 0 && -t 1 ) ]] || { echo "Use an interactive terminal.";exit 1; }
for tool in systemd-run ubnt-device-info curl python3 sha256sum; do
    command -v "$tool" >/dev/null || { echo "Missing $tool.";exit 1; }
done
python3 -IBc 'import sys; sys.exit(sys.version_info < (3,9))' || { echo "Python 3.9 or later required."; exit 1; }
dir=$(mktemp -d /data/.uas-netbird.XXXXXXXX)
trap 'rm -f -- "$dir/$name"; rmdir "$dir"' EXIT
trap 'exit 1' HUP TERM INT
echo "Downloading the temporary NetBird preview…"
curl -q -fsSL --proto '=https' --proto-redir '=https' --retry 1 --max-time 120 --max-filesize 18000000 \
    "https://github.com/jcastro/unifi-app-store/releases/download/$tag/$name" -o "$dir/$name"
printf '%s  %s\n' "$sha" "$dir/$name" | sha256sum --quiet -c -
# Only the read-only bind mount can traverse the private parent directory.
chmod 644 "$dir/$name"
python3 -IBu "$dir/$name" "$@"

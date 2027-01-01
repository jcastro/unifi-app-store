#!/bin/bash
# UniFi App Store. Download a release from GitHub over HTTPS.
# The private launcher uses a temporary URL and the exact ZIP checksum.
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
version=1.8.25
root="UniFi-App-Store-$version"
base="https://github.com/jcastro/unifi-app-store/releases/download/v$version"
[[ $EUID = 0 && -d /data && -d /run/systemd/system ]] || { echo 'Open the gateway console as an administrator.' >&2; exit 1; }
[[ -t 0 && -t 1 ]] || { echo 'Paste this line in an interactive gateway terminal.' >&2; exit 1; }
for tool in curl python3 sha256sum ubnt-device-info; do command -v "$tool" >/dev/null || { echo "Missing $tool on the gateway." >&2; exit 1; }; done
tmp=$(mktemp -d /data/.unifi-app-install.XXXXXXXX)
trap 'cd /data; rm -r -- "$tmp"' EXIT
trap 'exit 1' INT TERM HUP
cd "$tmp"
# The tag and installer can appear before the two release files. Share one
# retry across both downloads. Never substitute a different release.
retry_404=yes
fetch(){
    local status rc
    while true; do
        rc=0
        status=$(curl -q --proto '=https' --proto-redir '=https' --max-time 150 --retry 1 \
            --max-filesize 33554432 -fsSL "$1" -o "$2" -w '%{http_code}' 2>curl.log) || rc=$?
        if [[ $rc == 0 && $status == 200 ]]; then return 0; fi
        case "$rc:$status" in
            22:404)
                if [[ $retry_404 == yes ]]; then
                    retry_404=no
                    echo "GitHub cannot find the $version download (HTTP 404). It may still be publishing. Retrying once in 10 seconds. Press Ctrl+C to cancel." >&2
                    sleep 10
                    continue
                fi
                echo "UniFi App Store $version is unavailable (HTTP 404). Run the same installer again in a few minutes." >&2
                echo "Check this release at https://github.com/jcastro/unifi-app-store/releases/tag/v$version" >&2 ;;
            22:408|22:429|22:5??)
                echo "GitHub is temporarily unavailable (HTTP $status). Try again in a few minutes." >&2 ;;
            6:*|7:*|28:*)
                echo "Could not connect to GitHub. Check the gateway's internet connection and DNS." >&2 ;;
            18:*|56:*)
                echo 'The download was interrupted. Check your connection and try again.' >&2 ;;
            *)
                cat curl.log >&2
                echo "Download failed for UniFi App Store $version (HTTP $status, curl $rc)." >&2 ;;
        esac
        return 1
    done
}
echo "Downloading UniFi App Store $version on the gateway…"
fetch "$base/$root.zip.sha256" check
if ! read -r digest file < check || [[ $file != "$root.zip" || ! $digest =~ ^[a-f0-9]{64}$ ]]; then
    echo 'Invalid published checksum.' >&2
    exit 1
fi
fetch "$base/$file" package.zip
echo "$digest  package.zip" | sha256sum -c --quiet || { echo 'ZIP verification failed. Download a fresh copy.' >&2; exit 1; }
if ! python3 -IB -m zipfile -e package.zip . 2>/dev/null || [[ ! -f $root/install-gateway.sh ]]; then
    echo "Cannot unpack UniFi App Store $version. Check free space and download a fresh copy." >&2
    exit 1
fi
cd "$root"
bash ./install-gateway.sh "$@" </dev/tty

#!/usr/bin/env python3
"""Generate a temporary installation command for a release asset."""
from __future__ import annotations
import argparse
import json
import re
import shutil
import subprocess as sp
import sys
import urllib.error
import urllib.parse
import urllib.request

REPO='jcastro/unifi-app-store'
VERSION='1.8.20'
NAME='UniFi-App-Store-'+VERSION
HOSTS={'release-assets.githubusercontent.com','objects.githubusercontent.com'}
API='https://api.github.com/repos/'+REPO

class FirstHop(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

def request(path,media,auth):
    opener=urllib.request.build_opener(FirstHop)
    req=urllib.request.Request(API+path,headers={'Accept':media,'User-Agent':'UniFi-App-Store-Owner',
                                                'Authorization':'Bearer '+auth})
    return opener.open(req,timeout=20)

def private_asset():
    if not shutil.which('gh'):raise ValueError('Install GitHub CLI on your computer and run gh auth login.')
    token=sp.check_output(['gh','auth','token','--hostname','github.com'],text=True,stderr=sp.DEVNULL).strip()
    if not token:raise ValueError('Sign in with gh auth login.')
    with request('/releases?per_page=100','application/vnd.github+json',token) as response:
        releases=json.load(response)
    matches=[x for x in releases if x['tag_name']=='v'+VERSION]
    if len(matches)!=1:raise ValueError('Version unavailable')
    release=matches[0]
    item,=[a for a in release['assets'] if a['name']==NAME+'.zip' and a['state']=='uploaded']
    digest=item.get('digest') or ''
    if not re.fullmatch('sha256:[0-9a-f]{64}',digest):raise ValueError('The ZIP has no verifiable checksum.')
    try:
        with request('/releases/assets/'+str(int(item['id'])),'application/octet-stream',token):
            raise ValueError('GitHub did not return a temporary link.')
    except urllib.error.HTTPError as error:
        if error.code not in (302,307):raise
        return error.headers['Location'],digest[7:]

def command(url,digest):
    dest=urllib.parse.urlsplit(url)
    if (dest.scheme!='https' or dest.netloc not in HOSTS or not dest.query or
        not re.fullmatch(r"[a-zA-Z0-9_./%:?=+&~-]+",url) or not re.fullmatch('[a-f0-9]{64}',digest)):
        raise ValueError('Unsupported download source or checksum.')
    # Signed URL authorizes only this one ZIP. It is not a GitHub access token.
    pieces=[
      'set -eu','umask 077','export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
      '[ "$(id -u)" = 0 ] && [ -d /data ] && [ -d /run/systemd/system ] && command -v ubnt-device-info >/dev/null || { echo "Open Debug or SSH as an administrator on the UniFi gateway."; exit 1; }',
      '[ -t 0 ] && [ -t 1 ] || { echo "Paste this line in an interactive gateway terminal."; exit 1; }',
      'for x in bash python3 curl sha256sum; do command -v "$x" >/dev/null || { echo "Missing $x on the gateway."; exit 1; }; done',
      'd=$(mktemp -d /data/.app-store.XXXXXXXX)',
      "trap 'cd /data; rm -r -- \"$d\"' EXIT","trap 'exit 1' HUP TERM INT",'cd "$d"',
      "printf '%s\\n' 'url = \""+url+"\"' | curl -q --proto '=https' --proto-redir '=https' --max-time 150 --max-filesize 33554432 -fsSL -K - -o app.zip || { echo 'Download failed. Check internet access and request a new link if needed.'; exit 1; }",
      "echo '"+digest+"  app.zip' | sha256sum -c --quiet || { echo 'File verification failed. Download a fresh copy.'; exit 1; }",
      'python3 -IB -m zipfile -e app.zip .','cd '+NAME,'bash ./install-gateway.sh </dev/tty']
    return '( '+ '; '.join(pieces)+' )'

def main():
    parser=argparse.ArgumentParser(description='Create a command to paste into UniFi Debug or SSH')
    parser.add_argument('--copy',action='store_true',help='copy to the macOS clipboard')
    args=parser.parse_args()
    line=command(*private_asset())
    if args.copy:
        sp.run(['pbcopy'],input=line,text=True,check=True)
        print('Temporary command copied. Paste it into Debug or SSH on the gateway. Keep it private.')
    else:
        print(line)

if __name__=='__main__':
    try:main()
    except (OSError,ValueError,TypeError,KeyError,sp.SubprocessError,urllib.error.URLError):
        sys.exit('Could not generate the command. Check GitHub CLI access to the release and try again.')

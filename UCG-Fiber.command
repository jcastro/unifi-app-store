#!/bin/bash
# Native menu for macOS Terminal.
set -u
cd "$(dirname "$0")" || exit 1
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
export PYTHONDONTWRITEBYTECODE=1
echo 'UniFi App Store   ·   Legacy SSH menu'
echo 'For supported UniFi gateways. Opening this menu makes no changes.'
echo 'Management requires SSH. Direct HTTPS dashboard access works with SSH off.'
python3 -c 'import sys; sys.exit(sys.version_info < (3,9))' || { echo 'Python 3.9 or later required.'; exit 1; }
valid_gateway() {
    python3 -c 'import sys,ipaddress,compat; ip=ipaddress.IPv4Address(sys.argv[1]);sys.exit(not any(ip in n for n in compat.PRIVATE))' "$1" 2>/dev/null
}
suggestion=$(route -n get default 2>/dev/null | awk '/gateway:/{print $2;exit}')
if ! valid_gateway "$suggestion"; then suggestion=""; fi
read -r -p "Private console IP [$suggestion] > " host || exit 0
host=${host:-$suggestion}
valid_gateway "$host" || { echo 'Enter a valid private IP.'; exit 1; }
read -r -p 'SSH port [22] > ' ssh_port || exit 0
ssh_port=${ssh_port:-22}
if [[ ! $ssh_port =~ ^[1-9][0-9]{0,4}$ ]] || (( ssh_port > 65535 )); then echo 'Invalid SSH port.'; exit 1; fi
run_ucg() { python3 ./ucg.py --host "$host" --ssh-port "$ssh_port" "$@"; }
confirm_action() {
    local pick
    if [[ -t 0 && -t 1 ]]; then
        python3 -EB -c 'import sys,wizard; sys.exit(0 if wizard.actions(sys.argv[1],safe_default=sys.argv[1] not in ("Install","Update")) else 1)' "$1"
    else
        read -r -p "1  $1    2  Cancel [2] > " pick || return 1
        [[ "$pick" = 1 ]]
    fi
}
setup_ucg() {
    local netif origin ip action dns network extra lists forward profile
    echo 'This installation persists across reboots and may affect your warranty. Back up UniFi first.'
    echo 'AdGuard will start at boot. Network DHCP and DNS stay unchanged.'
    netif=$(route -n get "$host" 2>/dev/null | awk '/interface:/{print $2;exit}')
    ip=$(ipconfig getifaddr "$netif" 2>/dev/null || true)
    read -r -p "LAN IP/prefix for $host [auto] > " network || return
    read -r -p "IP of the only device allowed to open the dashboard [$ip] > " origin || return
    origin=${origin:-$ip}
    if [[ -z "$origin" || $origin = */* ]]; then echo 'Enter a client IP.'; return 1; fi
    local opts=(--lan "${network:-auto}" --panel-from "$origin")
    echo 'Who can query AdGuard directly on its alternative port?'
    echo '  1   Gateway only'
    echo '  2   Gateway and dashboard client'
    echo '  3   All clients on the selected LAN and any VLANs you add'
    read -r -p 'Choose [1] > ' dns || return
    case "${dns:-1}" in
      1) opts+=(--local-dns) ;;
      2) opts+=(--dns-from "$origin") ;;
      3) while true; do
           read -r -p 'Gateway IP/prefix on another DNS VLAN (Enter to finish) > ' extra || return
           [[ -n "$extra" ]] || break
           opts+=(--extra-lan "$extra")
         done ;;
      *) echo 'Invalid option.'; return 1 ;;
    esac
    read -r -p 'Filters · 1 AdGuard list, 2 four lists, 3 import AdGuardHome.yaml [2] > ' lists || return
    case "${lists:-2}" in
      1) ;;
      2) opts+=(--four-lists) ;;
      3) read -r -p 'Local trusted backup path without quotes > ' profile || return
         [[ -f $profile ]] || { echo 'File not found.'; return 1; }
         opts+=(--import-adguard "$profile") ;;
      *) echo 'Invalid option.'; return 1 ;;
    esac
    read -r -p 'Optional upstream DNS, IPv4 or https://IP/dns-query [encrypted Cloudflare] > ' forward || return
    if [[ -n "$forward" ]]; then opts+=(--upstream "$forward"); fi
    run_ucg --apps adguard plan "${opts[@]}" || return 1
    echo 'Review IPs and access. Ports will be checked again during installation.'
    echo 'Set a password for admin. Check the SHA-256 fingerprint before signing in.'
    confirm_action Install || return 0
    run_ucg --apps adguard install "${opts[@]}" || return 1
}
open_ucg() {
    local port saved=13443
    if [[ -r ".cache/ports-$host" ]]; then
        read -r _ saved < ".cache/ports-$host" || saved=13443
        if [[ $saved == 0 ]]; then echo 'This installation only has a local dashboard. See the guide.'; return 1; fi
    fi
    read -r -p "Dashboard HTTPS port [$saved] > " port || return
    port=${port:-$saved}
    if [[ ! $port =~ ^[1-9][0-9]{3,4}$ ]] || (( port < 1024 || port > 65535 )); then echo 'Invalid port.'; return 1; fi
    echo 'Check the certificate fingerprint with option 4.'
    open "https://$host:$port"
}
tailscale_ucg() {
    local choice name subnet
    printf '\n%s\n' 'Tailscale   ·   Choose an action'
    echo '  1   Link account and choose name'
    echo '  2   Advertise a subnet'
    echo '  3   Offer an exit node'
    echo '  4   Advertise a subnet and exit node'
    echo '  5   Withdraw routes and block incoming connections'
    echo '  0   Back'
    read -r -p '> ' choice || return
    case "$choice" in
      1) read -r -p 'Name [ucg-fiber] > ' name || return
         run_ucg login --hostname "${name:-ucg-fiber}" ;;
      2|3|4)
         echo 'This replaces current advertisements and allows incoming connections according to tailnet policies.'
         echo 'Check those policies and the routes advertised by other devices before continuing.'
         local args=(routes --allow-incoming)
         if [[ $choice != 3 ]]; then
             read -r -p 'Subnet in CIDR notation, e.g. 192.168.1.0/24 > ' subnet || return
             args+=(--subnet "$subnet")
         fi
         if [[ $choice != 2 ]]; then args+=(--exit-node); fi
         if confirm_action Advertise; then run_ucg "${args[@]}"; fi ;;
      5) echo 'Withdraw all advertised routes?'
         if confirm_action Remove; then run_ucg routes; fi ;;
    esac
}
while true; do
    printf '\n%s\n' "Selected gateway   $host"
    cat <<'MENU'
  1   Read-only diagnostics
  2   Run an isolated test before installing
  3   Advanced AdGuard Home setup
  4   Status and certificate fingerprint
  5   Configure Tailscale
  6   Open AdGuard in a browser
  7   Restore services from /data
  8   Uninstall and keep data
  9   Read the guide
 10   Update using this package
 11   Restore the previous release and settings
 12   Open the app wizard to install one app
  0   Exit
MENU
    read -r -p '> ' option || exit 0
    case "$option" in
        0) exit 0 ;;
        12) exec sh ./setup.sh ;;
        1) run_ucg doctor ;;
        2) run_ucg trial ;;
        3) setup_ucg ;;
        4) run_ucg status ;;
        5) tailscale_ucg ;;
        6) open_ucg ;;
        7) run_ucg repair ;;
        8) if confirm_action Uninstall; then run_ucg uninstall; fi ;;
        9) less ./README.md ;;
        10) if confirm_action Update; then run_ucg update; fi ;;
        11) echo 'AdGuard settings changed since the update will be lost.'
            if confirm_action 'Roll back'; then run_ucg rollback; fi ;;
        *) echo 'Choose a menu option.' ;;
    esac
done

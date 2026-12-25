# Testing

## Test your gateway

Check [compatibility](COMPATIBILITY.md), back up UniFi and keep local access to the gateway. Follow the [quick start](README.md#quick-start) for **one app**.

- **AdGuard Home** — Type **a**, press **Enter** and choose **Test on this computer only**. Limit dashboard access to that device. Open the HTTPS dashboard and [run both DNS checks](https://github.com/jcastro/unifi-app-store/blob/main/docs/installation.md#check-dns-before-changing-dhcp) from that computer. Expect `0.0.0.0` for `dns-healthcheck.test` and a normal address for `example.org`. Leave DHCP unchanged.
- **Tailscale** — Leave subnets and the exit node off. Sign in, choose **Check connection** and [check the device in Machines](https://github.com/jcastro/unifi-app-store/blob/main/docs/tailscale.md#check-approvals).
- **Movistar Triple VLAN** — On a spare line, verify the VLAN 6 port before choosing TV or phone. [Check real service and removal](docs/movistar.md).
- **StopLiga** — Select one test device and an existing VPN. Use **Sync now** and compare the reported state with the UniFi policy table. With no active blocks, a new installation should have no route.

Confirm that [Site Manager](https://unifi.ui.com/) shows the gateway online. If you already have a restart planned, repeat the checks afterward. See [Recovery](https://github.com/jcastro/unifi-app-store/blob/main/docs/recovery.md#restore-an-installation) if an app stays offline.

**[Share your results](https://github.com/jcastro/unifi-app-store/issues/new?template=gateway-test.yml)** even if everything worked or setup stopped at the compatibility check. Reports are public. Omit credentials, login links, IP addresses, device names, screenshots and raw logs.

## Gateway results

### UniFi Express 7 results

UniFi App Store 1.5.4 passed isolated trials on one ARM64 UX7 running UniFi OS 5.2.17 and Network 10.6.111. AdGuard Home 1.0.3 and Tailscale 1.106.6 started separately and together.

- **AdGuard Home** passed positive and blocked DNS checks over UDP and TCP. The local dashboard API required authentication. With the default AdGuard DNS filter and Tailscale running, all 20 UDP and 20 TCP queries for a listed domain returned `0.0.0.0`.
- **Tailscale** stayed in `NeedsLogin`. The isolated node saved and cleared a test subnet and IPv4/IPv6 exit node settings. No routes were shared with a tailnet.
- **Resources** at 61 seconds were about 61 MiB RSS for AdGuard Home and 29 MiB RSS for Tailscale, with 1,014 MiB available on the gateway. Neither process restarted. These figures describe a short test with no VPN traffic.
- **Cleanup** removed both temporary apps. Site Manager stayed accessible. The boot ID, IPv4 routes, policy rules, DNS listeners and resolver configuration matched the baseline.

Still untested on this model: persistent installation, LAN filtering, remote dashboard access, authenticated VPN traffic, reboot recovery and firmware upgrades.

### UCG Fiber results

On December 23, 2026, one UCG Fiber running UniFi OS 6.0.19 and Network 11.1.61 completed a reboot with UniFi App Store 1.5.0. Both apps started automatically.

| Check | Observed after reboot |
| --- | --- |
| AdGuard Home 1.0.3 | The configuration file was unchanged. The HTTPS dashboard opened and DNS filtering worked over UDP and TCP. |
| Tailscale 1.106.6 | The gateway kept its identity and advertised subnet. A client downloaded data through its IPv4 exit node. |
| UniFi | Local access returned and Site Manager showed the gateway online. |

This run covered one reboot on the same firmware. A physical firmware upgrade, long-term stability and IPv6 exit traffic remain unverified. If a firmware upgrade removes every startup entry, [run Repair locally](https://github.com/jcastro/unifi-app-store/blob/main/docs/recovery.md#after-a-restart-or-firmware-upgrade).

On Network 11.1.65, a local build running StopLiga 0.1.1 completed a live feed sync with AdGuard and Tailscale installed. An earlier controlled test sent traffic from one client to one reported address through a real UniFi VPN. A second address kept its original route. Removing the policy restored normal routing. A real mass blocking event remains untested.

## Movistar Triple VLAN

[Lab coverage](docs/movistar.md#lab-coverage) includes TV, phone, combined setup, reconfiguration, removal and recovery. Real Movistar service and gateway firmware changes still need field validation.

Linux ARM64 CI creates an isolated network with a pre-existing firewall policy. It removes the TV routing rules, checks recovery twice for duplicates, adds a conflicting higher-priority route and compares the network with its original state after removal. See [the field test](docs/movistar.md#test-a-routing-refresh) for the WireGuard case.

[Heriberto tested detection on a UCG Fiber](https://github.com/jcastro/unifi-app-store/issues/3) using PPPoE on a switch port. Offline tests cover direct and switch ports, multiple candidates, inactive VLANs, bridges and bonds.

## Local checks

Use Python 3.9 or later. Before tagging a release, run the Mac tests locally.

```sh
bash ci/check-mac.sh
```

This tests a temporary copy of the last commit. Uncommitted edits are excluded. To check a published version, pass its tag, for example `bash ci/check-mac.sh v1.7.5`. The command does not push code or contact a gateway.

For the full set of packaging checks, use a clean checkout.

```sh
python3 -EB -m unittest discover -s tests
python3 -IB -m unittest discover -s ci
python3 -IB ci/verify.py source
python3 -IB tools/build_package.py
python3 -IB ci/verify.py package
```

The build also runs the test suite from the extracted ZIP. An existing ZIP for the same version cannot be overwritten with different contents.

## What GitHub tests

[Installer checks](https://github.com/jcastro/unifi-app-store/actions/workflows/checks.yml) run on Linux ARM64 for pushes, pull requests, tags, releases and manual runs. Python 3.9 checks minimum compatibility. Python 3.12 also runs the service tests. The package and publishing jobs use ARM64.

| Area | Coverage |
| --- | --- |
| AdGuard memory | Different RAM sizes, enabled and disabled lists, cache changes, low memory, interrupted writes and recovery. Disposable Linux runners check actual cgroup limits and process continuity using a temporary isolated service. |
| Boot recovery | Simulated firmware and storage changes, real systemd service loss and re-creation on disposable Linux runners, isolated DNS fallback, offline starts and uninstall. These checks do not replace a real firmware upgrade. |
| Wizard | One app per run, default and advanced choices, multi-input rejection, cancellation, terminal sizes and interrupted input. |
| Install another app | All six installation orders in the ARM64 lab, saved data, update preferences, duplicate choices, conflicting files and recovery after a failed switch or interrupted installation. Filesystem tests simulate systemd and gateway connectivity. |
| DHCP DNS check | Read-only access, tagged IPv4 pools, manual and mixed DNS, missing or external DHCP, non-default gateway IPs, single-device mode, SSH and repeat checks. |
| Independent apps | Per-app menus and service files, DNS preferences on startup, route changes, resume and rollback, plus cancellation and upgrade checks for legacy redirects. |
| Linux ARM64 | Verified app binaries on loopback in disposable network and process namespaces, both separately and together. DNS blocking, a positive UDP/TCP response and an unauthenticated Tailscale node. |
| Dashboard | Real HTTPS helper with authorized and excluded clients on three isolated networks. Tests cover reordered sockets, missing listeners, permission failures and a launcher that exits early. |
| Extensibility | Sample service, stable app numbers, isolated settings and removal, restricted permissions, saved configuration, restart and invalid data. |
| Distribution | Quick start commands, incomplete downloads, links, screenshots, release metadata, ZIP contents, permissions, checksum and published assets. |

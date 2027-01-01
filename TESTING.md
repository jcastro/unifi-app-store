# Testing

## Test your gateway

Check [compatibility](COMPATIBILITY.md), back up UniFi and keep local access to the gateway. Follow the [quick start](README.md#quick-start) for **one app**.

- **AdGuard Home** — Type **a**, press **Enter** and choose **Test on this computer only**. Limit dashboard access to that device. Open the HTTPS dashboard and [run both DNS checks](https://github.com/jcastro/unifi-app-store/blob/main/docs/installation.md#check-dns-before-changing-dhcp) from that computer. Expect `0.0.0.0` for `dns-healthcheck.test` and a normal address for `example.org`. Leave DHCP unchanged.
- **Tailscale** — Leave subnets and the exit node off. Sign in and [verify the device on your control server](https://github.com/jcastro/unifi-app-store/blob/main/docs/tailscale.md#check-approvals).
- **Movistar Triple VLAN** — On a spare line, verify the VLAN 6 port before choosing TV or phone. [Check real service and removal](docs/movistar.md).
- **StopLiga** — Select one test device and an existing VPN. Use **Sync now** and compare the reported state with the UniFi policy table. With no active blocks, a new installation should have no route.
- **NetBird** — Use [Client only](docs/netbird.md) with a restricted group. Verify a permitted destination through the local proxy, pause, then resume and check the same peer reconnects. Test routing with a second peer on an isolated network.

Confirm that [Site Manager](https://unifi.ui.com/) shows the gateway online. If you already have a restart planned, repeat the checks afterward. See [Recovery](https://github.com/jcastro/unifi-app-store/blob/main/docs/recovery.md#restore-an-installation) if an app stays offline.

**[Share your results](https://github.com/jcastro/unifi-app-store/issues/new?template=gateway-test.yml)** even if everything worked or setup stopped at the compatibility check. Reports are public. Omit credentials, login links, IP addresses, device names, screenshots and raw logs.

## WireGuard DNS

Start with two test peers and check native DNS before opting in. Enable one server and query its tunnel address on port 53 over UDP and TCP. Expect `0.0.0.0` for `dns-healthcheck.test` and an ordinary answer for `example.org`. Use a different normal name on each peer to verify the two VPN addresses in the query log. The health check itself is intentionally hidden.

On an isolated network, check that a second server stays unchanged, that direct access to private AdGuard sockets stays blocked and that existing client restrictions remain effective. Verify native DNS during a pause, recovery with the same server identity and removal after a server disappears. Compare the original LAN choices and dashboard permissions.

Take one tunnel down without removing its address. Confirm that only its redirects disappear and that they return when the same interface comes back up. Remove only the test TCP redirect and verify that the existing UDP flow still works during repair. Never run these fault tests on a production interface.

In the isolated fixture, include a separate Honeypot address with UDP DNS and TCP port translations. Change only a nested destination to the tunnel address. Check that the supervisor withdraws the affected redirects and restores them when the address is corrected. Verify that client blocks, logging and the original translations stay intact.

## Checking an upgrade

Check the app list, update preference and running services before and after the upgrade. A menu-only update should keep unchanged services running. The local suite also checks interrupted downloads, damaged schedule files, large release notes, altered staged files and older menus.

Compare the same settings, routes and selected networks before and after the upgrade. Check DNS over UDP and TCP from a client throughout the change. Verify that StopLiga still uses the selected VPN. When measuring resource use, compare equal time windows under similar traffic and record filter refreshes separately.

For [#22](https://github.com/jcastro/unifi-app-store/issues/22), upgrade an AdGuard-only store with the 1.7.12 updater. Reopen the installed menu and add Tailscale. Repeat in reverse. Check the isolated test and the merged installation, including the original app’s files. NetBird should remain uninstalled.

### Service continuity

- Take one IPv6 network offline and delay UDP cleanup while it leaves and rejoins. Other selected networks must keep filtering. Repeat after a firewall reload and verify that a shared policy error still triggers fallback.
- Restore the clock after a filter check, then simulate increasing swap use while systemd reports service status. Keep temporary headroom until both memory readings are safe.
- Disconnect Teleport between dashboard discovery and socket setup. Verify local access, the original client restrictions and manual configuration rollback.
- Expire a StopLiga feed during API work and HTTPS connection setup. Reject stale changes and reconcile uncertain writes before retrying.
- On UXG Fiber, check private HTTPS discovery and cancel before entering a key. Test a rotated certificate, wrong site, offline gateway, site reassignment during a feed download, policy recovery and removal. Recheck that Cloud Gateways keep their local setup.
- Simulate incomplete GitHub metadata and failed app downloads in different orders. Keep the last working installation and verify the retry schedule.
- Interrupt a staged filter update during shutdown and on either side of the directory exchange. Preserve concurrent edits, check the next refresh and report any failed restart. Test a provisional 230 MiB limit with and without memory pressure.
- Fail a dashboard check and an unrelated service together. Verify the recovery report, the remaining app checks and IPv6 restart eligibility separately.
- Change Tailscale accounts or preferences during route checks. Losing a route behind another router must not remove verified direct networks during rollback.
- For a compatible change to the AdGuard dashboard alone, verify that its HTTPS service picks up the new code. Check that the socket, DNS process and filtering stay up during the switch and rollback. Changes to the resolver, service files or probe migration require the normal restart.
- Start a linked Tailscale node with the control server unreachable for at least 20 seconds. Confirm its process survives and its original profile reconnects. A new node, interrupted sign-in or unprotected profile must still pass normal startup checks.
- Test Tailscale with and without saved routes behind a second router. When the route monitor code changes, an opted-in installation must refresh its running worker. Confirm the original LAN and exit node still work after route withdrawal and recovery.
- Simulate an empty route table and a retired legacy endpoint. Verify the current table is still checked, and that restarting Network, switching backends or running a manual sync restores discovery.
- Fail the Teleport check while local HTTPS works. Confirm recovery still identifies the dashboard problem alongside any DNS failure and clears it after a healthy check.
- Compare StopLiga policy hashes against the previous journal format, including large destination lists. Reject stale feed data after download.

## NetBird lab

On isolated Linux ARM64, two clients used a real self-hosted controller. Checks covered the local TCP proxy, IPv4 and IPv6 routing and exit access, denied destinations, policy removal, loss of the controller, restart, upgrade and removal. The lab used a private test group. NetBird Cloud account approval and existing customer policies need separate verification.

## ZeroTier beta lab

The [ZeroTier beta](docs/zerotier.md) uses a separate download. Isolated ARM64 tests used a private controller, a remote member and a LAN service. They covered menu installation, TCP and UDP access, blocked destinations, pause, resume, removal and a full guest reboot. The Tailscale process stayed running during the menu test.

The lab used local discovery and local copies of the release assets. Public Central, mobile networks and physical gateway performance still need real-world checks.

## Gateway results

### UniFi Express 7 results

UniFi App Store 1.5.4 passed isolated trials on one ARM64 UX7 running UniFi OS 5.2.17 and Network 10.6.111. AdGuard Home 1.0.3 and Tailscale 1.106.6 started separately and together.

- **AdGuard Home** passed positive and blocked DNS checks over UDP and TCP. The local dashboard API required authentication. With the default AdGuard DNS filter and Tailscale running, all 20 UDP and 20 TCP queries for a listed domain returned `0.0.0.0`.
- **Tailscale** stayed in `NeedsLogin`. The isolated node saved and cleared a test subnet and IPv4/IPv6 exit node settings. No routes were shared with a tailnet.
- **Resources** at 61 seconds were about 61 MiB RSS for AdGuard Home and 29 MiB RSS for Tailscale, with 1,014 MiB available on the gateway. Neither process restarted. These figures describe a short test with no VPN traffic.
- **Cleanup** removed both temporary apps. Site Manager stayed accessible. The boot ID, IPv4 routes, policy rules, DNS listeners and resolver configuration matched the baseline.

Still untested on this model: persistent installation, LAN filtering, remote dashboard access, authenticated VPN traffic, reboot recovery and firmware upgrades.

### Headscale lab

On isolated ARM64 Linux, two Tailscale 1.106.6 clients joined Headscale 0.29.9 using a private link and a one-time key. The tests covered IPv4 and IPv6 traffic, subnet approval, an exit node with simulated internet destinations, a server change and recovery after an interrupted sign-in. The same identity and routes survived a store update, rollback and guest reboot.

For a first test, use a spare node and a local console. [Select Headscale](docs/tailscale.md#use-your-own-headscale-server), check the server address and verify the node in `headscale nodes list`. Test with a second authorized device before sharing any networks.

## UCG Fiber results

**UniFi OS upgrade from 6.0.19 to 6.1.12** · December 28, 2026. The UCG Fiber rebooted once. UniFi App Store 1.7.11 and Network 11.1.65 came back online automatically. No repair or reinstallation was needed.

- UniFi kept the store files, settings and systemd units. The recovery service recreated the `unifistore` shortcut. The menu opened and 38 read-only checks passed.
- A LAN client lost Internet access for about two minutes. Native DNS returned first. AdGuard filtering returned about three minutes later, after UniFi finished restoring its own applications. The client verified normal answers, blocking and rewrites over UDP and TCP, plus the authenticated HTTPS dashboard.
- Tailscale reconnected with the same identity, subnet and exit node settings. StopLiga reached the local API and verified the VPN and policy state. The daily updater started and Site Manager came back online.

These timings apply to this upgrade only. A different firmware version can remove startup entries or app data. [Keep a backup and check recovery](docs/recovery.md#after-a-restart-or-firmware-upgrade).

**UniFi Network update from 11.1.61 to 11.1.65** · December 24, 2026. UniFi OS stayed on 6.0.19. The gateway did not reboot. UniFi App Store 1.6.1 opened after the update. AdGuard Home, Tailscale, the DNS watcher and the updater kept running with their original settings.

The Network interface was temporarily unavailable. Across 238 rounds from a LAN client, blocking passed every time over UDP and TCP. In one round, both normal lookups exceeded the one-second timeout. The next 141 rounds passed.

**Reboot on unchanged firmware** · December 23, 2026.

One UCG Fiber running UniFi OS 6.0.19 and Network 11.1.61 completed a reboot with UniFi App Store 1.5.0. Both apps started automatically.

| Check | Observed after reboot |
| --- | --- |
| AdGuard Home 1.0.3 | The configuration file was unchanged. The HTTPS dashboard opened and DNS filtering worked over UDP and TCP. |
| Tailscale 1.106.6 | The gateway kept its identity and advertised subnet. A client downloaded data through its IPv4 exit node. |
| UniFi | Local access returned and Site Manager showed the gateway online. |

IPv6 exit traffic remains unverified on this gateway.

**StopLiga routing**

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

This tests a temporary copy of the last commit. Uncommitted edits are excluded. To check a published version, pass its tag, for example `bash ci/check-mac.sh v1.7.8`. The command does not push code or contact a gateway.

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
| Install another app | Selected installation orders in the ARM64 lab, saved data, update preferences, duplicate choices, conflicting files and recovery after a failed switch or interrupted installation. Filesystem tests simulate systemd and gateway connectivity. |
| DHCP DNS check | Read-only access, tagged IPv4 pools, manual and mixed DNS, missing or external DHCP, non-default gateway IPs, single-device mode, SSH and repeat checks. |
| Independent apps | Per-app menus and service files, DNS preferences on startup, route changes, resume and rollback, plus cancellation and upgrade checks for legacy redirects. |
| Linux ARM64 | Verified app binaries on loopback in disposable network and process namespaces, both separately and together. DNS blocking, a positive UDP/TCP response and unlinked Tailscale and NetBird clients. |
| Dashboard | Real HTTPS helper with authorized and excluded clients on three isolated networks. Tests cover reordered sockets, missing listeners, permission failures and a launcher that exits early. |
| Extensibility | Sample service, stable app numbers, isolated settings and removal, restricted permissions, saved configuration, restart and invalid data. |
| Distribution | Quick start commands, incomplete downloads, links, screenshots, release metadata, ZIP contents, permissions, checksum and published assets. |

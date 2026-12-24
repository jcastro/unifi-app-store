# Movistar Triple VLAN · experimental

Independent implementation for Movistar Spain, informed by [Heriberto (@ghosthvj)'s project](https://github.com/ghosthvj/unifi_triple_vlan). The installer does not fetch or run that project's scripts.

**Install applies the settings immediately.** The selected services start again after reboot. This feature still needs validation with a real provider, decoder and phone. Use a spare Movistar Spain line with Internet already working on VLAN 6. Back up UniFi and keep local admin access.

## Set up TV or phone

1. Open [the installer](installation.md) and choose **Movistar Triple VLAN**. You can install it on its own.
2. Select **TV only**, **Phone only** or **TV and phone**. Choose the physical Internet port if prompted.
3. Enter the TV details if needed and select the LANs for each service. Choose **Continue → Install**.
4. Check live TV, replay, incoming and outgoing calls, audio in both directions and Internet access. **Check network setup** checks local rules, addresses and sample routes. It cannot verify your provider's service.

## Test a routing refresh

1. If Movistar is already installed, rerun the [installer](installation.md) and choose **Updates → Update and keep selected apps and data**. Keep local access. TV or phone may briefly disconnect during the update.
2. Open **unifistore → Movistar Triple VLAN → Check network setup**. Test the services you use.
3. If you have WireGuard, wait for a peer to reconnect or reconnect a spare peer. Keep your management connection active. Repeat the checks immediately and after five minutes. Check live TV, replay, calls in both directions and Internet access.

Version 1.7.3 watches for lost IPv4 routing rules and checks every ten seconds if notifications are unavailable. It restores only missing entries after checking the VLANs, addresses, routes and firewall. A conflicting priority, changed LAN or damaged firewall needs attention. Check the reported conflict before using Repair.

UniFi firewall restrictions still apply. A local check can pass while a firewall policy blocks a device. Check the selected LAN and any VPN routing policies if traffic fails. The app blocks traffic from that LAN to the provider ranges if it would leave through the wrong interface.

## Change or remove settings

Run `unifistore` and choose **Movistar Triple VLAN**.

- **Change services or LANs → Apply** replaces the configuration. The selected services may briefly disconnect. If startup fails, the manager tries to restore the previous settings.
- **Remove configuration** stops TV and phone, removes their VLANs, routes and firewall rules and erases saved settings. The app stays installed. Choose **Configure TV or phone** to start again.
- **Delete Movistar Triple VLAN** removes the app and its configuration. If it is the only app, the menu also removes the manager. Other installed apps keep their settings.

The app leaves the Internet VLAN, PPPoE, default route, DNS and LAN DHCP settings in place. Manager updates pause while Movistar is installed. AdGuard Home and Tailscale can still update.

## Upgrade a saved 1.6.0 plan

Open the [current installer](installation.md) and choose **Updates → Update and keep selected apps and data**. Then choose **Movistar Triple VLAN → Review and apply saved settings → Apply**. Old plans stay inactive until you apply them. You can also remove the saved configuration.

## Try the menu offline

Run `sh setup.sh --demo-wizard` from this checkout. Select **Movistar Triple VLAN**. Pick TV, phone or both. The demo uses sample interfaces and never contacts a gateway.

- **TV · VLAN 2** needs the IPTV address with its prefix or subnet mask and the IPTV gateway from the original router. For the demo only, try `10.64.1.2/10` and `10.64.0.1`. Select the LANs with decoders. Some decoders need DNS `172.26.23.3`. Leave other devices on their current DNS.
- **Phone · VLAN 3** needs the LANs with phones or adapters. The test uses DHCP for voice. Configure your credentials on the phone or adapter. The reference SIP server is `10.31.255.134`, UDP port `5070`, domain `telefonica.net`.
- **Internet · VLAN 6** must already work in UniFi. Choose the correct physical port if several candidates appear. The app does not set up PPPoE, DNS, DHCP servers or a default route.

## Compatibility and recovery

If setup reports `No valid phone lease`, update the store to **1.7.2 or later** and try again. Older versions could receive a lease but fail to apply it when UniFi OS blocked execution under `/run`. The app now checks that it can execute the DHCP handler in its private temporary directory before creating VLANs. If that check fails, leave the gateway's mount settings unchanged. TV-only setup does not need the handler.

The gateway needs IPv4 forwarding, iproute2 with JSON support and iptables. TV needs improxy or igmpproxy. Phone needs udhcpc and preloaded SIP connection tracking and NAT support. Conflicting VLANs, routes, policy tables or multicast proxies block setup.

The [Fiber switch port fix by Heriberto](https://github.com/jcastro/unifi-app-store/pull/4) allows VLAN 6 on a built-in switch port. If no port appears, check the Internet link and VLAN 6 in Network. Bridges, bonds, their members and inactive links are excluded. Leave working PPPoE settings in place.

If a service stops, the existing recovery schedule checks it again. If cleanup reports an error, keep the runtime record and review the service journal before retrying. Never flush firewall tables or delete existing VLANs. Ownership checks protect interfaces created by other tools.

## Lab coverage

An isolated ARM64 Linux guest used two virtual Ethernet ports connected only to each other. The provider endpoint, LAN clients and UniFi model and version responses were simulated. The kernel, VLANs, bridges, firewall, policy routes, systemd, igmpproxy and BusyBox DHCP were real.

- TV alone, phone alone and both together passed. Multicast reached the decoder network only. A SIP OPTIONS request and response crossed NAT.
- The lab reproduced [the routing loss reported by Heriberto](https://github.com/jcastro/unifi-app-store/issues/7) by deleting one to six rules at a time. All 24 rounds recovered without a service restart. Both iptables backends passed the routing and cleanup checks. An existing deny still blocked traffic.
- An upgrade from 1.7.2 with all six rules missing restored the routes. Upgrade and rollback kept the saved settings identical. A separate test removed a firewall rule and verified that the recovery task restored it.
- With `/run` mounted `noexec`, the lab reproduced [the phone setup failure](https://github.com/jcastro/unifi-app-store/issues/5) and verified [Heriberto's fix](https://github.com/jcastro/unifi-app-store/pull/6), including service restart and removal. The updated handler also passed DHCP renewal tests.
- TV and phone stayed active through DHCP renewals beyond the old five-minute limit. Both returned after a virtual gateway reboot.
- The gateway menu applied, cleared and reconfigured the services. After **Remove configuration**, a second reboot left both services off and the app available.
- All six installation orders passed in an offline ARM64 Linux guest with simulated UniFi interfaces. Adding and removing an app preserved the other services and their settings.
- AdGuard Home and Tailscale each passed an update and rollback with the other services running. The Tailscale node remained unlinked.
- Partial setup failures, forced termination and removal restored the original policy and firewall rules in the lab.

Still unverified on hardware: Movistar channel authorization and replay, real SIP registration and audio, UniFi's improxy implementation, Site Manager, firmware changes and reprovisioning.

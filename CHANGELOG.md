# Changelog

## [1.8.29](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.29) · 2027-01-02

**AdGuard DNS exceptions for individual devices**

- Open **AdGuard Home → DNS exceptions** on the gateway. Choose a recent device or enter its MAC address. Remove the exception from the same menu.
- Keep selected devices on native UniFi DNS for domain-based VPN routes. Other clients on the LAN keep AdGuard filtering. The exception applies to both IPv4 and IPv6 where filtering is active.
- Preserve exceptions across IP changes, restarts and DNS pauses on the same LAN. DHCP, VPN policies and dashboard access stay unchanged.

## [1.8.28](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.28) · 2027-01-02

**AdGuard DNS on WireGuard servers with UniFi TOR filtering**

- Recognize supported IPv4 TOR source sets before the VPN input policy. New DNS flows from listed sources stay on UniFi's original path. Other peers still need gateway access.
- Recheck redirects when UniFi changes its TOR rules. Remove only matching store rules during recovery or removal.
- Isolate WireGuard menu tests from the host's domain routing tools.

## [1.8.27](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.27) · 2027-01-02

**AdGuard with UniFi firewall rules and domain routes**

- Keep scoped IPv4 port and address groups on their native path, including changes to group membership. Recognize supported IPv6 TOR, Tailscale and mDNS rules. Thanks to [@micasadomotica](https://github.com/micasadomotica) for [PR #29](https://github.com/jcastro/unifi-app-store/pull/29) and the UDM SE tests.
- Check WireGuard DNS against early input chains and interface-specific GeoIP rules. If a rule changes and DNS translation is no longer safe, the supervisor withdraws the redirect.
- Warn about detected UniFi domain routes during setup and in status. Keep affected networks on native DNS so UniFi can learn destination addresses. AdGuard with an independent upstream still cannot populate UniFi's route sets.

## [1.8.26](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.26) · 2027-01-01

**AdGuard DNS on segmented and dual-WAN networks**

- Recognize supported mixed IPv4 and IPv6 address groups in scoped firewall restrictions. Keep native blocks in place and fall back to UniFi DNS when the rules cannot be verified.
- Keep UniFi's marked IPv6 DNS redirects on each uplink. Eligible unmarked queries can reach AdGuard. Check filtering from a client on each uplink.
- Distinguish a busy IPv6 port from a conflicting NAT rule and show the chain when available.
- Clarify that dashboard access supports one WireGuard client at a time. DNS access is independent.

## [1.8.25](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.25) · 2027-01-01

**AdGuard dashboard over WireGuard**

- Choose one WireGuard client under **AdGuard Home → Change dashboard access**. Selecting just the client preserves LAN access. The dashboard still requires a password and UniFi must allow the connection.
- Access stays off by default. Enabling WireGuard DNS or selecting all LANs never grants VPN access to the dashboard.
- The store checks the server, peer and tunnel address when applying the setting, starting the dashboard and during periodic recovery. Remove access before changing a client's address or replacing its keys.

Updating from 1.8.24 can briefly restart installed apps. Existing settings are preserved.

## [1.8.24](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.24) · 2027-01-01

**WireGuard DNS with UniFi Honeypot**

- AdGuard Home can now filter WireGuard clients when UniFi Honeypot uses separate addresses. The store checks the nested rules and leaves UniFi's firewall in place.
- The DNS supervisor notices changes inside the Honeypot chain. If an address conflicts with a tunnel or the resolver, it withdraws the affected redirects and restores them when the conflict clears.
- The setup check recognizes logging, client restrictions and rules for unrelated interfaces or services. It still requires a supported VPN-to-gateway policy. For an unknown rule, the message identifies its chain and position without exposing addresses.

Updating from 1.8.23 refreshes the DNS supervisor where installed. It keeps existing app settings and leaves WireGuard DNS off unless you select a server.

## [1.8.23](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.23) · 2027-01-01

**DNS recovery and safer routing changes**

- AdGuard Home stops redirecting DNS for a WireGuard server that goes down but keeps its IP address. Filtering resumes when the same server returns. Repairing a TCP rule leaves working UDP sessions alone.
- WireGuard setup keeps errors on screen and tells you when to retry or review a changed server. Rolling back the store preserves later changes to the DNS client list.
- A damaged DNS recovery record no longer blocks unrelated apps at startup. The store still reports the DNS problem for repair.
- Tailscale and Headscale recheck the active account and routing settings before applying changes. The optional ping helper now works without `socat` and finds `ping` under `/bin` on older gateways.
- Local app services find `sleep` on systems with separate `/bin` and `/usr/bin` directories.
- StopLiga 0.1.12 tries alternative controller addresses when one times out and checks for policy edits before writing to an external controller.

Updating from 1.8.22 refreshes the AdGuard DNS supervisor and restarts StopLiga where installed. Tailscale may restart on gateways with saved routed networks. If you need the new ping helper on a running node, it takes effect the next time Tailscale starts.

## [1.8.22](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.22) · 2027-01-01

**AdGuard Home for UniFi WireGuard clients**

- Enable [WireGuard DNS](https://github.com/jcastro/unifi-app-store/blob/v1.8.22/docs/maintenance.md#wireguard-dns) during setup or from AdGuard Home. Each server is off by default. Existing LAN selections, client profiles and dashboard permissions stay unchanged.
- Set client DNS to the server's tunnel IPv4 address. AdGuard sees each peer's VPN address for query logs and per-client rules.
- Follow the same server across disconnects, withdraw filtering when DNS checks fail and require a new selection if the server is replaced. Pausing local DNS pauses VPN filtering too.

This option is for the built-in UniFi WireGuard server. Outbound and site-to-site VPNs are excluded. Updating from 1.8.21 refreshes the DNS supervisor on gateways using AdGuard Home.

## [1.8.21](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.21) · 2027-01-01

**Experimental UXG Fiber support**

- Recognize the ARM64 UXG Fiber with an external UniFi Network controller. AdGuard Home and Tailscale need no controller credentials. Existing Cloud Gateways keep their local setup.
- StopLiga 0.1.11 lets UXG Fiber users verify a private HTTPS controller and choose the site that adopted the gateway. It rechecks the site and gateway before each policy change, including removal.
- Report the gateway firmware and external management mode in diagnostics. Keep the existing memory and service checks on the 2 GB model.

The controller workflow passed simulated HTTPS tests. Confirmation on a physical UXG Fiber is pending. Updating from 1.8.20 restarts StopLiga if installed.

## [1.8.20](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.20) · 2027-01-01

**More reliable DNS recovery and app updates**

- Keep filtering on healthy IPv6 networks when another network loses its address or cannot clear old UDP connections. Retry pending work and skip repeated cleanup on disconnected networks. Shared firewall errors still trigger fallback.
- Keep the AdGuard dashboard available on approved LANs if Teleport disappears during startup. Check RAM and swap again before releasing temporary filter update headroom. Recover filter timers after a clock correction.
- StopLiga 0.1.10 drops expired feeds early and checks freshness again before sending policy changes to UniFi.
- Retry incomplete GitHub release checks sooner. Avoid copying the installation when all app downloads fail.

The DNS supervisor, dashboard and StopLiga may restart briefly during the update. DNS may run unfiltered while the supervisor checks the local rules.

## [1.8.19](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.19) · 2027-01-01

**Safer filter updates and independent recovery checks**

- Keep AdGuard list updates from getting stuck if a native refresh or settings change happens during shutdown. Report failed restarts and let the provisional memory limit grow when the full estimate fits safely.
- Keep a dashboard or Teleport failure from blocking unrelated service checks. Show IPv6 and beta app failures by name. Wait for healthy DNS before automatically rebinding IPv6.
- Preserve verified Tailscale LAN and exit node settings when an edit fails and a downstream route cannot be verified. Recheck the profile and preferences before restoring shared routes.
- Run the AdGuard snapshot and filter review in one process. Reuse formatted status pages while scrolling and refresh the layout when the terminal changes size.

Updating from 1.8.18 briefly restarts the installed apps. Allow for a short VPN interruption and unfiltered DNS while services reconnect.

## [1.8.18](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.18) · 2026-12-31

**StopLiga and dashboard recovery**

- StopLiga 0.1.9 reduces repeated `Invalid object: trafficroute` errors on gateways where Network has retired the old API. Idle checks still read the current policy table. Manual sync and policy changes keep full discovery.
- Recheck routing when Network restarts or switches APIs. If it restarts during a check, report the result as unconfirmed until a fresh check succeeds.
- Keep a failed Teleport access check visible in AdGuard dashboard recovery, even when local HTTPS works. Show simultaneous DNS and dashboard failures together.

## [1.8.17](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.17) · 2026-12-31

**DNS recovery and app updates**

- Give each IPv6 address its own 50-query UDP limit per second on new AdGuard installs. Existing settings stay unchanged. Details shows when selected IPv6 networks share a limit.
- Keep IPv4 DNS clients that reuse a UDP port on the right resolver after an outage, pause or restart when the gateway supports connection tracking. Limit cleanup to the selected clients and skip redundant firewall reads while the resolver is down.
- Detect unreachable DNS rules after a firewall refresh. Flag overlapping DHCP pools for review without changing the network.
- Keep a failed vendor download from holding back unrelated app updates. Verify the installed versions before reporting success. Retry unsuccessful automatic checks in an hour.
- Check the active Tailscale profile and settings again before changing routed subnets. Withdraw routes through a next hop owned by the gateway.
- Detect a missing StopLiga policy record before reporting routing as off. Reduce memory use when replacing large destination lists.
- Show NetBird as reconnecting while its signal channel is coming up. Keep the sign-in check independent of the status display.
- Support a separate Technitium beta that refreshes affected UDP sessions after a DNS rule is repaired.
- Name the service that interrupted a check. Keep unrelated apps and Site Manager out of the warning. Distinguish an unavailable dashboard, an incomplete Tailscale response and an interrupted remote operation.

## [1.8.16](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.16) · 2026-12-31

**Recovery status**

- Identify alerts saved before an update or Repair. Status keeps the affected services visible until the next completed check. If the same problem happens again, it appears as a new result.

## [1.8.15](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.15) · 2026-12-31

**Recovery and network changes**

- Keep AdGuard dashboard access on the LANs you approved when a new VLAN appears. If an older manager could not reopen the panel after a rollback, the store asks you to review access before it stops anything.
- Recognize verified local service addresses when checking shared Tailscale subnets. Keep rejecting overlapping LANs and routes that point back to the gateway.
- Check Tailscale again when a profile becomes available late during startup. Preserve the reconnection check across an interrupted dashboard update.
- Check IPv6 delivery per network and retry a lost prefix without repeatedly restarting AdGuard. The menu flags a missing route back to LAN clients.
- Keep verified DNS filtering and HTTPS sessions running through compatible store updates and recovery. Show which service needs attention and keep Repair available after an interruption.
- Handle concurrent DNS changes, incomplete downloads and low disk space.
- Distinguish a single Teleport IP from an entire subnet. Keep that choice visible on every review page and return to Cancel if the terminal changes size.
- Read large device lists faster and keep the same device codes across pages.

## [1.8.14](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.14) · 2026-12-31

**AdGuard Home and Device Guard**

- Review the previous DNS selection before resuming filtering. If a check fails, keep the last working selection for the next attempt. Both the gateway and SSH wizards check for interface or firewall zone changes before applying a selection.
- Check all configured IPv4 listeners before restarting AdGuard for an IPv6 change. A missing VLAN no longer triggers a restart that would leave the dashboard offline.
- Recognize Device Guard client blocks with an excluded destination when the DNS redirect leaves the block intact. Ambiguous firewall policies still stop setup. [Issue #23](https://github.com/jcastro/unifi-app-store/issues/23)
- Distinguish a verified local service address from an overlapping LAN. Keep blocking ambiguous setups and show the conflicting interface and prefix length. Recognize more Device Guard quarantine names during setup.
- Compare interface snapshots once per check, even when many local service addresses share a bridge.
- Preserve the full list of typed network and device numbers on narrow terminals. Reject oversized input without applying a partial selection.
- Include the setup, recovery and maintenance guides in the ZIP and clarify the Device Guard defaults.

## [1.8.13](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.13) · 2026-12-31

**AdGuard Home dashboard access and DNS checks**

- In **Change dashboard access**, choose a connected UniFi Teleport client by IPv4 address or select a detected subnet. Teleport stays outside the default LAN selection. Existing dashboard access and DNS settings stay unchanged unless you edit them. [Issue #24](https://github.com/jcastro/unifi-app-store/issues/24)
- DNS checks recognize additional client blocks by MAC address or verified address set. UniFi keeps enforcing the blocks. If a rule is ambiguous, the error shows its match type without exposing client identifiers. [Issue #23](https://github.com/jcastro/unifi-app-store/issues/23)
- Compatible updates and manual rollbacks keep existing AdGuard dashboard connections open after verifying the running LAN proxy, permissions and listeners. When only the store changes, the new DNS supervisor can take over verified rules while AdGuard keeps filtering.

## [1.8.12](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.12) · 2026-12-30

**AdGuard Home on gateways with multiple networks**

- Setup and the DNS supervisor now agree when a bridge has an extra host address inside its subnet. Changing the selected networks keeps the original gateway as the DNS target. [Issue #23](https://github.com/jcastro/unifi-app-store/issues/23)
- AdGuard recognizes more UniFi client quarantine rules while keeping them in force. Overlapping networks, conflicting DNS policies and ambiguous firewall zones still stop the change before rules are applied.
- The network picker shows the interface, zone and DHCP name when available. Device Guard networks start unchecked on new installations. Existing selections are preserved.

## [1.8.11](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.11) · 2026-12-30

**More reliable network and app checks**

- AdGuard Home recognizes equivalent DNS rules and ignores unrelated IPv6 interface prefixes. Setup checks for overlapping networks and changed LAN addresses before writing rules. Ambiguous or conflicting policies still stop the affected change.
- DNS checks verify the requested name and the returned address. They accept compressed and uncompressed answers, follow aliases during the Internet check and reject incomplete replies.
- Tailscale recognizes more UniFi route formats and checks for ambiguous paths. NetBird can report a working connection when the peer count is unavailable.
- Movistar Triple VLAN 0.2.6 distinguishes actual firewall references from comments and checks for conflicting routing priorities. StopLiga 0.1.8 requires a positive VPN status and hides invalid client addresses.
- The menu reads saved app states independently. The updater stops on unrecognized app version entries to avoid losing an installed app during migration.

## [1.8.10](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.10) · 2026-12-30

**AdGuard Home on networks with firewall rules**

- Fixed a false rejection when a block in Internal or another UniFi zone clearly applies to a different source, interface, destination, protocol or port. [Issue #23](https://github.com/jcastro/unifi-app-store/issues/23)
- Check both UDP and TCP on port 53 and the configured AdGuard port. UniFi keeps control of quarantined clients. An overlapping or ambiguous block still stops setup.
- Check every proposed IPv4 network before pausing existing filtering. If a change fails later, the recovery message now describes the restored selection only.

## [1.8.9](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.9) · 2026-12-30

**Terminal compatibility and resource limits**

- Optional terminal sessions require confirmation before downloading their files. They use incremental redraws and adapt to the available space, even when UniFi Debug reports a window size of zero.
- These sessions run under a temporary account with no network access, a 64 MiB memory limit and a cap of 35% of one CPU core. They close after two minutes of inactivity or 15 minutes in total.

## [1.8.8](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.8) · 2026-12-30

**Independent app setup, faster network discovery and fewer DNS interruptions**

- Fixed [#22](https://github.com/jcastro/unifi-app-store/issues/22). On gateways upgraded from older stores, adding Tailscale or AdGuard Home could stop at the isolated test because NetBird setup files were missing. The test now loads only the selected app and its required files. Update the store, reopen it and retry the installation.

- AdGuard Home lists large networks faster. The DNS supervisor reads fewer route entries while still checking every uplink. Compatible dashboard-only changes now reload the web service while DNS filtering stays online.
- Tailscale keeps a verified, protected profile running during a slow internet startup instead of restarting every few seconds. It checks large route tables more efficiently and rejects routes that become ambiguous during the final lookup. If you share networks behind another router, Tailscale may restart briefly to load the new route checks.
- StopLiga 0.1.7 uses less temporary memory to verify large policies and rejects data that expires during download. Existing policy records remain compatible.
- Technitium verifies both recovery files once per check and detects mismatched builds.
- Update from **Maintenance → Check for store updates → Update**. Your installed apps and settings stay in place.

## [1.8.7](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.7) · 2026-12-29

**Open the store with UniFi Teleport enabled**

- Fixed [#20](https://github.com/jcastro/unifi-app-store/issues/20). A firewall pattern such as `tlprt+` could stop setup for every app with `Unknown local zone` on a UniFi Express 7.
- If an older AdGuard dashboard failed to start because of this error, the update retries it after validating the saved access policy, without restarting AdGuard.
- Network discovery skips tunnel interfaces and checks for a single direct firewall zone before offering a LAN for DNS filtering. VLANs and bridges keep their actual interface names.
- Update from **Maintenance → Check for store updates → Update**. If the old menu cannot open, run [Quick start](https://github.com/jcastro/unifi-app-store#quick-start) again. Leave your UniFi firewall rules in place.

## [1.8.6](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.6) · 2026-12-29

**Tailscale routed networks and AdGuard Home Sync recovery**

- Share private IPv4 networks behind another LAN router in Tailscale or Headscale. Each route is opt-in. The store withdraws a missing route and restores it when the same path returns. Existing LAN selections and the exit node stay independent. [Sharing guide](https://github.com/jcastro/unifi-app-store/blob/main/docs/tailscale.md#networks-behind-another-router)
- AdGuard Home now distinguishes a missing DNS test rule from the expected HTTP 401 on a signed-out dashboard. Repair restores the test rule and reporting exclusions while preserving custom access policies. [Sync settings](https://github.com/jcastro/unifi-app-store/blob/main/docs/recovery.md#adguard-home-sync)
- On 1.8.x, updates that only change the DNS watcher keep AdGuard and its dashboard running when the saved settings need no repair.
- Find ZeroTier and Technitium DNS in **Apps** with a **Beta** label. The separate beta setting is gone.
- Choose **Install beta** to install an app individually. On a new gateway, you can install the store first without choosing a stable app.
- Store updates leave paused apps paused. Automatic updates still skip beta apps.
- Upgrade from **Maintenance → Check for store updates → Update**.

## [1.8.4](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.4) · 2026-12-29

**Faster menu startup and safer updates**

- The gateway reads menu capabilities in one pass and loads DNS and dashboard checks only when needed.
- Store updates reuse verified checksums and check the staged files against their original sources. Adding or removing an app also checks the files that stay installed.
- Update checks read long release histories in smaller chunks. The store checks again for pending changes before it installs a download.
- Upgrade from **Maintenance → Check for store updates → Update**. Your selected apps, beta preference and automatic update schedule stay in place.

## [1.8.3](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.3) · 2026-12-29

**Opt-in Technitium DNS beta for UCG Fiber**

- Open **Preferences → Beta releases → Enable** to find Technitium DNS. Only an explicit install downloads the server. Existing AdGuard Home settings stay in place.
- Choose trusted LANs for IPv4 and eligible IPv6 filtering. The supervisor checks blocked and allowed answers on UDP and TCP. It withdraws the affected redirects on failure and restores them after recovery.
- Pause the resolver or turn off betas to return to native UniFi DNS while keeping the settings. Removal deletes the Technitium data.
- Upgrade from **Maintenance → Check for store updates → Update**. [Requirements and limitations](https://github.com/jcastro/unifi-app-store/blob/v1.8.3/docs/technitium.md).

## [1.8.2](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.2) · 2026-12-29

**AdGuard Home in the UniFi Debug Terminal**

- Fix a false “A direct rule already exists for this source” error when the Debug Terminal hides command failures. The store now reads the actual firewall check results. Real conflicts and firewall errors still stop setup.
- If filtering stayed off after installation, update the store, reopen `unifistore` and choose **AdGuard Home → Enable DNS for configured networks**. Keep the existing installation and settings.
- Update from **Maintenance → Check for store updates → Update**. Thanks to the reporters of [#16](https://github.com/jcastro/unifi-app-store/issues/16) and [#17](https://github.com/jcastro/unifi-app-store/issues/17).

## [1.8.1](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.1) · 2026-12-28

**Opt-in ZeroTier beta on UCG Fiber**

- Open **Preferences → Beta releases → Enable** to see ZeroTier. This store update does not install it. The stable catalog, installed profiles and automatic updates stay separate.
- Join one private IPv4 network and authorize the member in ZeroTier Central. Optionally share a single LAN service with one remote member.
- Disabling beta releases pauses ZeroTier and keeps its identity. Turning betas on again requires a separate **Resume**.
- Update the store from **Maintenance → Check for store updates → Update**. [Beta setup and limits](https://github.com/jcastro/unifi-app-store/blob/v1.8.1/docs/zerotier.md).

## [1.8.0](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.0) · 2026-12-28

**NetBird joins the stable catalog**

- Install [NetBird](https://github.com/jcastro/unifi-app-store/blob/v1.8.0/docs/netbird.md) on ARM64 gateways. Choose NetBird Cloud or a self-hosted HTTPS server, then enter a one-off setup key or link later.
- Start with a local TCP proxy or choose **Routing peer** for networks and exit access managed in your NetBird dashboard. UniFi keeps its DNS, routes and firewall rules.
- View the connection, pause, resume, switch roles, update or remove NetBird from its own menu. The local identity survives restarts.
- Choose **Maintenance → Check for store updates → Update**. Existing installations keep their apps and settings. NetBird only starts if you install and link it.

## [1.7.12](https://github.com/jcastro/unifi-app-store/releases/tag/v1.7.12) · 2026-12-28

**Use your own Headscale server with Tailscale**

- Choose **Control server → Headscale** during setup or in Tailscale account settings. The official service remains the default. Updating keeps the current account and routes.
- Enter a trusted HTTPS address and sign in by private link or hidden pre-authentication key. The store does not save the key.
- Switch servers from a local connection. The new profile starts with incoming access and sharing off. If sign-in fails, the store tries to restore the previous profile.
- Check device and route approvals on the selected server. [Headscale setup and recovery](https://github.com/jcastro/unifi-app-store/blob/v1.7.12/docs/tailscale.md#use-your-own-headscale-server).
- To update now, choose **Maintenance → Check for store updates → Update**.

## [1.7.11](https://github.com/jcastro/unifi-app-store/releases/tag/v1.7.11) · 2026-12-28

**Dual-stack AdGuard DNS, separate previews and Tailscale ping**

- Select a LAN once during setup. AdGuard automatically adds IPv6 on eligible full networks and checks blocking over UDP and TCP separately from IPv4. DHCP and router advertisements stay unchanged.
- Existing installations keep their scope. Open **AdGuard Home → IPv6 DNS** to check eligibility, apply newly available networks or test a private copy. [Check client DNS](https://github.com/jcastro/unifi-app-store/blob/main/docs/installation.md#ipv6-dns).
- The DNS supervisor isolates per-LAN IPv6 failures. A disconnected link or a conflicting UniFi DNS rule keeps the affected network on native DNS. Saved selections survive late prefixes and interrupted changes. Single-device tests remain IPv4 only.
- Leave the StopLiga key empty to cancel. Keeping dashboard access returns to the previous menu.
- Added an optional **Beta store** on the UCG Fiber. Preview the installer offline with sample data or try NetBird in a temporary session. Both require confirmation.
- Stable installs and updates exclude beta releases. Removed the legacy command that could replace the live manager with a pre-release.
- Changing beta visibility waits briefly for scheduled recovery and cancels if the active installation changes.
- AdGuard can now take a final 16 MiB step when the full estimate fits and memory pressure is low. The existing reserve for UniFi stays in place. Scheduled refreshes can also use smaller temporary increases.
- On supported gateways that restrict unprivileged ping, Tailscale can check reachable hosts through a private, on-demand echo helper. The node keeps its existing permissions.
- Ping replies can return immediately on kernels with process descriptors. The installer checks service files in one systemd query and verifies each result individually.
- Update from 1.7.10 under **Maintenance → Check for store updates**. Tailscale and the DNS watcher may briefly restart. App settings are preserved.

## [1.7.10](https://github.com/jcastro/unifi-app-store/releases/tag/v1.7.10) · 2026-12-26

**Movistar Triple VLAN now explains why setup cannot continue**

- If the gateway cannot find an active Internet port on VLAN 6, the installer keeps the explanation on screen. It leaves your connection and installed apps unchanged.
- Choose **Back** with **Enter** or press **Esc** to return to the catalog. You can resize the terminal while reading the message.
- A failed network check, a missing IPv4 route and a missing eligible LAN each show a separate message.
- To update from 1.7.9, open **Maintenance → Check for store updates → Update**, or let automatic updates install the release.

## [1.7.9](https://github.com/jcastro/unifi-app-store/releases/tag/v1.7.9) · 2026-12-26

**A responsive terminal menu and simpler preferences**

- **Esc** goes back in interactive menus, cancels confirmations and clears a catalog search. The catalog stays open until you quit.
- **Removal actions** use red text and a red highlight when focused. Confirmations start on **Cancel**, including in terminals without color.
- **Resize the terminal** while using a menu. The header, options and controls adjust when the terminal reports a new size. Focus and network selections stay in place.
- **UniFi Debug** can now use arrows, colors and the compact menu even when the gateway reports a zero-size terminal. Consoles that ignore the size check keep numbered input.
- **Preferences → Automatic updates** shows the saved setting for the store and all installed apps. Enable or disable it directly and return to the same row.
- **Back** returns to the previous menu. AdGuard Home and Tailscale now distinguish an unsuccessful update check from a confirmed up-to-date installation.
- **Status and diagnostics** opens a short service summary. Choose **Details** for the full report. **Maintenance** groups manual store updates, repair, rollback and removal.
- **StopLiga and Movistar** wait briefly if a scheduled check is using the store. A busy status view returns to the app menu. Changes are never queued behind another operation.
- **Upgrade from 1.7.8** using **Updates → Manager updates → Check for stable updates → Update**. The update keeps app settings. On 1.7.9 use **Maintenance → Check for store updates**.

## [1.7.8](https://github.com/jcastro/unifi-app-store/releases/tag/v1.7.8) · 2026-12-26

**One automatic update setting for the store and every installed app**

- **Updates → Automatic updates** turns daily stable updates on or off for the whole installation. New installations start with updates on. A manual rollback pauses them all.
- **StopLiga and Movistar Triple VLAN** now update with the store, even when either is the only installed app. The updater keeps the selected apps and checks saved settings before switching versions.
- **AdGuard Home and Tailscale** keep their official downloads and verification. A failed vendor check can retry independently of the store. List refreshes and VPN policy checks are separate from software updates.
- **How to upgrade from 1.7.7 or earlier** — With StopLiga or Movistar, rerun [Quick start](https://github.com/jcastro/unifi-app-store/blob/v1.7.8/README.md#quick-start) once and choose **Updates → Update and keep selected apps and data**. Otherwise use **Updates → Manager updates → Check for stable updates → Update**. If the two previous settings differed, choose **Updates → Automatic updates → Enable** after upgrading.
- Daily checks skip pre-releases. Major version changes require manual review.

## [1.7.7](https://github.com/jcastro/unifi-app-store/releases/tag/v1.7.7) · 2026-12-26

**Less work on each network check and lower memory use when checking for releases**

- **AdGuard Home** checks routes and addresses in one command when supported. On older gateways it retries both reads separately. It also verifies more filter formats in blocks while preserving rule order and individual lists.
- **Recovery** reads the Network package database once and checks each service definition and its overrides together. Missing or conflicting service details stop installation.
- **StopLiga 0.1.6** processes large block feeds with fewer repeated checks and still validates record boundaries and timestamps.
- **Manager updates** scan release entries one at a time and reject incomplete pages and duplicate versions.
- **During the upgrade** from 1.7.6 the DNS monitor and StopLiga may restart. UniFi may briefly answer DNS queries without filtering. You can keep your settings without rebooting.
- **How to update.** With StopLiga or Movistar installed, rerun the [installer](https://github.com/jcastro/unifi-app-store/blob/v1.7.7/README.md#quick-start) and choose **Updates → Update and keep selected apps and data**. Otherwise open `unifistore` and choose **Updates → Manager updates → Check for stable updates → Update**.

## [1.7.6](https://github.com/jcastro/unifi-app-store/releases/tag/v1.7.6) · 2026-12-25

**Faster filter checks and safer recovery when networks or settings change**

- **AdGuard Home** verifies large filter lists in blocks and reads only the settings it needs. It drops staged downloads if memory runs low and checks for edits before stopping the resolver and again before switching lists.
- **Network selection** excludes every interface on a multipath default route. **Movistar Triple VLAN 0.2.5** stops automatic rule repair if a selected LAN becomes an uplink.
- **StopLiga 0.1.5** handles fragmented responses more efficiently and checks feed freshness after restarts and clock changes.
- **Tailscale** now confirms the node has stopped before reporting a successful pause after a failed rollback.
- **Manager updates** read the ZIP once to verify both published checksums. When upgrading from 1.7.5, the DNS monitor, StopLiga and Movistar may restart. UniFi may briefly answer DNS queries without filtering.
- **How to update.** With StopLiga or Movistar installed, rerun the [installer](https://github.com/jcastro/unifi-app-store/blob/v1.7.6/README.md#quick-start) and choose **Updates → Update and keep selected apps and data**. Otherwise open `unifistore` and choose **Updates → Manager updates → Check for stable updates → Update**.

## [1.7.5](https://github.com/jcastro/unifi-app-store/releases/tag/v1.7.5) · 2026-12-25

**Lower memory use during checks and safer recovery after interruptions**

- **AdGuard Home** reads large rule sets in blocks, skips a full configuration copy on healthy startup and discards incomplete filter downloads. Recovery checks for concurrent edits before restoring a truncated file.
- **StopLiga 0.1.4** reuses verified destinations when a route is unchanged. It still checks the VPN and selected devices, rejects duplicate destinations and retries interrupted policy checks.
- **Automatic updates** use a smaller background watcher and skip unnecessary work between scheduled checks. The new watcher takes effect the next time it starts. Existing schedules and update preferences stay in place.
- **During the upgrade** from 1.7.4 the DNS monitor and StopLiga may restart. UniFi can briefly answer DNS queries without filtering. AdGuard, its dashboard and Tailscale can keep running.
- **How to update.** With StopLiga or Movistar installed, rerun the [installer](https://github.com/jcastro/unifi-app-store/blob/v1.7.5/README.md#quick-start) and choose **Updates → Update and keep selected apps and data**. Updated services may briefly restart. Otherwise open `unifistore` and choose **Updates → Manager updates → Check for stable updates**.

## [1.7.4](https://github.com/jcastro/unifi-app-store/releases/tag/v1.7.4) · 2026-12-24

**Less work on the gateway during routine checks and updates**

- **AdGuard Home.** The DNS monitor still checks filtering over UDP and TCP, the LAN configuration and both firewall tables on every pass. It skips redundant checks on unchanged rules for at most two minutes. An update from 1.7.3 can reload the monitor while keeping the resolver and dashboard running. UniFi may briefly answer without filtering while the monitor reloads.
- **StopLiga 0.1.3** uses less memory when processing large feeds, preserves reports from multiple providers and rejects oversized records.
- **Tailscale** now recognizes the same subnets in a different order. Saving settings no longer triggers an unnecessary write or recovery in that case.
- **Movistar Triple VLAN 0.2.4** checks common firewall rules faster and keeps the full parser for quoted or escaped values. TV and phone remain experimental.
- **Package checks** reject ambiguous paths, duplicate entries and oversized update files before switching releases.
- **How to update.** With StopLiga or Movistar installed, rerun the [installer](https://github.com/jcastro/unifi-app-store/blob/v1.7.4/README.md#quick-start) and choose **Updates → Update and keep selected apps and data**. Updated services may briefly restart. Otherwise open `unifistore` and choose **Updates → Manager updates → Check for stable updates**.

## [1.7.3](https://github.com/jcastro/unifi-app-store/releases/tag/v1.7.3) · 2026-12-24

**Movistar Triple VLAN 0.2.3 · recover TV and phone routes after a UniFi refresh**

- **Routing.** When UniFi removes the app's routing rules, Movistar now restores missing entries without restarting the proxy or phone DHCP client. Thanks to [Heriberto (@ghosthvj)](https://github.com/ghosthvj) for [reporting the WireGuard case](https://github.com/jcastro/unifi-app-store/issues/7) and [contributing the recovery logic](https://github.com/jcastro/unifi-app-store/pull/8).
- **Firewall.** Existing UniFi restrictions still apply. New guards block traffic from selected LANs to provider destinations if it would leave through the wrong interface. Cleanup preserves unrelated rules.
- **Diagnostics.** Check network setup verifies rule order and samples the actual routing decision for every selected LAN and provider range. It reports conflicting policies instead of overwriting them.
- **Update and test.** Rerun the [installer](https://github.com/jcastro/unifi-app-store/blob/v1.7.3/README.md#quick-start) and choose **Updates → Update and keep selected apps and data**. TV and phone may briefly disconnect. Movistar remains experimental. [Field test steps](https://github.com/jcastro/unifi-app-store/blob/v1.7.3/docs/movistar.md#test-a-routing-refresh).

## [1.7.2](https://github.com/jcastro/unifi-app-store/releases/tag/v1.7.2) · 2026-12-24

**Movistar phone setup on UniFi OS and fewer writes during updates**

- **Movistar Triple VLAN 0.2.2** runs its phone DHCP handler in the service's private temporary directory. This fixes `No valid phone lease` on gateways that block execution under `/run`. Thanks to [Heriberto (@ghosthvj)](https://github.com/ghosthvj) for [reporting the failure](https://github.com/jcastro/unifi-app-store/issues/5) and [contributing the fix](https://github.com/jcastro/unifi-app-store/pull/6). TV and phone remain [experimental](https://github.com/jcastro/unifi-app-store/blob/v1.7.2/docs/movistar.md).
- **Updates** reuse identical executables when the filesystem allows it and verify the full package before stopping services. Dashboard changes restart only AdGuard. Text consoles now show every eligible network.
- **AdGuard Home** checks fragmented DNS replies correctly and skips redundant work between list updates. **Tailscale** checks the actual settings after a failed change and attempts to restore the previous settings if needed.
- **StopLiga 0.1.2** retries checks interrupted by an update and processes repeated provider names more efficiently.
- **How to update.** With Movistar or StopLiga installed, rerun the [installer](https://github.com/jcastro/unifi-app-store/blob/v1.7.2/README.md#quick-start) and choose **Updates → Update and keep selected apps and data**. Updated services may briefly restart. During an AdGuard restart, UniFi can resolve DNS without filtering.

## [1.7.1](https://github.com/jcastro/unifi-app-store/releases/tag/v1.7.1) · 2026-12-24

**Keep unaffected apps running during manager updates**

- **Fewer restarts.** Menu-only updates keep apps running even with StopLiga or Movistar installed. A change to one app restarts just that app when the manager can identify all affected files. Shared or unknown changes can still restart all apps.
- **Safer updates.** The manager copies and verifies the entire package before stopping services. A damaged copy is rejected while apps are still running.
- **Recovery.** Rollback and repair track the affected apps so they can preserve the running AdGuard dashboard and its latest settings when another app changes. If AdGuard itself restarts, DNS queries can briefly use UniFi without filtering.
- **How to update.** With StopLiga or Movistar installed, rerun the [installer](https://github.com/jcastro/unifi-app-store/blob/v1.7.1/README.md#quick-start) and choose **Updates → Update and keep selected apps and data**. Automatic manager updates remain paused for these apps.

## [1.7.0](https://github.com/jcastro/unifi-app-store/releases/tag/v1.7.0) · 2026-12-24

**StopLiga joins the catalog and Movistar detects switch ports on the UCG Fiber**

- **[StopLiga 0.1.1](https://github.com/jcastro/unifi-app-store/blob/v1.7.0/docs/stopliga.md)** checks reported blocks every five minutes and uses one visible UniFi policy for affected destinations. Choose an existing VPN, clients and providers. A local UniFi API key is required. Stop any previous synchronizer before setup.
- **[Movistar Triple VLAN 0.2.1](https://github.com/jcastro/unifi-app-store/blob/v1.7.0/docs/movistar.md)** recognizes VLAN 6 on Fiber switch ports and skips bridges, bonds, their members and inactive links. Thanks to [Heriberto (@ghosthvj)](https://github.com/ghosthvj/unifi_triple_vlan) for [reporting the issue](https://github.com/jcastro/unifi-app-store/issues/3) and [contributing the fix](https://github.com/jcastro/unifi-app-store/pull/4). TV and phone service remain experimental.
- **Updates** can keep unchanged AdGuard Home and Tailscale services running when only the store and its catalog change. With Movistar or StopLiga installed, rerun the [installer](https://github.com/jcastro/unifi-app-store/blob/v1.7.0/README.md#quick-start) and choose **Updates → Update and keep selected apps and data**. Services may restart briefly.
- **Recovery** handles interrupted StopLiga operations and stale reports. If UniFi cannot confirm a change, check the last policy in Network before retrying. StopLiga restores an imported policy on removal or deletes the one it created.

## [1.6.1](https://github.com/jcastro/unifi-app-store/releases/tag/v1.6.1) · 2026-12-24

**Movistar Triple VLAN · persistent setup and removal**

- **Install** applies TV, phone or both immediately. Services start again after reboot. The five-minute trial is gone.
- **Remove configuration** stops the services, removes their network rules and clears saved settings. The app stays installed. **Delete Movistar Triple VLAN** removes the app too.
- Old 1.6.0 plans stay inactive until you select **Review and apply saved settings → Apply**. Use the [new installer](https://github.com/jcastro/unifi-app-store/blob/v1.6.1/docs/installation.md) and select **Updates → Update and keep selected apps and data** first.
- **Experimental.** Tested in an isolated ARM64 Linux lab. Real Movistar TV and phone service still need validation. Keep local access and use a spare line. Manager updates pause while Movistar is installed. [Setup and removal guide](https://github.com/jcastro/unifi-app-store/blob/v1.6.1/docs/movistar.md).

Thanks to [Heriberto (@ghosthvj)](https://github.com/ghosthvj/unifi_triple_vlan) for the original project.

## [1.6.0](https://github.com/jcastro/unifi-app-store/releases/tag/v1.6.0) · 2026-12-24

**Movistar Triple VLAN preview and independent app management**

- Choose **Movistar Triple VLAN** to prepare TV, phone or both on a Movistar Spain line with working Internet on VLAN 6. Thanks to [Heriberto (@ghosthvj)](https://github.com/ghosthvj/unifi_triple_vlan) for the original project.
- **Experimental.** Installation saves a plan. Running a network test requires separate confirmation and lasts up to five minutes. There is no permanent activation. [Read the field test guide](https://github.com/jcastro/unifi-app-store/blob/v1.6.0/docs/movistar.md) before trying this on a spare connection. Real Movistar service remains unverified.
- Stable manager updates pause while this preview is installed. AdGuard Home and Tailscale can still update. Select either app and choose **Check for updates** to update just that app.
- Add or remove one app while keeping the others running. Return to the catalog after removing the last app. Give the AdGuard HTTPS dashboard time to finish starting before reporting a failure.

Already installed? Run `unifistore` and choose **Updates → Manager updates → Check for stable updates → Update**. The first addition after an upgrade from 1.5.4 can download the matching setup files. Triple VLAN stays off until you explicitly select and test it.

## [1.5.4](https://github.com/jcastro/unifi-app-store/releases/tag/v1.5.4) · 2026-12-23

**Adaptive memory and staged filter updates for AdGuard Home**

- Give scheduled registry updates temporary headroom when the gateway can afford it.
- Prepare large official registry lists separately. A short AdGuard restart can temporarily leave DNS unfiltered. Restore the previous cache if both startup checks fail.
- Manual refreshes and custom sources keep using AdGuard's native updater. See [compatibility](https://github.com/jcastro/unifi-app-store/blob/v1.5.4/COMPATIBILITY.md) for limits.


- Size AdGuard Home's memory limit using gateway capacity, enabled filter sizes and observed memory use. Recheck with the existing recovery timer. Leave filter settings and other apps untouched.
- Check that Linux applied a live increase and retry safely when reloading the service definition leaves the old limit in effect.
- Show the running limit and resource warnings under **Status and diagnostics**. Add automated coverage for low-memory gateways, list changes and service recovery.

## [1.5.3](https://github.com/jcastro/unifi-app-store/releases/tag/v1.5.3) · 2026-12-23

**Stable releases and automatic updates**

- New installations check for and install stable updates for the manager and supported apps every 24 hours. Both schedules share one background service.
- Open **Updates** to see each schedule and change it independently. Upgrades, repairs and adding another app preserve your choices.
- GitHub Actions now publishes stable releases after the tag passes all checks. The publishing job verifies the release status, notes, ZIP and checksum.

Already installed? Run `unifistore` on your gateway and choose **Updates → Manager updates → Check for stable updates → Update**. Choose **Automatically install stable updates every 24 hours → Enable** to turn on daily manager updates.

## [1.5.2](https://github.com/jcastro/unifi-app-store/releases/tag/v1.5.2) · 2026-12-23

**Lower peak memory during updates and lighter DNS checks · Pre-release**

- Read the dashboard helper in small blocks when preparing a manager update. Verify its architecture and checksum and remove incomplete copies.
- Use smaller buffers for file verification during installation and updates.
- Launch three fewer external commands per routine DNS check on multi-network installations. Keep both UDP and TCP probes and all firewall checks.
- Add a [quick update guide](https://github.com/jcastro/unifi-app-store/blob/v1.5.2/README.md#update-unifi-app-store) for stable releases, pre-releases and automatic updates.

To install this pre-release, run `unifistore` on the gateway and choose **Updates → Manager updates → Advanced · install a newer pre-release → Update**. The new updater will reduce peak memory starting with your next manager update.

## [1.5.1](https://github.com/jcastro/unifi-app-store/releases/tag/v1.5.1) · 2026-12-23

**Faster installation and a shorter menu command · Pre-release**

- Reopen the installed menu with `unifistore` in Debug or SSH. Keep the full path available and leave existing commands untouched.
- Stream app downloads and verify files in a single pass to reduce installation time and peak memory use.
- Read firewall rules fewer times during DNS checks. Skip peer details when checking local Tailscale status.
- Raise AdGuard Home's Go memory target from 145 to 200 MiB for large filter lists. Keep the service limit at 230 MiB.
- Simplify setup and maintenance guides. Retire the separate installer website workflow and keep downloads on GitHub.
- Add a single-device test guide, UCG Fiber reboot results and a [gateway feedback form](https://github.com/jcastro/unifi-app-store/issues/new?template=gateway-test.yml).

## [1.5.0](https://github.com/jcastro/unifi-app-store/releases/tag/v1.5.0) · 2026-12-22

**Offline recovery and gateway compatibility · Pre-release**

- Detect local UniFi capabilities and display the actual OS and Network versions. The reference combination is marked Verified. Other builds must pass capability checks.
- Check installed apps after boot and recover missing services from local files. Keep the timer independent of downloads and optional UniFi Common support.
- Validate stored settings, respect paused DNS and repair interrupted updates. Leave ambiguous changes for manual review.
- Exercise recovery and uninstall on Linux ARM64 and x86-64. If a firmware upgrade removes every startup entry, use the local Repair option.

## [1.4.29](https://github.com/jcastro/unifi-app-store/releases/tag/v1.4.29) · 2026-12-22

**Gateway-independent DNS health check · Pre-release**

- Use `dns-healthcheck.test` for UDP and TCP checks on all supported gateways.
- Migrate the previous built-in blocking rule and ignore lists during updates. Keep the health check out of statistics and the query log.

## [1.4.28](https://github.com/jcastro/unifi-app-store/releases/tag/v1.4.28) · 2026-12-22

**Keep AdGuard health checks out of the dashboard · Pre-release**

- Exclude `ucg-block.test` from new statistics and query log entries on fresh installs and upgrades. Keep existing entries and the blocking rule.
- Enable both ignore lists, including any previously disabled entries. Preserve other settings and historical data.
- Exercise the real DNS watcher in isolated Linux networks with a client, AdGuard shutdown, native DNS fallback and automatic recovery.

## [1.4.27](https://github.com/jcastro/unifi-app-store/releases/tag/v1.4.27) · 2026-12-22

**Read-only DHCP DNS check for AdGuard Home · Pre-release**

- Check the IPv4 DNS servers UniFi advertises on each selected network before installation and again after setup. Show the current DNS servers and the gateway IP to use when a change is needed.
- Flag extra resolvers that can bypass filtering. Ask for a manual check when local DHCP information is unavailable or ambiguous. Keep single-device advice limited to that device.
- Repeat the check under **AdGuard Home → Change DNS networks** by choosing **Continue** with the selection unchanged. No DHCP settings or leases are modified.

## [1.4.26](https://github.com/jcastro/unifi-app-store/releases/tag/v1.4.26) · 2026-12-22

**Separate app settings · Pre-release**

- Manage AdGuard Home filtering on the gateway and Tailscale DNS in the [Tailscale admin console](https://login.tailscale.com/admin/dns). Installing either app keeps the other app’s settings unchanged.
- Remove the shared DNS menu, commands, service and automatic tunnel checks. Keep the node’s DNS preference when starting, editing or resuming Tailscale.
- If the old redirect is active, automatic manager upgrades stop. Run the new installer and choose **Updates → Update and keep selected apps and data** to review removal. **Cancel** keeps the existing setup.
- Removing the old redirect can leave remote queries to the gateway unfiltered. Review [the upgrade steps](https://github.com/jcastro/unifi-app-store/blob/v1.4.26/docs/maintenance.md#upgrading-an-older-dns-redirect) before confirming.

## [1.4.25](https://github.com/jcastro/unifi-app-store/releases/tag/v1.4.25) · 2026-12-22

**Independent local and remote DNS controls · Pre-release**

- Change, pause or resume AdGuard Home filtering on local networks without disabling the optional remote DNS filter or restarting Tailscale.
- Review which networks will use AdGuard or UniFi DNS before applying. Return to the menu if a local DNS change fails.
- Keep checking the authorized management subnet, UniFi policy and AdGuard responses for remote queries, even when local filtering is paused.
- If remote filtering is already enabled, run this installer and choose **Updates → Update and keep selected apps and data** first. The update may briefly restart services.

## [1.4.24](https://github.com/jcastro/unifi-app-store/releases/tag/v1.4.24) · 2026-12-22

**Check remote DNS after Tailscale reconnects · Pre-release**

- Wait for both AdGuard DNS rules after resuming Tailscale or restoring the management subnet. Report unverified filtering separately from a successful connection.
- Skip the wait when paused, when the subnet is withdrawn or when remote filtering is off.
- Explain the optional **Use with exit node** setting in the Tailscale menu and guide. The installer leaves account DNS settings unchanged.

## [1.4.23](https://github.com/jcastro/unifi-app-store/releases/tag/v1.4.23) · 2026-12-22

**Keep the AdGuard dashboard running when adding Tailscale · Pre-release**

- Fix a false HTTPS startup failure when adding or removing another app while AdGuard Home is running.
- Keep checking that the live dashboard process matches the verified executable across app changes and compatible manager updates.
- If an earlier attempt rolled back, run the new installer, choose **Updates → Update and keep selected apps and data**, then select **Tailscale** again. Keep AdGuard Home installed.

## [1.4.22](https://github.com/jcastro/unifi-app-store/releases/tag/v1.4.22) · 2026-12-22

**Remember AdGuard DNS networks · Pre-release**

- Restore the last selected networks or single device after removing the DNS rules. Keep each network's original DNS listener.
- Update the installed manager before removing the rules. If an older manager already removed them, select the networks again when several are available.
- Show a short confirmation after removing the rules. The local-only setup makes clear that UniFi keeps answering on port 53 and hides the removal option when there are no DNS rules.

## [1.4.21](https://github.com/jcastro/unifi-app-store/releases/tag/v1.4.21) · 2026-12-22

**Keep the catalog open after removal · Pre-release**

- Return directly to the catalog after deleting an app. Remaining apps keep their settings and show as installed.
- After deleting the last app, choose a new app or press **q** to quit. The manager and local data stay deleted.
- The installed shortcut can show the empty catalog offline. Selecting a new app downloads the matching installer and opens its setup for review.

## [1.4.20](https://github.com/jcastro/unifi-app-store/releases/tag/v1.4.20) · 2026-12-22

**Continue, review and confirm · Pre-release**

- Select **Continue** to leave the AdGuard or Tailscale options. Tab jumps to that row. Enter on a checkbox toggles only that option.
- Choose **Install** or **Cancel** after review. Updates and other confirmations use the same arrow controls, with numbered alternatives for basic consoles.
- Choose **Main menu** or **Exit** after a task. Removal and access changes start with **Cancel** highlighted.

## [1.4.19](https://github.com/jcastro/unifi-app-store/releases/tag/v1.4.19) · 2026-12-22

**AdGuard setup and saved installations · Pre-release**

- Keep one network picker on screen after an empty or invalid selection. Use the same focus highlight as the app catalog.
- Return to the catalog after canceling gateway setup. Settings stay unchanged until you confirm installation.
- Show **Saved data** after uninstalling services while keeping their settings. Offer recovery and removal for the whole saved installation.

## [1.4.18](https://github.com/jcastro/unifi-app-store/releases/tag/v1.4.18) · 2026-12-22

**One catalog and settings for each app · Pre-release**

- Keep each app in the same position. Select an available app to install it or an installed app to open its own settings. Updates, diagnostics and recovery stay separate.
- Fix the AdGuard Home dashboard on gateways that require extra permission to bind a socket to a second LAN. Keep the HTTPS server unprivileged and check that it starts before reporting success.
- Show the dashboard URL, allowed networks and one-time credentials together after setup. Reopen the URL from AdGuard Home without displaying the password again.

## [1.4.17](https://github.com/jcastro/unifi-app-store/releases/tag/v1.4.17) · 2026-12-22

**Guided Tailscale setup · Pre-release**

- Review local networks, exit node, incoming access and device name on one interactive screen. Sharing starts off.
- Confirm before downloading the app. Sign in through the private link, then check the account and advertised routes.
- See which settings need attention in Machines and check again after approval. Keep the numbered fallback for basic terminals.

## [1.4.16](https://github.com/jcastro/unifi-app-store/releases/tag/v1.4.16) · 2026-12-22

**Simpler menus · Pre-release**

- Group app settings, updates and advanced actions. Show an install shortcut only when another app is available.
- Return to the main menu after diagnostics and routine actions. Review long reports one page at a time.
- Keep the logo above scrolling output on supported interactive terminals. Restore normal scrolling on exit.

## [1.4.15](https://github.com/jcastro/unifi-app-store/releases/tag/v1.4.15) · 2026-12-22

**Keyboard navigation · Pre-release**

- Move with the arrow keys and press Enter in numbered wizard, maintenance and update menus. Number shortcuts still work.
- Keep the selected row visible on short terminals. Use arrows without color, or use numbered prompts on basic terminals.
- Keep typed confirmations for changes and deletions.

## [1.4.14](https://github.com/jcastro/unifi-app-store/releases/tag/v1.4.14) · 2026-12-22

**Manager updates · Pre-release**

- Check for manager updates in the installed gateway menu. Install a newer stable release now or opt in to automatic updates every 24 hours.
- Choose a pre-release manually for testing. Automatic checks skip drafts, pre-releases and major upgrades. Existing installations stay on manual manager updates until you opt in.
- Keep installed vendor binaries, configuration and app schedules. Verify GitHub asset digests, package checksums, file hashes and UniFi compatibility before switching.
- Upgrading from 1.4.13 or earlier requires running the new installer once. Back up first and check connectivity afterward.

## [1.4.13](https://github.com/jcastro/unifi-app-store/releases/tag/v1.4.13) · 2026-12-22

**Network selection and app management · Pre-release**

- Choose DNS networks with the arrow keys and Space. All eligible networks start selected. The standard gateway setup no longer asks for a computer IP.
- Use one HTTPS address on the gateway. On new installations, eligible LANs including guests and IoT can reach the login screen where UniFi permits. Choose advanced setup to restrict access. Existing dashboard restrictions stay in place on upgrade.
- Revisit configured DNS networks and dashboard access from the gateway menu. Remove one app or the entire installation with explicit confirmation.
- Keep a backup before updating. Check DNS, dashboard access and Site Manager afterward.

## [1.4.12](https://github.com/jcastro/unifi-app-store/releases/tag/v1.4.12) · 2026-12-22

**English edition · Pre-release for UniFi OS 6.0.19 and Network 11.1.61**

- Install one app at a time. Choose AdGuard Home or Tailscale, then return to the menu to add the other. The wizard only asks about the app you selected.
- Keep the first app’s files, account and update schedule. The manager checks the combined installation and includes recovery for an interrupted addition.
- Use `INSTALL` for a new installation or `UPDATE` to keep your existing apps and data. A fresh AdGuard dashboard opens in English. Existing dashboard preferences are preserved.
- Reopen the installed menu with `/data/ucg-fiber/current/open`. The previous on-gateway shortcut remains available for upgrades.
- Follow the English quick start, illustrated walkthrough and recovery guide. The command-line tools, sample app and automated checks now use English too.

Back up UniFi before installing. An upgrade can briefly interrupt the apps. Check DNS, dashboard access, Tailscale and Site Manager afterward.

# Changelog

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

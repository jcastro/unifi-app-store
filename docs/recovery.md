# Recovery

**If DNS fails**, open the gateway by local IP. Restore a working DNS server on one device. If you changed DHCP, restore the previous settings and renew that device’s lease.

## DNS fallback

**Missing UDP replies under load?** Check **Status and diagnostics → Details** and AdGuard's DNS settings. New installs allow 50 UDP queries per second per IP address. A device with several addresses can use several quotas. Updates keep existing limits. A shared IPv6 prefix can group several LANs together even when the local health check passes.

UniFi keeps port 53. The manager redirects selected clients to AdGuard and tests filtering over UDP and TCP. It checks IPv4 and IPv6 separately. A failed check withdraws the affected redirects. Healthy checks restore filtering. When AdGuard stops, both protocols fall back to UniFi. The built-in resolver must be working. A few requests can fail during the switch.

IPv4 checks cover the whole selection. A failed IPv4 check can return all selected LANs to UniFi DNS. IPv6 checks each network separately, so a missing IPv6 prefix can leave other LANs filtering. If UniFi removes the private port protections and the manager cannot restore them, it restarts AdGuard with IPv6 listeners disabled.

After a restart, IPv4 can run on its own until all saved IPv6 networks pass their checks. Recovery checks the same bridges every five minutes and can adopt a new delegated prefix. If a checked address disappears during activation, the store can try once more when it returns. After four different failed configurations, automatic activation waits at least 30 minutes between attempts. Successful activation clears this history. You can retry manually at any time.

Automatic IPv6 recovery can restart the resolver. It waits for the AdGuard and DNS checks to pass first. Open **AdGuard Home → IPv6 DNS** to check progress or retry. **Waiting** keeps your selection. **Check IPv6 routes** means the gateway could not confirm a route back to your clients. Test DNS from a device on each affected network.

If an IPv6 network drops out, the supervisor retries that network while healthy networks keep filtering. A shared DNS or firewall failure can still switch all affected networks back to UniFi DNS.

If UniFi removes a gateway address, restore it before restarting AdGuard or changing DNS networks. Even an unselected LAN can have a configured listener. To stop filtering a network, deselect it in the DNS network picker.

If a list or setting changes while the store prepares a filter update, the store keeps the newer local data and skips the swap. If AdGuard fails to restart, check **Status and diagnostics → Details** before retrying.

Queries can fail briefly or go unfiltered. UniFi needs a working upstream DNS server. To switch back manually, choose **AdGuard Home → Remove DNS rules from port 53** and test a normal lookup.

## AdGuard Home Sync

The store checks that AdGuard blocks `dns-healthcheck.test` over UDP and TCP. Sync can replace that rule. A dashboard HTTP 401 on the store's signed-out check is expected.

1. Pause Sync. Under **Filters → Custom filtering rules**, add `||dns-healthcheck.test^` on the origin and the gateway. Keep your other rules. To keep custom rules local instead, set `features.filters.userRules` to `false` in Sync and add the rule only on the gateway.
2. Keep the gateway's DNS access lists local with `features.dns.accessLists: false`. Check the allowed clients before resuming. Keep DNS server settings, protection, query log and statistics settings local if they differ on the gateway. [Sync settings](https://github.com/bakito/adguardhome-sync/tree/v0.9.2#yaml-configuration-file)
3. Use **Maintenance → Repair after a reboot or update**. Repair can restore the missing rule and its reporting exclusions. It leaves custom access policies alone. Resume Sync and [test both lookups](installation.md#check-dns-before-changing-dhcp) again after the next sync.

## After a restart or firmware upgrade

Before updating, save separate backups of UniFi and your apps. Keep local console access available. UniFi may restore Internet access and native DNS several minutes before the apps start. During that gap, AdGuard blocking and local rewrites are unavailable.

1. Open **Status and diagnostics**.
2. Run [both DNS checks](installation.md#check-dns-before-changing-dhcp) from a selected client.
3. Check the dashboard, [Tailscale](tailscale.md#check-approvals) and [Site Manager](https://unifi.ui.com/).

The store waits for UniFi to finish restoring its applications. Recovery uses local files and checks the menu shortcut, services and DNS rules. The timer schedules a check at 90 seconds of uptime and every five minutes. A pending UniFi restore can delay those checks. [See the measured upgrade times](../TESTING.md#ucg-fiber-results).

**Recovery** shows the last automatic check. An earlier alert can remain after an update or Repair. Reopen **Status and diagnostics** after the next check (scheduled every five minutes). A busy gateway can skip a check. If the alert stays or the same services appear under **Last check**, open **Details** to investigate. **HTTPS dashboard** refers to local AdGuard access. **UniFi Cloud** checks the gateway’s connection to UniFi.

**If firmware removes every startup entry, run Repair manually.** Lost persistent data requires an external backup.

## Restore an installation

Run `unifistore` on the gateway. If the shortcut is missing, use `/data/ucg-fiber/current/open`. If both are missing, repeat [Quick start](../README.md#quick-start) with a compatible release.

Choose **Maintenance → Repair after a reboot or update → Repair**. Recovery checks saved files, restores missing services and respects paused DNS. Review any network changes, conflicting services or missing identity before proceeding.

| Problem | Next step |
| --- | --- |
| `Unknown local zone` at startup | Run [Quick start](../README.md#quick-start) again to load the latest installer. Keep Teleport enabled. The store ignores wildcard interface rules. |
| Download failed | Check gateway DNS and HTTPS access to GitHub. Stop on a checksum mismatch. |
| Adding an app failed | Run Repair and verify the original app. Keep any `failed-add.*` folders private. |
| Dashboard unavailable | Check its IP, port, certificate and [allowed clients](maintenance.md#change-dashboard-access). |
| Interrupted dashboard update | Run Repair before editing access. If the saved networks no longer match, restore the previous LAN configuration and retry. New VLANs stay excluded. |
| Filtering still paused | Check upstream DNS and the `dns-healthcheck.test` rule. Review **AdGuard Home → Enable DNS for configured networks** before enabling. |

## Roll back or uninstall

- **Roll back to the previous version** restores a verified backup with the same apps. Newer AdGuard settings may be lost. Rollback cannot undo adding a second app.
- **Uninstall and keep data** stops all managed services. Restore client DNS first. Credentials and Tailscale identity remain in `/data/ucg-fiber`. Keep this folder private.
- [Delete one app](maintenance.md#remove-an-app) to remove its active data.

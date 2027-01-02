# Apps and updates

Open Debug or local SSH and run the installed menu. It works offline.

```sh
unifistore
```

If the name is taken, the gateway is read-only or you have an older version, run `/data/ucg-fiber/current/open` instead. Setup and manager updates leave existing commands alone.

## Add another app

Choose an **Available** app, review its settings and select **Install**. The local menu sets up one app at a time. Existing apps keep running. AdGuard Home, Tailscale and NetBird downloads need internet access.

![Add an app](https://raw.githubusercontent.com/jcastro/unifi-app-store/main/docs/screenshots/add.png)

## Manage installed apps

Select an **Installed** app to open its settings. **Esc** goes back in interactive menus and cancels confirmations. In the catalog it clears a search without quitting. Use **q** or **Exit** to quit. When the terminal reports a new size, the menu adjusts without losing your selection.

Removal options appear in red when colors are enabled. Confirmations start on **Cancel**. If a beta is installed, deleting the last stable app keeps the store and the beta. To remove everything, use **Maintenance → Uninstall**.

On UniFi Debug consoles that report no size, the menu measures the screen when it opens. Reopen `unifistore` if that console changes size. If the console does not respond, use the numbered options.

![Installed apps](https://raw.githubusercontent.com/jcastro/unifi-app-store/main/docs/screenshots/menu.png)

| Task | Menu |
| --- | --- |
| Check installed services | **Status and diagnostics** |
| Show versions, warnings and technical results | **Status and diagnostics → Details** |
| Find the dashboard URL | [AdGuard Home](https://raw.githubusercontent.com/jcastro/unifi-app-store/main/docs/screenshots/adguard-menu.png) → **Dashboard URL and sign-in** |
| Pause filtering and keep the dashboard | **AdGuard Home → Remove DNS rules from port 53** |
| Resume filtering | **AdGuard Home → Enable DNS for configured networks** |
| Check routes | [Tailscale](https://raw.githubusercontent.com/jcastro/unifi-app-store/main/docs/screenshots/tailscale-menu.png) → **View status and advertised routes** |
| Check TV and phone setup | [Movistar Triple VLAN](movistar.md) → **Check network setup** |
| Check the VPN policy | [StopLiga](stopliga.md) → **View policy and status** or **Sync now** |
| Update one app | **AdGuard Home**, **Tailscale** or **NetBird** → **Check for updates** → **Update** |
| Switch daily software updates on or off | **Preferences → Automatic updates → Enable** or **Disable** |

The UniFi cloud checks test connectivity. Confirm the site in [Site Manager](https://unifi.ui.com/).

Update AdGuard blocklists in the dashboard. Use the gateway menu to update the app itself.

## Change DNS networks

Select **AdGuard Home → Change DNS networks**. Toggle configured sources with **Space**, then **Continue → Apply**. To add a new source, back up your settings and reinstall AdGuard.

After a pause, choose **Enable DNS for configured networks**. Review the saved choices, then select **Continue → Enable**. Press **Esc** to stay paused. If verification fails, the menu keeps the previous selection for your next attempt.

If a selected network changes, check its gateway address, interface and firewall zone in UniFi. Restore missing addresses before editing DNS. AdGuard needs every configured address to restart, including those on networks you are not filtering.

If a LAN is missing, check for overlapping subnets or multiple gateway addresses on one interface. A host address (`/32`) can coexist with a LAN on the same bridge, on a verified dummy interface or on a macvlan attached to that bridge. These addresses never become DNS targets or individual client selections. A VPN pattern such as `tlprt+` does not identify a LAN.

If the supervisor can no longer verify a selected LAN, all selected IPv4 networks temporarily use UniFi DNS. Filtering resumes with the saved limits once the checks pass. After a manual change, refresh the menu and review any networks you left unchecked. A saved single-device selection stays limited to that device.

If setup reports a DNS deny policy, check the indicated interface, protocol and rule in the gateway firewall. Both port 53 and the configured AdGuard port matter. Leave Device Guard enabled. A restored selection means the previous networks are still in use.

On an Internal LAN, a rule for another network may combine a destination port group with a gateway address group. When the source networks are verifiably disjoint, the DNS redirect excludes the live source group. A native DNS permit is still required. Keep isolation policies enabled.

The gateway menu shows the network, interface, firewall zone and DHCP name when available. Networks named **Device Guard** start unchecked during setup. A name never grants access. The editor keeps your selections and hides unused networks that UniFi no longer lists.

Keep the selection unchanged to [check DHCP](installation.md#check-dns-before-changing-dhcp) without applying changes. Manage [Tailscale DNS](tailscale.md#dns) separately.

The IPv6 check also inspects TOR and Tailscale input rules before the UniFi zone. Supported TOR blocks and exceptions match IP addresses. Tailscale permits must miss both DNS ports on the selected LAN. The built-in mDNS permit requires a subsequent unconditional permit with only logging in between.

### DNS exceptions

On the gateway, run `unifistore` and choose **AdGuard Home → DNS exceptions → Add a device**. If prompted, select the filtered LAN first. Pick a recent neighbor or enter the device MAC shown in UniFi. Verify the MAC and choose **Apply**. To undo, choose **Remove** next to its MAC. Clear cached answers or reconnect the client.

- The device uses native UniFi DNS for new queries to the gateway on port 53. It loses AdGuard filtering and rewrites. Other clients keep their existing rules.
- Up to 16 directly connected devices per fully filtered LAN. Guest zones and single-device filtering are excluded. The neighbor list shows up to 32 recent IPv4 entries. Manual entry works for IPv6-only clients.
- The gateway must see the actual source MAC. Never select a downstream router, proxy or shared address. Private address rotation requires a new entry. A MAC can be spoofed, so do not use this as an access control.
- Exceptions follow the same network through DHCP changes and DNS pauses. Deselecting a network removes its exceptions. Remove exceptions before rolling back to a version without this feature.

### Domain-based routing

UniFi learns destination IPs from replies through its native DNS service. AdGuard's independent upstreams bypass that step. A successful lookup or working VPN does not prove a domain used the intended route. The gateway wizard warns when it recognizes UniFi domain route sets. It cannot infer affected clients from those names or detect every firmware layout.

1. For individual devices, use [DNS exceptions](#dns-exceptions) and keep their LAN selected. For whole networks, in **Change DNS networks**, uncheck the LANs that depend on domain routes. If every selected LAN needs them, choose **Remove DNS rules from port 53** instead. This pauses filtering and keeps the dashboard. Other LANs can stay filtered when at least one remains selected.
2. On affected clients, use native gateway DNS for both address families. Check for custom encrypted resolvers. Reconnect and clear cached answers, then check a fresh lookup and the actual VPN egress on a device covered by the policy.
3. Avoid pointing AdGuard back at the gateway as a workaround. A forwarding loop or cached answer can still break routing.

The store does not edit traffic routes, write their destination sets or change DHCP. Filtering and native domain learning on the same client are not guaranteed.

### IPv6 DNS on multi-WAN gateways

Under **AdGuard Home → IPv6 DNS**, a busy port means a listener is already using that port. A NAT conflict names the UniFi chain when available. Leave routing and firewall policies in place.

If the menu says **UniFi keeps marked DNS**, requests matching UniFi’s uplink redirects still use UniFi. Other queries to the listed router address can reach AdGuard. Test from a LAN client on each uplink. An active listener alone cannot confirm how that client’s traffic is routed.

## WireGuard DNS

With the standard IPv4 TOR source rule, UniFi keeps control of listed addresses. New DNS connections from those addresses do not use the AdGuard redirect. The gateway checks the live source set without copying it. If the menu reports an unsupported TOR policy, keep the protection enabled and report the rule category in [#26](https://github.com/jcastro/unifi-app-store/issues/26).

When another service runs before UniFi's input rules, the store checks its rules and any GeoIP interface restriction. A change that cannot be verified suspends redirection. Keep the firewall enabled and report the displayed rule category without sharing VPN profiles.

Use AdGuard Home on a phone or laptop connected to the built-in UniFi WireGuard server. This is **off by default**, even if you filter every LAN.

1. Enable DNS for a local network. In **AdGuard Home → WireGuard DNS**, select a server and choose **Enable**. AdGuard may restart briefly.
2. On each client, set **DNS** to the **Client DNS** address shown by the store. This is the server’s address inside the tunnel. With split tunneling, include that address in the peer’s **AllowedIPs**. Reconnect.
3. Look up `example.org` on the client. Check the VPN address in **AdGuard Home → Query Log**. Private DNS, other resolvers and logging preferences can affect what you see.

The store filters IPv4 UDP and TCP requests to that server on port 53. It keeps each client’s tunnel address and does not change VPN profiles, routes or dashboard permissions. Existing UniFi policy still applies. The option requires an active UniFi WireGuard server with a separate private subnet, native DNS and a supported VPN-to-gateway policy. Outbound VPNs and site-to-site links are excluded.

Keep UniFi Honeypot enabled on its own address outside the tunnel subnet, separate from the AdGuard listener. If setup reports an unsupported policy, share just the chain name and rule number when reporting it. Leave your firewall rules in place.

Select up to eight servers. Choose **Disable** to remove one, even if it is offline. Pausing local DNS also pauses VPN filtering. If a server goes down, filtering waits for the same server to return. If you replace a server or change its address or key, remove the old selection and enable the new one.

## Change dashboard access

Open **AdGuard Home → Change dashboard access**. **Saved HTTPS access** lists the approved networks and devices. Enter a network number, an IPv4 address or `?` to list devices. Combine entries with commas, such as `1,E3`.

For long lists, type `n` or `p` and press Enter to turn the page. Network numbers and device codes stay the same across pages. Type `?` again to return to the networks. Changing pages or resizing the terminal during confirmation resets the selection to **Cancel**.

Use `all` to allow the eligible LANs listed at confirmation, including guests where UniFi permits. New VLANs are not added automatically. To include one, review the complete list again before choosing **Apply**.

If an update asks you to review dashboard access, select only the networks you still approve and retry the update. If an approved guest network is missing, cancel and check your UniFi network settings first.

Keep a management device on the list. Reserve its IP and test from both allowed and excluded devices. Dashboard access does not change DNS filtering.

### WireGuard dashboard

1. Open **AdGuard Home → Change dashboard access**. Choose the number next to your WireGuard client or type its tunnel IPv4 address. Choosing only that client keeps the saved LAN permissions.
2. Review the IP and select **Apply**. Connect the VPN and open the same HTTPS URL you use on the LAN. Your client must route the gateway's LAN IP through the tunnel and UniFi must allow that HTTPS port.
3. To remove VPN access, select only the LANs or devices you want to keep. Do this before reassigning the client IP, changing keys or rolling back to an older version.

Only a dedicated /32 on a detected UniFi WireGuard server is eligible. You can have one VPN entry at a time. Choosing WireGuard replaces any Teleport entry. The store leaves firewall rules, routes, DNS and VPN profiles untouched. The running listener checks the incoming interface and source IP. The store rechecks the server and peer identities at startup and every five minutes, so a change can take effect after a delay.

### Teleport

Connect through WiFiman and reopen **Change dashboard access**. Check the Teleport label before choosing a number. **One IP** allows a single address. **Subnet** includes every client in that range. To allow just one phone, type its tunnel IPv4 address. That address can be reassigned.

Choosing only Teleport keeps your current LAN permissions. If you also enter LANs, only the LANs you list keep access. Check both selections before applying. Use the same HTTPS URL as on the LAN.

The store checks the live tunnel and leaves UniFi's firewall in control. It never creates a VPN or adds Teleport to DNS filtering. On gateways that expose one client address, select that IP instead of the entire VPN subnet.

Local access remains available while disconnected. If UniFi recreates the same tunnel, the five-minute recovery check can restore access. To reconnect sooner, or if the address changes, reselect the client. To remove VPN access, select only local entries. Do this before rolling back to a version without Teleport support.

![Dashboard access](https://raw.githubusercontent.com/jcastro/unifi-app-store/main/docs/screenshots/access.png)

## Try a beta

On a UCG Fiber, open **Apps** and select an entry marked **Beta**. If it is your first app, choose **Install store** first. Review the settings and confirm **Install beta**. You can cancel at either step. The store remains installed if you cancel the second step.

- **[Technitium DNS](technitium.md)** filters selected LANs. Only one filter can manage port 53. Pausing Technitium restores native UniFi DNS.
- **[ZeroTier](zerotier.md)** joins a private network. LAN sharing starts off.

Reopen the app to pause, resume or remove it. Previously paused apps stay paused. Press **Esc** to return. Automatic updates skip betas.

## Update the manager

Open `unifistore` and choose **Preferences → Automatic updates**. Select **Enable** or **Disable**. The menu refreshes and shows the saved setting for the store and installed stable apps.

- **On** (default for new installations) checks for and installs verified stable releases every 24 hours. StopLiga and Movistar ship with the store. AdGuard Home, Tailscale and NetBird come from their vendors. Major version changes require review.
- **Off** keeps manual updates available. DNS filtering, AdGuard list refreshes, StopLiga policy checks and offline recovery keep working.
- **Manual update** — Choose **Maintenance → Check for store updates → Update**. For AdGuard Home, Tailscale or NetBird, choose the app and select **Check for updates**.

The installer verifies the package before stopping services. Menu changes keep apps running. Compatible updates also keep the LAN dashboard open when its process, access rules and listeners still match. If verification fails or a Teleport rule is present, the dashboard may restart. On compatible store updates, the DNS supervisor reuses verified rules while AdGuard keeps filtering. A failed start, a full restart or a rollback can briefly return DNS to UniFi without filtering. Check DNS, the dashboard, Tailscale and Site Manager afterward.

If you see **Cannot confirm Tailscale status**, the update stopped before changing services. Let the node finish starting, check **Tailscale → Status and diagnostics** and retry the update.

A manual rollback turns automatic updates off for everything so the rejected version stays uninstalled. Re-enable them when ready.

<details>
<summary>Updating an older installation</summary>

Back up first. Run [Quick start](../README.md#quick-start) to download the current installer. Choose **Maintenance → Update and keep selected apps and data**. Older menus list this under **Updates**.

If you use StopLiga or Movistar on 1.7.7 or earlier, run this once. If your previous update settings differed, automatic updates start off. Choose **Preferences → Automatic updates → Enable** to turn them on.

### Upgrading an older DNS redirect

This only applies to the retired Tailscale DNS integration or version 1.4.13 and earlier. An active legacy redirect blocks automatic upgrades. Choose **Cancel** to keep it. **Remove and update** permanently removes the redirect even if the update fails. Tailscale may restart. Account DNS stays unchanged, but remote queries may bypass AdGuard. Test remote filtering separately.

</details>

## Remove an app

Back up first. Select the app and confirm **Delete**. This erases its active data and disables rollback. Other apps and separate backups remain. Remove old Tailscale devices separately in [Machines](https://login.tailscale.com/admin/machines).

Deleting the last stable app also removes the manager unless a beta is installed. Removing a beta keeps the manager. The catalog stays open until you quit.

To keep all settings, choose **Maintenance → Uninstall… → Uninstall and keep data**. This removes the shortcut. Run `/data/ucg-fiber/current/open` and select **Saved data → Restore saved apps and settings** to bring it back with your apps.

[Recovery](recovery.md) · [App guides](README.md#app-guides)

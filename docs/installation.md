# Install your first app

[Compatibility](../COMPATIBILITY.md) · [App guides](README.md#app-guides) · [Recovery](recovery.md)

## 1. Open the console

Back up UniFi first. On your local network, open **UniFi Network → Devices → your gateway → Settings → Debug**. You can also use an existing local SSH session as root.

On a UXG Fiber, open the gateway console even when Network runs on a separate server. Only [StopLiga](stopliga.md#external-controller-on-uxg-fiber) needs that server's private HTTPS address and an API key.

Paste the [installer](../install.sh) command on the **gateway** and press **Enter**.

```sh
( installer=$(curl -q -fsSL --proto '=https' --proto-redir '=https' --max-time 60 https://raw.githubusercontent.com/jcastro/unifi-app-store/v1.8.27/install.sh) && bash -c "$installer" )
```

If the line ends before `"$installer" )`, press **Ctrl+C** and paste it again.

## 2. Choose one app

Use **↑ ↓** and **Enter**. Choose **Available** to install or **Installed** to [manage an app](maintenance.md#manage-installed-apps). Select a [**Beta** app](maintenance.md#try-a-beta) directly from the same list. Press **q** to quit.

![Choose an app](https://raw.githubusercontent.com/jcastro/unifi-app-store/main/docs/screenshots/choose.png)

### AdGuard Home

- **One device** — Type **a**, press **Enter** and choose **Test on this computer only**. Use your computer’s local IPv4 address for DNS and dashboard access.
- **Whole networks** — Eligible networks start checked except those marked **Device Guard**. The store uses the DHCP name when available, so review the selection. Press **Space** to toggle a network or the first row to toggle all. Keep at least one selected. Setup checks IPv4 and IPv6 on each selected LAN.

**Dashboard access is separate.** By default, eligible LANs can reach the login screen wherever UniFi permits, including guests. Use **a** to restrict access or [change it later](maintenance.md#change-dashboard-access).

![Choose networks for DNS filtering](https://raw.githubusercontent.com/jcastro/unifi-app-store/main/docs/screenshots/adguard.png)

### Tailscale

Keep **Control server → Tailscale** or [select Headscale](tailscale.md#use-your-own-headscale-server) for a self-hosted network. Leave sharing off for a first test. To sign in later, uncheck **Link my account**.

### Movistar Triple VLAN

**Experimental · Spain.** Start with working Internet on VLAN 6. Choose TV, phone or both and select the networks with your devices. For TV, get the IPTV address, mask and gateway from your Movistar router.

**Install** applies your settings now and after reboot. Use **Remove configuration** to stop the services and erase their settings, or **Delete Movistar Triple VLAN** to uninstall. [Setup and recovery](movistar.md).

### StopLiga

Connect a VPN client in UniFi, create a dedicated local API key and stop any previous StopLiga synchronizer. Choose **StopLiga**, enter the key at the hidden prompt and select your VPN. Start with one device under **Choose devices or ISP**. [Setup and migration](stopliga.md).

### NetBird

Choose **NetBird Cloud** or an HTTPS management server, then **Client only** or **Routing peer**. After installation, enter a one-off setup key. You can also choose **Link later**. [Connection and access policies](netbird.md).

## 3. Check and confirm

Press **Tab** to highlight **Continue**, then **Enter**. Review the settings and choose **Install** or **Cancel**. Keep the console open until setup finishes.

The store and installed stable apps update automatically every 24 hours. [One switch](maintenance.md#update-the-manager) controls them all.

![Review before installing](https://raw.githubusercontent.com/jcastro/unifi-app-store/main/docs/screenshots/review.png)

**Tailscale** — Follow the sign-in link and choose **Check connection** when prompted. If you selected a Headscale key, paste it at the hidden prompt. [Check approvals](tailscale.md#check-approvals).

Run `unifistore` on the gateway to [reopen the menu](maintenance.md) later.

### Open the dashboard

**AdGuard Home** — Save the HTTPS URL, username `admin` and password. The password appears once. Compare the browser certificate’s SHA-256 fingerprint with the one in the console before signing in. Stop if they differ.

![Example dashboard credentials](https://raw.githubusercontent.com/jcastro/unifi-app-store/main/docs/screenshots/adguard-finish.png)

Find the URL again under **AdGuard Home → Dashboard URL and sign-in**.

### Check DNS before changing DHCP

**Routing domains through a VPN?** Leave affected LANs unchecked. AdGuard can resolve a domain without updating UniFi's destination list. [Check domain routes before switching DNS](maintenance.md#domain-based-routing).

Only clients sending DNS to the gateway use this filter. The wizard checks IPv4 DHCP settings and leaves them unchanged.

| Result | What to do |
| --- | --- |
| Gateway only | No DHCP change needed. |
| **Change** | Test the gateway first. Then set the network’s only DNS server to the IP after the arrow. A second resolver can bypass filtering. |
| **Verify** | The local DHCP settings are missing or unclear. Check the listed IP on the actual DHCP server, which may be external. |
| **Test only** | Set DNS on the selected device only. Leave network DHCP unchanged. |

On a selected device, replace the example IP with the gateway IP shown for that network.

```sh
nslookup -type=A dns-healthcheck.test 192.168.1.1
nslookup -type=A example.org 192.168.1.1
```

Expect `0.0.0.0` first, then a normal address. The health check stays out of logs and statistics. Keep its blocking rule for automatic recovery.

<details>
<summary>If the wizard says Change or Verify</summary>

Check existing local DNS dependencies first. In **UniFi Network → Settings → Networks**, select the network and find **DNS Server**. If DHCP runs elsewhere, check that server instead. A second DNS server can bypass filtering.

After any manual change, renew one device’s lease and test again. Manual or encrypted DNS can bypass the gateway. Check the AdGuard query log for `example.org`.

To repeat the DHCP check, open **AdGuard Home → Change DNS networks** and choose **Continue** without changing the selection.

</details>

### WireGuard clients

If a compatible UniFi WireGuard server is running, the installer offers [WireGuard DNS](maintenance.md#wireguard-dns) separately. Choose **Skip** to keep it off. You can enable it later from **AdGuard Home**.

### IPv6 DNS

Select a whole LAN once. The installer configures IPv4 and adds IPv6 on supported LANs. It leaves DHCP, DHCPv6 and router advertisements unchanged. Upgrading preserves existing choices. Open **AdGuard Home → IPv6 DNS** to review each LAN and apply newly available addresses.

The router needs a usable IPv6 /64 on the selected LAN. Link-local addresses alone, guest networks, single-device trials and IPv6-only networks are [outside the supported setup](../COMPATIBILITY.md#adguard-ipv6). If a saved network loses IPv6, the manager keeps its selection and [checks again automatically](recovery.md#dns-fallback).

From a client, replace the example with the **active router address** on that LAN.

```sh
nslookup -type=AAAA dns-healthcheck.test fd12:3456:789a::1
nslookup -type=AAAA example.org fd12:3456:789a::1
```

Expect `::` for the first lookup and a normal IPv6 answer for the second. Repeat without specifying a server to test the client's usual DNS. If the results differ, check which DNS server UniFi advertises. Link-local, external and encrypted DNS can bypass filtering. **Test locally** checks an isolated copy of the app only.

[Add another app](maintenance.md#add-another-app) · [Troubleshooting](recovery.md)

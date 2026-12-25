# Install your first app

[Compatibility](../COMPATIBILITY.md) · [Screenshots](README.md) · [Recovery](recovery.md)

## 1. Open the console

Back up UniFi first. On your local network, open **UniFi Network → Devices → your gateway → Settings → Debug**. You can also use an existing local SSH session as root.

Paste the [installer](../install.sh) command on the **gateway** and press **Enter**.

```sh
( installer=$(curl -q -fsSL --proto '=https' --proto-redir '=https' --max-time 60 https://raw.githubusercontent.com/jcastro/unifi-app-store/v1.7.6/install.sh) && bash -c "$installer" )
```

If the line ends before `"$installer" )`, press **Ctrl+C** and paste it again.

## 2. Choose one app

Use **↑ ↓** and **Enter**. Choose **Available** to install or **Installed** to [manage an app](maintenance.md#manage-installed-apps). Press **q** to quit.

![Choose an app](screenshots/choose.png)

### AdGuard Home

- **One device** — Type **a**, press **Enter** and choose **Test on this computer only**. Use your computer’s local IPv4 address for DNS and dashboard access.
- **Whole networks** — All eligible networks start checked. Use **Space** to toggle a network or the first row to toggle all. Keep at least one selected.

**Dashboard access is separate.** By default, eligible LANs can reach the login screen wherever UniFi permits, including guests. Use **a** to restrict access or [change it later](maintenance.md#change-dashboard-access).

![Choose networks for DNS filtering](screenshots/adguard.png)

### Tailscale

Choose **Leave unlinked** or **Link after setup**. Leave network sharing and the exit node off for a first test. [See the options](tailscale.md).

### Movistar Triple VLAN

**Experimental · Spain.** Start with working Internet on VLAN 6. Choose TV, phone or both and select the networks with your devices. For TV, get the IPTV address, mask and gateway from your Movistar router.

**Install** applies your settings now and after reboot. Use **Remove configuration** to stop the services and erase their settings, or **Delete Movistar Triple VLAN** to uninstall. [Setup and recovery](movistar.md).

### StopLiga

Connect a VPN client in UniFi, create a dedicated local API key and stop any previous StopLiga synchronizer. Choose **StopLiga**, enter the key at the hidden prompt and select your VPN. Start with one device under **Choose devices or ISP**. [Setup and migration](stopliga.md).

## 3. Check and confirm

Press **Tab** to highlight **Continue**, then **Enter**. Review the settings and choose **Install** or **Cancel**. Keep the console open until setup finishes.

Stable app and manager updates default to every 24 hours. Movistar and StopLiga use [manual manager updates](maintenance.md#update-the-manager).

![Review before installing](screenshots/review.png)

**Tailscale** — Open the private link, sign in and choose **Check connection**. [Check approvals](tailscale.md#check-approvals).

Run `unifistore` on the gateway to [reopen the menu](maintenance.md) later.

### Open the dashboard

**AdGuard Home** — Save the HTTPS URL, username `admin` and password. The password appears once. Compare the browser certificate’s SHA-256 fingerprint with the one in the console before signing in. Stop if they differ.

![Example dashboard credentials](screenshots/adguard-finish.png)

Find the URL again under **AdGuard Home → Dashboard URL and sign-in**.

### Check DNS before changing DHCP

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

After any manual change, renew one device’s lease and test again. Manual, encrypted or IPv6 DNS may follow a different path. Check the AdGuard query log for `example.org`.

To repeat the DHCP check, open **AdGuard Home → Change DNS networks** and choose **Continue** without changing the selection.

</details>

[Add another app](maintenance.md#add-another-app) · [Troubleshooting](recovery.md)

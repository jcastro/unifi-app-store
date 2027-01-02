# UniFi App Store

Run AdGuard Home, Tailscale and more directly on your UniFi gateway. Install **one app at a time**.

## Quick start

Use a gateway that runs UniFi Network or a [UXG Fiber with an external controller](https://github.com/jcastro/unifi-app-store/blob/main/docs/stopliga.md#external-controller-on-uxg-fiber) (experimental). Back up UniFi first. This community installer runs as root and may affect your warranty.

**1.** Open **UniFi Network → Devices → your gateway → Settings → Debug**. SSH can stay off.

**2.** Paste this command and press **Enter**.

```sh
( installer=$(curl -q -fsSL --proto '=https' --proto-redir '=https' --max-time 60 https://raw.githubusercontent.com/jcastro/unifi-app-store/v1.8.29/install.sh) && bash -c "$installer" )
```

**3.** Choose an app with **↑ ↓** and **Enter**. Review its settings and select **Continue → Install**.

[Setup and troubleshooting guide](https://github.com/jcastro/unifi-app-store/blob/main/docs/README.md)

![UniFi App Store terminal tour showing how to find beta apps, choose AdGuard Home networks, share a routed subnet through Tailscale and manage automatic updates](https://raw.githubusercontent.com/jcastro/unifi-app-store/main/docs/screenshots/menu-tour.gif)

## Catalog · 5 stable apps and 2 betas

| App | Type | What it does |
| --- | --- | --- |
| 🛡️ AdGuard Home | DNS | Block ads and create local DNS records. [Device exceptions](docs/maintenance.md#dns-exceptions) and [WireGuard DNS](docs/maintenance.md#wireguard-dns). |
| 🔗 Tailscale | VPN | Access your LAN remotely or use an exit node. Supports Headscale. |
| 📺 Movistar Triple VLAN | ISP | Set up TV and phone in Spain. Requires internet on VLAN 6. **Experimental**. |
| 🔀 StopLiga | VPN | Route affected IPs through an existing UniFi VPN. Requires a Network API key. |
| 🌐 NetBird | VPN | Connect to NetBird Cloud or your own server. |
| 🔎 Technitium DNS **Beta** | DNS | Filter DNS on selected networks. UCG Fiber only. |
| 🌍 ZeroTier **Beta** | VPN | Join a private IPv4 network. UCG Fiber only. |

**AdGuard Home** preselects eligible local networks except those marked **Device Guard**. Use **Space** to change the selection. Check dashboard access separately, including guests, and save the password shown once.

## Update UniFi App Store

Reopen the store in **Debug** or SSH on the gateway.

```sh
unifistore
```

If the shortcut is unavailable, run `/data/ucg-fiber/current/open`.

The store and installed stable apps update every 24 hours by default.

- **Update now** — Choose **Maintenance → Check for store updates → Update**.
- **Switch automatic updates on or off** — Open **Preferences → Automatic updates**.
- **Manage an app** — Select an installed app to change its settings or remove it.

## Tested gateways

| Gateway | UniFi OS | UniFi Network |
| --- | --- | --- |
| UCG Fiber | 6.1.13, 6.1.14 | 11.1.69 |
| UCG Fiber | 6.1.12, 6.1.13 | 11.1.65 |
| UCG Fiber | 6.0.19 | 11.1.61, 11.1.65 |
| UniFi Dream Router 7 (UDR7) · App Store 1.8.17 | 6.2.7 | 11.1.69 |
| UniFi Express 7 (UX7) · isolated tests only | 5.2.17, 5.2.18 | 10.6.111 |

✅ On the UCG Fiber, apps stayed online during a Network update and restarted automatically after a UniFi OS upgrade.

✅ In a [community test on the UDR7](https://github.com/jcastro/unifi-app-store/issues/25), AdGuard Home worked on all networks.

**UXG Fiber** · A community member reported running AdGuard Home and Tailscale on the 2 GB model. StopLiga's external controller support still needs confirmation on that hardware.

## But can it run DOOM?

Remember the five letters that made you invincible in ’93? The app list does.

<img src="https://raw.githubusercontent.com/jcastro/unifi-app-store/main/docs/screenshots/terminal-gameplay.gif" width="640" alt="A player moves through the first level of Freedoom in the UniFi App Store terminal">

## YouTube videos

<a href="https://www.youtube.com/watch?v=pc4fJRRQOwQ">
  <img src="https://i.ytimg.com/vi/pc4fJRRQOwQ/maxresdefault.jpg" width="640" alt="Watch Jonatan Castro install AdGuard Home and Tailscale on a UniFi gateway on YouTube (Spanish)">
</a>

▶ **[Install AdGuard Home and Tailscale on a UniFi gateway](https://www.youtube.com/watch?v=pc4fJRRQOwQ)** · Jonatan Castro · Spanish

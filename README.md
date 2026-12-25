# UniFi App Store

Install **one app at a time** on your UniFi gateway. Already installed? [Update from the menu](#update-unifi-app-store).

[1.7.6 · Stable](https://github.com/jcastro/unifi-app-store/releases/tag/v1.7.6)  [![Installer checks](https://github.com/jcastro/unifi-app-store/actions/workflows/checks.yml/badge.svg?branch=main&event=push)](https://github.com/jcastro/unifi-app-store/actions/workflows/checks.yml)

## Quick start

Back up UniFi and [check compatibility](COMPATIBILITY.md) first. UniFi Network must run on the gateway. This community installer runs as root and may affect your warranty.

**1.** Open **UniFi Network → Devices → your gateway → Settings → Debug**. SSH can stay off.

**2.** Paste this command and press **Enter**.

```sh
( installer=$(curl -q -fsSL --proto '=https' --proto-redir '=https' --max-time 60 https://raw.githubusercontent.com/jcastro/unifi-app-store/v1.7.6/install.sh) && bash -c "$installer" )
```

**3.** Choose an app, review its options and select **Continue → Install**.

Use **↑ ↓** to move, **Space** to toggle, **Tab** to jump to Continue and **Enter** to select.

## Tested gateways

| Gateway | UniFi OS | UniFi Network |
| --- | --- | --- |
| [UCG Fiber](TESTING.md#ucg-fiber-results) | 6.0.19 | 11.1.61, 11.1.65 |
| [UniFi Express 7 (UX7)](TESTING.md#unifi-express-7-results) | 5.2.17 | 10.6.111 |

The Fiber passed a reboot test with AdGuard Home and Tailscale. The Express 7 passed isolated tests only. [See the test scope](TESTING.md#gateway-results).

## Catalog · 4 apps available

| App | Type | Getting started |
| --- | --- | --- |
| 🛡️ [AdGuard Home](https://github.com/jcastro/unifi-app-store/blob/main/docs/installation.md#adguard-home) | DNS | Block ads on one device. Type **a**, press **Enter** and choose **Test on this computer only**. |
| 🔗 [Tailscale](https://github.com/jcastro/unifi-app-store/blob/main/docs/tailscale.md) | VPN | Sign in for remote access. Leave network sharing and the exit node off. |
| 📺 [Movistar Triple VLAN](docs/movistar.md) | ISP | **Experimental · Spain.** Choose TV, phone or both. Install applies your settings immediately. |
| 🔀 [StopLiga](docs/stopliga.md) | VPN | Send affected IPs through an existing UniFi VPN. Requires a local UniFi API key. |

Select an installed app to manage its settings or remove it.

**AdGuard defaults** to all eligible networks. Guests can reach the login screen if UniFi allows it. Save the dashboard URL and password during setup.

[Suggest another app](https://github.com/jcastro/unifi-app-store/issues/new?title=App+suggestion+%C2%B7+) · [Add an app](ADVANCED.md#add-an-app)

## Update UniFi App Store

AdGuard Home and Tailscale default to daily stable updates. The store also updates daily unless you choose manual updates or install Movistar or StopLiga.

Reopen the menu from **Debug** or SSH on your gateway.

```sh
unifistore
```

If the shortcut is unavailable, run `/data/ucg-fiber/current/open`.

- **Update now** — Choose **Updates → Manager updates → Check for stable updates → Update**.
- **With Movistar or StopLiga installed** — Run the [Quick start command](#quick-start) again and choose **Updates → Update and keep selected apps and data**.
- **Enable daily updates on an older installation** — Choose **Updates → Manager updates → Automatically install stable updates every 24 hours → Enable**.

Your apps and settings stay in place. Services may restart briefly. [See the update menu](https://github.com/jcastro/unifi-app-store/blob/main/docs/maintenance.md#update-the-manager).

[Visual guide](https://github.com/jcastro/unifi-app-store/blob/main/docs/README.md) · [Recovery](https://github.com/jcastro/unifi-app-store/blob/main/docs/recovery.md) · [Test results](TESTING.md#gateway-results) · [Report a result](https://github.com/jcastro/unifi-app-store/issues/new?template=gateway-test.yml) · [Changelog](https://github.com/jcastro/unifi-app-store/blob/main/CHANGELOG.md)

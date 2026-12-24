# Visual guide

| I want to… | Start here |
| --- | --- |
| Install my first app | [Open Debug and run the installer](installation.md) |
| Block ads | [Set up AdGuard Home](installation.md#adguard-home) · [Test DNS](installation.md#check-dns-before-changing-dhcp) |
| Connect remotely | [Set up Tailscale](tailscale.md) |
| Set up Movistar TV or phone | [Configure or remove Triple VLAN](movistar.md) · Experimental |
| Route affected IPs through my VPN | [Set up StopLiga](stopliga.md) |
| Manage apps | [Add or remove apps](maintenance.md) · [Update](maintenance.md#update-the-manager) · [Restrict dashboard access](maintenance.md#change-dashboard-access) |
| Fix a problem | [Recovery](recovery.md) · [What the installer changes](security.md) |

![App catalog with example data](screenshots/choose.png)

## Try it without a gateway

Extract the [release ZIP](https://github.com/jcastro/unifi-app-store/releases/tag/v1.7.3). In that folder, run this with Python 3.9 or later installed.

```sh
sh setup.sh --demo-wizard
```

Choose **1** for AdGuard Home, **2** for Tailscale, **3** for Movistar Triple VLAN or **4** for StopLiga. The preview uses sample data and stops before installation.

<details>
<summary>More previews</summary>

| Preview | Command |
| --- | --- |
| Add Tailscale after AdGuard | `sh setup.sh --demo-menu adguard` |
| Add AdGuard after Tailscale | `sh setup.sh --demo-menu tailscale` |
| Manage AdGuard Home and Tailscale | `sh setup.sh --demo-menu` |
| Select dashboard clients | `sh setup.sh --demo-panel` |
| Review the Movistar menu | `sh setup.sh --demo-menu movistar` |
| Review the StopLiga menu | `sh setup.sh --demo-menu stopliga` |
| Try a sample app | `sh setup.sh --demo-wizard 3` |
| Search a larger catalog | `sh setup.sh --demo 20` |

</details>

[Test your gateway](../TESTING.md#test-your-gateway) · [Share your results](https://github.com/jcastro/unifi-app-store/issues/new?template=gateway-test.yml)

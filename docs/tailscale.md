# Tailscale

## Connect the gateway

1. Choose **Tailscale**. Keep **Link my account** checked. Sharing is off by default.
2. Select **Continue → Install**. Open the private link and approve the device.
3. Return to the terminal and choose **Check connection**.

![Tailscale setup](https://raw.githubusercontent.com/jcastro/unifi-app-store/main/docs/screenshots/tailscale.png)

To sign in later, uncheck **Link my account**. Reopen [the menu](maintenance.md) and choose **Tailscale → Configure account, subnets and exit node**.

## Use your own Headscale server

Leave **Control server** on **Tailscale** for the official service. To join an existing [Headscale](https://headscale.net/stable/usage/getting-started/) network, choose **Control server → Headscale** during setup. The same choice is available under **Tailscale → Configure account, subnets and exit node** after installation.

Enter an HTTPS address such as `https://headscale.example.com` or `https://headscale.example.com:8443`. The gateway must trust the certificate. Use a server you trust and can reach without your current VPN.

- **Private link** — Open the link and follow the registration instructions from your server.
- **Pre-authentication key** — Create a one-time registration key in Headscale. Paste it at the hidden prompt after confirmation. The store does not save it.

Use a local connection to **Switch server**. The current profile disconnects during sign-in. A new profile starts with incoming connections and sharing off. Select any networks again and have your administrator [approve the routes](https://headscale.net/stable/ref/routes/). The server and device identity stay in Tailscale’s own state across restarts and store updates.

If a switch fails, check **View status and advertised routes**. The store tries to restore the previous profile. It does not remove devices from the old server or install a Headscale server on the gateway.

## Check approvals

For Headscale, ask the server administrator to check `headscale nodes list` and `headscale nodes list-routes`.

For the official service, open [Machines](https://login.tailscale.com/admin/machines) and find the gateway. Ask an administrator for device approval if needed.

If you enabled sharing, open **… → Edit route settings**, approve only the intended subnets or **Use as exit node**, then save. Choose **Check again** in the terminal.

## Optional sharing

Keep local access. Check existing VPNs and Site Magic for overlapping routes. Auto-approved routes can become available immediately.

| Option | What it allows |
| --- | --- |
| Incoming connections | Authorized devices can reach the gateway. Required for sharing. |
| Share a network | Authorized devices can reach the selected LAN. |
| Exit node | Clients can use the gateway’s internet connection and public IP. |
| Device name | Sets the name shown in Machines. |

Review the full list before choosing **Advertise**. It replaces the previous selection.

![Review shared networks](https://raw.githubusercontent.com/jcastro/unifi-app-store/main/docs/screenshots/review-tailscale.png)

Test from another device on mobile data. Check LAN access and [Site Manager](https://unifi.ui.com/). For internet access, select the gateway in the client’s [Exit Node menu](https://tailscale.com/docs/features/exit-nodes). Test IPv4 and IPv6 separately.

**Pause** disconnects the node but keeps its identity. To stop sharing permanently, withdraw routes and disable incoming connections.

## Networks behind another router

During installation or under **Configure account, subnets and exit node**, select a row such as **Share 192.168.50.0/24 via 192.168.10.2**. Press **Space**, then **Tab → Continue**. Review the selection and [check approval](#check-approvals) on your control server. All new routes start unchecked.

The gateway must already have a single private IPv4 route through a trusted LAN router. The store reads existing routes without changing UniFi, DHCP or DNS. It skips default routes, guest next hops, VPN interfaces and ambiguous paths. Choose up to 16 non-overlapping private subnets in total, each /16 or smaller.

A verified UniFi service address on your LAN can coexist with subnet sharing. A next hop must be another router. Addresses owned by this gateway are never eligible.

If the route disappears or moves to a different gateway or interface, the store withdraws that advertisement. It keeps the selection and automatically advertises it again when the original path returns. A changed next hop requires deselecting the old entry, applying, then selecting the new path. Uncheck a route to forget it permanently.

If an edit fails, the store can restore verified direct networks and exit node settings while leaving unreachable routes withdrawn. If the account or settings change during recovery, check the active profile before retrying.

The watcher runs only with a routed selection. It checks routing changes and periodically rechecks the table. Updates can take a few seconds to reach clients. A route can still exist if the downstream device is offline or a firewall blocks traffic. Test a service from outside the LAN.

## Ping through the gateway

On gateways that deny unprivileged ping, a private socket can start a short-lived echo helper. Only the helper gets the raw socket capability. It checks numeric unicast addresses, runs up to four pings at once and accepts up to eight per second. It exits after five idle seconds. No network listener, firewall change or system-wide ping setting is needed.

The helper needs systemd socket activation and the gateway's `ping` command. It uses Python to reach the private socket if `socat` is missing. If ping fails, also try a service on the destination. Ordinary connections can still work.

## DNS

Manage DNS in the [Tailscale admin console](https://login.tailscale.com/admin/dns) or on your Headscale server. Local AdGuard selections apply only to local traffic. The installer leaves Tailscale DNS unchanged. Tailscale SSH and importing routes stay off.

[Upgrading an older DNS redirect](maintenance.md#upgrading-an-older-dns-redirect) · [Recovery](recovery.md)

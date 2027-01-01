# What changes on the gateway

[Installation](installation.md) · [Compatibility](../COMPATIBILITY.md) · [Recovery](recovery.md)

Review the [launcher](../install.sh) and [manager](../gateway/manage) before running them. Use a trusted local connection. The installer needs administrative access. A backup and a working local recovery path are important.

| Component | Changes and checks |
| --- | --- |
| Gateway | Files live in `/data/ucg-fiber`. The manager installs `ucgf-*` units in `/etc/systemd/system`. The offline recovery service and timer run as root. The private AdGuard snapshot contains credential hashes and may contain private upstream URLs. An existing compatible UniFi Common installation can also receive `/data/on_boot.d/61-ucg-fiber.sh`. |
| [Movistar Triple VLAN](movistar.md) | Install starts service VLANs, per-LAN policy routes and firewall rules. TV uses a multicast proxy. Phone requests a DHCP lease on VLAN 3. Use a spare line and keep local access. Remove configuration stops the services and removes their network settings. |
| [StopLiga](stopliga.md) | A public feed determines which destinations use the chosen VPN for the selected clients. The gateway stores a Network API key. On UXG Fiber, verify the external controller's SHA-256 certificate fingerprint before entering the key. The policy can persist in UniFi if the service stops. Keep the key valid until cleanup succeeds. |
| Accounts | The installer leaves the root password, authorized keys and SSH configuration unchanged. The generated admin account belongs to AdGuard. |
| Dashboard | The internal HTTP service uses loopback. By default HTTPS uses the management IP on detected local interfaces, including IoT and guests if UniFi permits. DNS selection does not restrict dashboard access. No WAN listener or dashboard firewall exception is added. Verify the local certificate fingerprint before signing in. |
| DNS | Managed rules redirect selected IPv4 queries addressed to the gateway. The manager leaves WAN settings, DHCP and the gateway’s own upstream DNS unchanged. Test the fallback path. |
| [NetBird](netbird.md) | Use a one-off key and a restricted group. The local TCP proxy is available to other processes on the gateway. Routing may grant access to LAN resources or Internet egress through controller policies. Review these before enabling the role. |
| Tailscale | Sharing is optional. Review tailnet permissions, existing routes and key expiry. A VPN can grant access without a WAN port forward. |
| Downloads | The launcher checks the ZIP against the published SHA-256 digest and checks the extracted files. New installations enable automatic updates every 24 hours. This allows verified stable manager releases from GitHub to run as root. The updater checks GitHub asset digests, the ZIP checksum and file hashes. Vendor binaries have separate integrity checks. [Switch to manual updates](maintenance.md#update-the-manager) to review releases first. |

Test the dashboard from both an allowed and an excluded device. Review pre-existing WAN rules, port forwards and VPN access. Disable temporary SSH access when finished. Keep the admin password, private login URLs, Tailscale and NetBird state and backups out of logs, videos and issues.

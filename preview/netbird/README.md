# NetBird for the UCG Fiber · 0.1.0-beta.1

This opt-in preview for [issue #10](https://github.com/jcastro/unifi-app-store/issues/10) runs a **temporary NetBird 0.86.1 client**. It works independently of the installed store. Other apps, automatic updates, UniFi DNS, DHCP and firewall rules are left alone.

### Try it

1. Back up UniFi. Use an ARM64 UCG Fiber with UniFi OS, systemd, Python 3.9+ and an interactive administrator console. An existing running NetBird client will stop this preview from starting. Leave it in place if you rely on it for remote access.
2. In your own NetBird dashboard, create a **one-off setup key** for an isolated test group. Check the group's policies. Do not send anyone the key.
3. Open UniFi Debug or SSH. Review [the launcher](install.sh) before running it as root. Third-party software on a gateway may affect support or warranty.

```sh
( nb=$(curl -q -fsSL --proto '=https' --proto-redir '=https' --max-time 60 https://raw.githubusercontent.com/jcastro/unifi-app-store/netbird-v0.1.0-beta.1/preview/netbird/install.sh) && bash -c "$nb" )
```

4. Choose **Client only** first. Enter your HTTPS management origin, including a nonstandard port if needed, or press Enter for NetBird Cloud. Use a certificate trusted by the gateway. Select **Start test** and paste the setup key at the hidden prompt. Keep the terminal open.
5. Check the new peer named `unifi-netbird-preview` in NetBird. Try **Refresh status**, **Pause** and **Resume**. Client mode uses a local SOCKS5 proxy on `127.0.0.1:11080`. It does not import routes into the gateway. From another gateway shell you can test a permitted HTTP service with `curl --socks5-hostname 127.0.0.1:11080 http://PEER_IP:PORT/`. Replace the placeholders with a private test target.
6. Select **Stop and remove** and delete the test peer in NetBird. The sandbox expires after 60 minutes. A new run needs a fresh key. Nothing is enabled at boot.

### Routing peer

Use a separate run. This mode **can grant access through your gateway**. Only try it with an isolated group and a test destination. Assign the peer, resource and access policy in the [NetBird dashboard](https://docs.netbird.io/manage/networks/how-routing-peers-work). An [exit node](https://docs.netbird.io/manage/exit-nodes) also needs a policy. Check from a second authorized peer. Remove the test policies, routes and peer afterwards. Do not rely on this preview for unattended routing.

### Scope and cleanup

- The launcher verifies the package and runs it in a temporary systemd unit. The client runs without Linux capabilities. It uses UDP 51831 and reserves the alternate DNS endpoint on loopback port 15053. It does not take port 53. NetBird DNS, client route import, SSH, VNC, remote jobs and direct access to gateway services are disabled.
- A disconnected terminal may leave the unit running until its timeout. To end only this test early, run `systemctl stop uas-netbird-preview.service` in a second administrator terminal. A missing unit means the test is no longer running.
- This build uses a setup key. Browser sign-in, persistent installation, firmware recovery and unattended updates are outside this test. Only use the project’s stable installer for normal installations.
- Please report the gateway model, UniFi OS and Network versions, client or routing mode, and which step worked or failed. Leave out keys, tokens, private URLs, addresses, screenshots of credentials and raw logs.

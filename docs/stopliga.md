# StopLiga

An independent gateway implementation of [Jonatan Castro's StopLiga](https://github.com/jcastro/stopliga). It sends only affected IPs through a VPN client you already have in UniFi. You can install it on its own. It uses Python on the gateway and needs no container.

## Set up

1. Connect a VPN client in UniFi Network. Create a dedicated local API key in Network settings under **Integrations**. It needs permission to read the site, networks and device inventory and manage policy routes.
2. Open [the installer](installation.md) or run `unifistore` on an updated gateway. Select **StopLiga**. On a UXG Fiber, [verify the controller](#external-controller-on-uxg-fiber) first. Paste the key at the hidden prompt. Choose the VPN if you have several.
3. Keep **All clients · all providers** or choose devices and an ISP. Review the current destination count and choose **Install**.

Open the policy table in UniFi Network and look for **StopLiga**. A new route appears on the first matching block. The app creates it disabled, checks its ID, clients, VPN and destinations, then enables it. When blocks end, the route stays visible but disabled. The kill switch is off, so normal routing can resume if the VPN disconnects.

## External controller on UXG Fiber

This mode is experimental. Run the installer on the **gateway**. AdGuard Home and Tailscale work independently of the controller setup.

1. Enter the private UniFi OS Server URL you use in your browser, including its HTTPS port. For example, `https://192.168.10.2:11443`. A hostname must resolve only to private IPv4 or IPv6 ULA addresses reachable from the gateway. Do not use the Site Manager URL.
2. Compare the entire SHA-256 fingerprint with the server certificate in a trusted browser session. Choose **Trust** only if it matches. Then enter the Network API key.
3. If the key can access multiple sites, choose the site that adopted this gateway. StopLiga checks the site ID and online gateway MAC before changing policies.

Use the base URL for UniFi OS Server. For a direct Network endpoint with compatible API key support, append `/api` to the URL. A legacy server offering only a username and password is unsupported. The store never tries another server or login method automatically.

If the certificate changes, verify the replacement in **Reconnect API key**. To move to another server, port or site, choose **Remove configuration** while the original controller is still available, then set up again.

## Moving from another installation

Stop the old synchronizer and disable its policy in UniFi first. Check the policy ID before you choose **Reuse this policy**. This option is for a plain IP policy with the same name. The store saves the original disabled settings and restores them on removal. Do not run both synchronizers together. Duplicate, renamed or manually modified policies need review. The app does not take control of a route by name alone.

If UniFi loses the response during creation, the store will not try to create a second policy. Check the policy table. If you can confirm that a disabled route was created by this attempt, remove that route in UniFi. Choose **Remove configuration** to clear the pending operation and set up again. If a previously managed route was edited, restore the reviewed settings first.

## Manage

- **View policy and status** shows the last check and policy ID. **Sync now** checks immediately.
- On a local console with no route, StopLiga checks the policy table every 20 minutes. If Network explicitly rejects its old route API, idle checks can skip that extra request for up to a day. An external controller gets a fresh check each cycle. Policy changes always require a fresh read.
- If an automatic check coincides with a store update, StopLiga retries for up to 45 seconds. If the update is still pending, it leaves the policy alone until the next check. Use **Repair** if the update was interrupted.
- **Change VPN, devices or ISP** reuses the saved key. **Reconnect API key** lets you replace it.
- **Remove configuration** restores an imported policy or deletes the one created by this installation, and removes local credentials. Deleting the app performs the same cleanup. Keep the key valid until cleanup succeeds, then revoke it in UniFi.
- StopLiga updates with the store. [Automatic updates](maintenance.md#update-the-manager) cover installed stable apps. Switching them off leaves the five-minute policy checks running.

## Behavior and limits

Every five minutes the app reads [Hayahora](https://hayahora.futbol/estado/data.json) over HTTPS. It uses the newest report per IP and provider from the last 24 hours. The ISP selection narrows the destinations. Duplicate reports reuse the same rule. Conflicting reports with the same latest timestamp invalidate the feed until newer data resolves the conflict.

| What you see | What to do |
|---|---|
| **Routing off** | The feed is invalid, more than 20 minutes old or the VPN cannot be verified. Check the VPN and try **Sync now**. |
| **Routing unconfirmed** | Check **Network → Policy Table** directly. The old rule may still be active. For a rejected key, choose **Reconnect API key**. |
| **Removal pending** | Restore controller access or review the saved rule, then retry **Remove configuration**. The app will not recreate the rule during cleanup. |

Temporary feed and status files are rebuilt automatically. If the saved policy identity or original settings are damaged, the app stops making changes. Review the rule in UniFi before restoring a backup. If the controller is unreachable or the service stops, the last policy can remain active.

The key is stored on the gateway in a root-only file, separate from the installer. On a Cloud Gateway the first request trusts the local console certificate over HTTPS on 127.0.0.1. On a UXG Fiber the first connection reads only the server certificate. Later requests check the saved fingerprint before sending the key. The v2 and legacy traffic route endpoints are internal UniFi interfaces. Firmware changes may require an update.

## Gateway validation

UniFi OS Server 6.0.27 started on ARM64 in an isolated lab and served its setup page on HTTPS port 11443. The authenticated tests used a simulated HTTPS API with multiple sites, VPN clients and policy routes. A live test with a physical UXG Fiber is still pending.

Tested on a Cloud Gateway Fiber running UniFi OS 6.0.19 and Network 11.1.65. A simulated block for one public IPv4 address sent traffic from one device through a real VPN. A second destination kept its usual internet connection. Disabling the policy restored the original route. A live mass blocking event remains untested.

Run `sh setup.sh --demo-wizard` and choose **StopLiga** to see the wizard offline. The demo uses sample values and requires no key.

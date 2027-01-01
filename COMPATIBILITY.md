# Gateway compatibility · 1.8.26

The installer checks each gateway’s capabilities before making changes.

| Gateway | UniFi OS | Network | Hardware tests |
| --- | --- | --- | --- |
| UCG Fiber | 6.1.13, 6.1.14 | 11.1.69 | AdGuard Home, Tailscale and StopLiga recovered after the OS upgrade. Client DNS and dashboard checks passed. |
| UCG Fiber | 6.1.13 | 11.1.65 | Store 1.8.16 update with AdGuard Home, Tailscale and StopLiga running. Settings and DNS checks passed. |
| UCG Fiber | 6.1.12 | 11.1.65 | Automatic recovery of the store, AdGuard Home, Tailscale and StopLiga after an upgrade from 6.0.19 |
| UCG Fiber | 6.0.19 | 11.1.61 | AdGuard Home and Tailscale running after reboot |
| UCG Fiber | 6.0.19 | 11.1.65 | AdGuard Home and Tailscale stayed running during a Network update from 11.1.61. StopLiga sync was tested separately. |
| UniFi Express 7 (UX7) | 5.2.17, 5.2.18 | 10.6.111 | AdGuard Home and Tailscale passed isolated tests, separately and together. Tailscale remained signed out. |

**Experimental** · On [UXG Fiber](https://techspecs.ui.com/unifi/cloud-gateways/uxg-fiber) the store checks the gateway firmware and uses an external Network controller. A community member reported using AdGuard Home and Tailscale on this 2 GB model. The new [StopLiga integration](docs/stopliga.md#external-controller-on-uxg-fiber) has been tested with a simulated controller. Confirmation on an adopted UXG Fiber is pending. Other gateways without local Network are outside this test.

[Movistar Triple VLAN](docs/movistar.md) is experimental. The lab tests used virtual interfaces on ARM64 Linux. The table above does not certify TV or phone service on a Movistar line.

[StopLiga](docs/stopliga.md) requires an existing UniFi VPN client and a local Network API key. The integration uses internal policy endpoints that may change with Network updates.

The installer displays the following results.

- **Verified** identifies the reference UCG Fiber on UniFi OS 6.0.19 and Network 11.1.61. The selected app still needs to pass its own checks.
- **Compatible** means the gateway passed initial checks on another model or software combination. See the table above for the tests completed on that hardware.
- **Unsupported** means an essential check failed. Resolve the reported issue before continuing.

| Check | Requirement |
| --- | --- |
| Software | Identifiable UniFi OS and locally installed Network, or recognized ARM64 UXG Fiber firmware with external Network. Unknown formats and conflicting packages stop setup. |
| Console | Administrative Debug or local SSH, Linux with Bash, systemd 243+ (247+ for optional local apps), Python 3.9+, curl and standard UniFi utilities. |
| Architecture | Little-endian ARM64, ARMv7 or x86-64. The installer checks binary headers and hashes. |
| Storage | Writable, executable `/data` with at least 240 MiB free after staging. Leave additional space for downloads, app data, lists and recovery. |
| Memory | At least 360 MiB available for setup. An isolated test alongside installed services requires 440 MiB free. Each optional local service adds 64 MiB to setup requirements. |
| Services | Free ports, no conflicting units or overrides. Tailscale requires no competing daemon on the same gateway. |
| Dashboard | A private management IPv4 address, an active LAN or recognized custom zone, OpenSSL and systemd sockets. Up to 64 sources on 16 interfaces. The primary address must be outside the guest zone. Other eligible LANs, including guests, can connect where UniFi allows it. |
| Filtered DNS | Recognized UniFi zone chains, iptables and 1–16 distinct local IPv4 interfaces. Sources must belong to the selected network and be between /16 and /32. |

AdGuard sizes its memory limit automatically. Open **Status and diagnostics → Details** to see the running limit and any memory warnings. Tailscale and the dashboard keep their own limits of 192 and 52 MiB.

### How AdGuard uses memory

- Setup checks total and available RAM, the parent service limit and the size of enabled blocklists, allowlists and custom rules. Undownloaded lists get a provisional estimate. Disabled lists and swap do not add to the budget.
- The existing five-minute recovery check also considers AdGuard's current memory use. It can raise the limit without restarting the service. Increments normally start at 32 MiB. A final 16 MiB step requires a verified live limit, low memory pressure and enough RAM for the entire estimate. Smaller limits wait until AdGuard is stopped and the manager sets up its unit again. The Go memory target takes effect at the next start. A limit does not reserve RAM.
- On gateways where a systemd reload leaves the old limit active, the manager checks the running service and raises only its verified previous limit. If this fails, the saved and running limits appear separately in **Status and diagnostics → Details**. A later check retries when enough RAM is available. The first download of a large list may finish before that check.
- On supported systems the estimate leaves room for UniFi and other apps. A new install needs at least 192 MiB for AdGuard after that allowance. The ceiling is normally one fifth of total RAM, up to 1 GiB. If the controller or configuration cannot be read, setup uses the previous 230 MiB limit. Enforcement depends on the gateway's memory controller.
- List sizes are an estimate. A large import can exceed the current limit before the next check. If a warning appears, review large or overlapping lists in AdGuard. The manager never edits your list selection.

### Scheduled filter updates

- The five-minute check looks for lists due in the next 2–15 minutes. It can temporarily add 16–64 MiB for native refreshes. After 90 minutes it returns to the saved limit once usage is low and swap is negligible.
- Large sets (about 21 MiB or 918,000 lines) and sets of at least 14 MiB above the available reload budget qualify for staging. The manager downloads due lists to a private directory, checks for incomplete or unusually large changes, then restarts only AdGuard to load changed files. There can be a short period of unfiltered DNS. Keep native DNS working.
- Two failed startup checks trigger a cache rollback. Interrupted swaps are checked at recovery. **Status and diagnostics → Details** reports a rollback. The manager never edits the dashboard's list selection or schedule.
- This optimization requires enabled lists exclusively from the official AdGuard Hostlists Registry, sufficient free storage, low memory pressure, and Linux atomic directory exchange. Limits are 256 lists, 32 MiB per file, 128 MiB total. Manual updates, other sources and missed or deferred checks use the built-in AdGuard updater. Its normal schedule remains active, so a memory spike is still possible.

### When to stop

- Resolve conflicting routes, unknown zones, duplicate addresses or port conflicts before continuing. Keep local console access.
- IPv4 fallback works without the `conntrack` tool. If it is missing or fails, a client that reuses a UDP port may keep the previous DNS path until the session expires or the client reconnects.
- If filtering must never be bypassed, review the [DNS fallback](https://github.com/jcastro/unifi-app-store/blob/main/docs/recovery.md#dns-fallback) first. External and encrypted resolvers can bypass filtering.

### AdGuard IPv6

- Setup adds IPv6 on selected, full IPv4 LANs with a verified UniFi firewall path, native UDP and TCP DNS, legacy ip6tables and IPv6 conntrack support. Select a whole LAN to cover both protocols.
- Each eligible bridge uses one unambiguous router address on a /64. A local ULA takes priority over a global address. Link-local addresses, guest policies, partial IPv4 selections and IPv6-only networks are outside this scope. Check which address clients actually use.
- The dashboard keeps its existing IPv4 access policy. [Test IPv6 from a client](docs/installation.md#ipv6-dns).
- After changing firmware, verify [offline recovery](docs/recovery.md) and test DNS from a client. Keep a working native DNS path.

[Quick start](README.md#quick-start) · [Automated checks](TESTING.md)

## NetBird for UCG Fiber · 0.1.0-beta.1

This is a **temporary, opt-in test** for [issue #10](https://github.com/jcastro/unifi-app-store/issues/10). It runs independently of the store for up to 60 minutes. It does not update the store, install a boot service or replace an existing NetBird client. Tested in an isolated Linux ARM64 lab. Physical UCG Fiber feedback is welcome.

### Try it

Back up UniFi and read the [test guide](https://github.com/jcastro/unifi-app-store/blob/netbird-v0.1.0-beta.1/preview/netbird/README.md) and [launcher](https://github.com/jcastro/unifi-app-store/blob/netbird-v0.1.0-beta.1/preview/netbird/install.sh). Use an interactive administrator console on your UCG Fiber. If you already rely on NetBird for access, leave it running and skip this test.

```sh
( nb=$(curl -q -fsSL --proto '=https' --proto-redir '=https' --max-time 60 https://raw.githubusercontent.com/jcastro/unifi-app-store/netbird-v0.1.0-beta.1/preview/netbird/install.sh) && bash -c "$nb" )
```

1. Choose **Client only** and enter your HTTPS management URL or press Enter for NetBird Cloud.
2. Select **Start test** and paste a one-off setup key for an isolated test group at the hidden prompt. Keep the terminal open.
3. Check connectivity, pause and resume. Select **Stop and remove** and delete the test peer in NetBird.

### What changed

- Includes the upstream [NetBird 0.86.1](https://github.com/netbirdio/netbird/releases/tag/v0.86.1) ARM64 client. The launcher checks the ZIP before starting a restricted, temporary service.
- Keeps port 53 with UniFi. Disables NetBird DNS, client route import, inbound SSH, VNC and remote jobs.
- Offers a separate **Routing peer** test. It can expose resources through your gateway. Use only isolated destinations and explicit policies, then remove them in NetBird.

Please report results in [#10](https://github.com/jcastro/unifi-app-store/issues/10) without keys, private addresses or raw logs.

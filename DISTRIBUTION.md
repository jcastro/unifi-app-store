# Release checklist

The [quick start](README.md#quick-start) points to a specific GitHub tag. Anyone can download the installer without a GitHub account.

## Verify the download

Download both assets from the [release](https://github.com/jcastro/unifi-app-store/releases/tag/v1.8.21) into the same folder. On macOS run

```sh
shasum -a 256 -c UniFi-App-Store-1.8.21.zip.sha256
```

On Linux use `sha256sum -c UniFi-App-Store-1.8.21.zip.sha256`. Compare the digest with the release notes before extracting. A checksum detects damaged files. Trust in the source still depends on GitHub and the publisher.

## Publish from a clean checkout

1. Update the version in the manager, launcher, command generator and guides. Add a dated English entry to the [changelog](https://github.com/jcastro/unifi-app-store/blob/main/CHANGELOG.md).
2. Commit the changes and run `bash ci/check-mac.sh` on your Mac. It prints the exact commit it tests. Complete the [package checks](TESTING.md#local-checks) and test an upgrade with that exact ZIP on a physical gateway. Verify recovery, apps, client DNS and Site Manager before pushing the tested commit and its matching tag.
3. GitHub Actions runs the Linux and package checks on the tag and publishes a stable release with the ZIP, checksum and changelog notes. Gateways with automatic manager updates enabled can now install it.
4. Check the publishing job and the [public download](https://github.com/jcastro/unifi-app-store/releases/latest). Rerunning the job verifies the existing release without replacing it.

Keep temporary signed URLs from `command.py` or `Copy-Command.command` private.

## Test a separate installer

Run `python3 -IB tools/build_package.py --beta 1` for a standalone wizard and checksum in `dist-beta/`. The number identifies the iteration. The ZIP contains its own wizard, catalog and setup code. Test it in the restricted preview on a supported gateway. Only sample configuration runs in this session. Live services and migrations need separate validation.

Reserve `store-vX.Y.Z-beta.N` for a GitHub pre-release with both assets. The old `netbird-vX.Y.Z-beta.N` previews have been retired. Never retag a preview as stable. The stable updater requires a numeric `vX.Y.Z` release with a stable ZIP and rejects drafts and pre-releases.

## ZeroTier beta

Build from a clean checkout with `python3 -IB tools/build_zerotier_beta.py`. The two files in `dist-beta/` are separate from the store ZIP. The archive contains only the reviewed Python adapter. The vendor binaries, keys and settings are excluded.

The store pins each reviewed archive in `gateway/updates.py`. Run `python3 -IB ci/zerotier_beta.py` to verify the version, inventory and digest. Keep existing pins for installed betas. Assign a new iteration to any changed archive.

After the required private and physical checks, use a GitHub **pre-release** with the matching `zerotier-v0.1.0-beta.3` tag and both assets. Keep **Set as latest release** off. Never use a stable installer tag for the adapter. Verify the published files against the tested archive.

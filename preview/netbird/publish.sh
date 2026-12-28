#!/bin/bash
# Called only by the tag-specific NetBird workflow.
set -euo pipefail
tag=netbird-v0.1.0-beta.1
name=UniFi-NetBird-0.1.0-beta.1.zip
repo=jcastro/unifi-app-store
[[ ${GITHUB_ACTIONS:-} == true && ${GITHUB_EVENT_NAME:-} == push ]] || exit 1
[[ ${GITHUB_REPOSITORY:-} == "$repo" && ${GITHUB_REF:-} == "refs/tags/$tag" ]] || exit 1
[[ $(git rev-parse HEAD) == "$GITHUB_SHA" ]] || exit 1
[[ $(gh api "repos/$repo/commits/$tag" --jq .sha) == "$GITHUB_SHA" ]] || exit 1
pin=$(sed -n 's/^sha=//p' preview/netbird/install.sh)
[[ $pin =~ ^[0-9a-f]{64}$ ]] || exit 1
printf '%s  %s\n' "$pin" "dist/$name" | sha256sum --quiet -c -
latest=$(gh api "repos/$repo/releases/latest" --jq .tag_name)
[[ $latest =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1

if ! gh release view "$tag" -R "$repo" --json id >/dev/null 2>&1; then
    gh release create "$tag" -R "$repo" --verify-tag --prerelease --latest=false \
        --title "NetBird for UCG Fiber · 0.1.0-beta.1" \
        --notes-file preview/netbird/CHANGELOG.md "dist/$name" "dist/$name.sha256"
fi
gh api "repos/$repo/releases/tags/$tag" | jq -e --arg tag "$tag" \
    '.tag_name == $tag and .prerelease == true and .draft == false and (.assets | length) == 2'
dest=$(mktemp -d "$RUNNER_TEMP/netbird-public.XXXXXXXX")
gh release download "$tag" -R "$repo" --dir "$dest"
cmp "dist/$name" "$dest/$name"
cmp "dist/$name.sha256" "$dest/$name.sha256"
[[ $(gh api "repos/$repo/releases/latest" --jq .tag_name) == "$latest" ]] || exit 1

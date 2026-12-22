# Publish @ephmoney/stealth-receive

Publishing is a manual step done by Sirius on the Mac mini. Nothing else publishes: CI, the release-check workflow and `scripts/release-reproducible.sh` never run `npm publish`. The version to publish is the one in `package.json`; this note names no fixed version.

Before packing, find every doc that calls something unpublished, because publishing the new version can make it false:

```bash
git grep -niE "not (yet )?published|unpublished|not on npm" -- '*.md' ':!PUBLISH_ON_MAC.md'
```

Each hit must still be true once the version is on npm; fix the ones that are not in the release commit. On `main` on 18 December 2026 it finds:

- `CHANGELOG.md`: the `## 0.6.0 (not yet published)` heading (give it the publish date) and, inside the 0.6.0 notes, "GitHub `main` 0.6.0 (not published to npm)";
- `CHANGELOG.md`: the `## 0.5.2 (not yet published; tag v0.5.2)` heading, stale since 0.5.2 was published on 15 December 2026 (draft PR 24 fixes it);
- `docs/ANON-RPC-CREDITS.md`: the status line says "not published to npm", which turns false with the first version whose `package.json` exports `./experimental` (0.6.0 does).

```bash
VERSION=$(node -p "require('./package.json').version")
npm whoami                                          # expect: ephemeral_sirius
npm view @ephmoney/stealth-receive versions --json  # $VERSION must not be listed yet
npm pack                                            # writes ephmoney-stealth-receive-$VERSION.tgz
npm publish "./ephmoney-stealth-receive-$VERSION.tgz" --access public
npm view @ephmoney/stealth-receive version          # expect: $VERSION
```

To publish a tarball built from an exact commit instead, run `scripts/release-reproducible.sh` (see [docs/REPRODUCIBLE-RELEASE.md](docs/REPRODUCIBLE-RELEASE.md)) and publish the tarball from `release-artifacts/<short hash>/` after `sha256sum -c SHA256SUMS`.

After publishing, add the version, the publish time, the sha256 of the tarball the registry serves and the source commit to [RELEASES.md](RELEASES.md).

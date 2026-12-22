# Releases

Every version of this package published on npm, with the sha256 of the tarball that the npm registry serves. Use it to check that a download is the file npm published.

| Version | Published (UTC) | npm tarball sha256 | Git tag | Source commit |
| --- | --- | --- | --- | --- |
| 0.5.2 | 2026-12-15 16:50 | `bfae1419ba7b6d6ddba395b11be166151ca0e5b2f5644b8cc94e26937b94e941` | v0.5.2 | `f8788b6` |
| 0.5.1 | 2026-12-11 18:25 | `57ffd1b22b58e82edaf6b73c7319c361d2e195f62fa9386711c83dde02116c30` | none | `2fd76e0` |
| 0.5.0 | 2026-12-09 13:20 | `0a8eba3eaedf21aaabd53f193c1f4fe8bed7e95e9476bfedc68efecdb3b494be` | v0.5.0 | `f1f0cf3` |
| 0.4.0 | 2026-12-08 18:20 | `098d7d17d1d5cfb1abad9162f537146c7ee11e52e94604b6afd3779a2ace1607` | v0.4.0 (1) | `7f8ab90` |
| 0.3.0 | 2026-12-07 15:40 | `3595c4ff566e96a13100d560479f27071b8174f2412f67ca6a97a56c33cad6b1` | v0.3.0 | `e77364f` (2) |
| 0.2.0 | 2026-12-04 16:51 | `3a2e01d5dc7c8dc4c732709071ce0dcfa5cf720acfa013e4c27f3b91589aadc8` | none | `dd3926c` (2) |
| 0.1.0 | 2026-12-01 15:03 | `92c9e16e551c47e53ca2e15af730329666a42bf6c70471cbd9c6a2646935bb78` | none | `66fa9c6` (2) |
| 0.0.0-stage | 2026-12-01 15:01 | `c4ebf19f5b52cfc2e22bd5fa1b8de0c1dadf7569409051695d7fbfd8e53c2389` | none | none (3) |

0.0.0-stage is the placeholder published when the package name was reserved. It contains only a README and package.json.

Source commit is the npm `gitHead` of that version where npm records one (0.4.0 and later).
1. The `v0.4.0` tag points at `19412d3`, one commit after the npm `gitHead` `7f8ab90`. That commit only changes CITATION.cff, README.md and SECURITY.md; `dist/` built at either commit is the same as the published one.
2. No `gitHead` on npm. Building this commit gives a `dist/` that is byte for byte the published one, and the other published files (package.json, README.md, LICENSE, and CHANGELOG.md where the package has one) are identical (checked on 18 Dec 2026). For 0.1.0 the commit is the baseline import, made after the version was published.
3. 0.0.0-stage is the name reservation and has no source in this repository.

## How the hashes were made

On 17 Dec 2026 each tarball was downloaded from `https://registry.npmjs.org/` (the `dist.tarball` URL of that version) and hashed with `sha256sum`. The sha1 of every download matched the `dist.shasum` the registry reports for that version.

To check a version yourself:

```
npm pack @ephmoney/stealth-receive@0.5.2
sha256sum ephmoney-stealth-receive-0.5.2.tgz
```

The result must equal the row above. Note that `npm pack` of a local checkout rebuilds the tarball, and a rebuilt tarball can differ byte for byte from the published one even when the contents are the same. Compare the published file, as above. For a build from an exact commit, see [docs/REPRODUCIBLE-RELEASE.md](docs/REPRODUCIBLE-RELEASE.md).

## IPFS

No IPFS CID is recorded for any release of this package, so none is listed here. If a release is pinned later, its CID goes in this file next to the tarball hash.

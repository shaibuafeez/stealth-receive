# TASKS.md: stealth-receive

Prioritized queue for the scheduled Claude Code runs. Rules: see "Task queue" in `CLAUDE.md`.
Status values: `open`, `in progress (PR #n)`, `done`, `blocked`. Highest priority first.

Required checks for every task: `npm run typecheck && npm run test:offline && npm run build`.

## T1: Negative test vectors for malformed ephemeral public keys in scan (issue #7)

- Status: open
- Why: open issue #7. Checked locally on main (13 Dec 2026): `scanAnnouncement` throws a `bad point` error for every malformed ephemeral key (empty, truncated, 32 or 34 bytes, prefix `0x05`, x >= field prime, off curve, all zero, 65-byte uncompressed), while `scanAnnouncements` catches it and skips the log. A wallet calling `scanAnnouncement` directly on a hostile Announcement crashes its scan loop.
- Do: make `scanAnnouncement` return `{ match: false, reason }` (for example `reason: "malformed ephemeral key"`) instead of throwing for a malformed `ephemeralPublicKey`. Keep the behaviour of `scanAnnouncements` (skip the log). If the withdraw path derives a key from a malformed ephemeral key, it must throw a typed error and never return a key. Add `test/negative-ephemeral-keys.test.ts` and a JSON fixture under `test/fixtures/` with the cases listed in issue #7, including a valid key with a flipped view tag.
- Acceptance criteria:
  - `scanAnnouncement` returns a clean miss and does not throw for each malformed case in the fixture.
  - `scanAnnouncements` still skips those logs and still finds valid payments.
  - Valid inputs return exactly the same results as before.
  - `npm run typecheck && npm run test:offline && npm run build` pass.
  - PR description says "Closes #7" only if every case in the issue is covered.
- Files likely touched: `src/scan.ts`, `test/negative-ephemeral-keys.test.ts`, `test/fixtures/negative-ephemeral-keys.json`, `CHANGELOG.md`.

## T2: Fix the local path in the README "Develop locally" section

- Status: in progress (PR #32)
- Why: README.md "Develop locally" starts with `cd /workspace/ephemeral-stealth-sdk`, a path on one machine. An outside contributor cannot run it.
- Do: replace it with `git clone https://github.com/siriusthemaster/stealth-receive && cd stealth-receive` (or just `npm ci` inside the clone). Keep the rest of the block.
- Acceptance criteria:
  - No `/workspace` path remains in README.md.
  - The commands run as written in a fresh clone.
  - Required checks pass.
- Files likely touched: `README.md`.

## T3: Malformed ephemeralPubKey and metadata in the scheme 3 scanners

- Status: in progress (PR #33)
- Why: the conformance suite requires that scheme 3 `scan` returns a skip and never throws on malformed input (cases S01, S02). The scheme 1 path is covered by T1; the scheme 3 batch scanners (`scanPqLogs`, `scanHybridLogs` in `src/pq/`) should get the same explicit negative fixture so a regression is caught.
- Do: first check the current behaviour. Add `test/pq/negative-ephemeral-scheme3.test.ts` with malformed `ephemeralPubKey` values (wrong length, invalid `epk` point, truncated ML-KEM ciphertext, odd-length hex, empty metadata) fed through the batch scanners as logs. If any input throws out of a batch scan, fix it so the log is skipped.
- Acceptance criteria:
  - Every malformed case is skipped without throwing, and valid scheme 3 payments are still found.
  - `test/conformance` still passes when erc8441-ts is available.
  - Required checks pass.
- Files likely touched: `test/pq/negative-ephemeral-scheme3.test.ts`, `src/pq/scanner.ts` or related scanner files only if a throw is found.

## T4: CHANGELOG entry for changes merged after 0.5.1

- Status: in progress (PR #34)
- Why: `CHANGELOG.md` has an empty "Unreleased" section, while later merges changed docs (SOUNDNESS.md in PR #6, the Measured gas table in PR #9) and CI (PR #8). Readers cannot see what changed since 0.5.1.
- Do: list the user-visible changes since 0.5.1 under "Unreleased", from `git log` since the 0.5.1 commit. Do not bump the version.
- Acceptance criteria:
  - Every commit after 0.5.1 that changes docs or behaviour is represented, with its PR number where there is one.
  - Required checks pass.
- Files likely touched: `CHANGELOG.md`.

## T5: Update PUBLISH_ON_MAC.md to the current package version

- Status: in progress (PR #35)
- Why: `PUBLISH_ON_MAC.md` is titled "Publish @ephmoney/stealth-receive 0.2.0" and expects `npm view` to return 0.2.0, while `package.json` is 0.5.1 and npm already serves 0.5.1. Following it literally would be confusing.
- Do: rewrite the note so it names no fixed old version: pack with `npm pack`, publish the tarball of the version in `package.json`, and check `npm view @ephmoney/stealth-receive version` equals that version. Do not publish anything.
- Acceptance criteria:
  - The note matches `package.json` and does not mention 0.2.0 as the version to publish.
  - Nothing is published.
  - Required checks pass.
- Files likely touched: `PUBLISH_ON_MAC.md`.

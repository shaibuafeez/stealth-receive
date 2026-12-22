import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

test('verify-pins script passes all offline checks', () => {
  const out = execFileSync(process.execPath, ['scripts/verify-pins.mjs'], {
    cwd: root,
    encoding: 'utf8',
  });
  assert.match(out, /verify-pins: OK/);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';

test('first-run CLI proves real local blocking from a different working directory', () => {
  const cli = fileURLToPath(new URL('../cli.mjs',import.meta.url));
  const result = spawnSync(process.execPath,[cli,'demo'],{cwd:tmpdir(),encoding:'utf8',timeout:20000});
  assert.equal(result.status,0,result.stderr);
  assert.match(result.stdout,/forbidden simulated write blocked; state unchanged/);
  assert.match(result.stdout,/exact sandbox write allowed; readback confirmed; metadata-only activity/);
  assert.match(result.stdout,/No account, cloud permit, real target, or production change/);
});
test('demo accepts no external target or arguments', () => {
  const cli = fileURLToPath(new URL('../cli.mjs',import.meta.url));
  const result = spawnSync(process.execPath,[cli,'demo','unexpected'],{encoding:'utf8',timeout:5000});
  assert.equal(result.status,2);
  assert.doesNotMatch(result.stdout,/PASS/);
});

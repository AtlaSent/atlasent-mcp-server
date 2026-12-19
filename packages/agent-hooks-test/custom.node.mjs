import { test } from 'node:test';
import assert from 'node:assert/strict';
import { matchCustom, CUSTOM_DEADLINE_MS } from '../agent-hooks/custom.mjs';
import { customFailure } from '../agent-hooks/hook.mjs';

const FAULTS = new URL('./custom-worker-faults.mjs', import.meta.url);
const rule = (id, pattern) => ({ id, effect: 'ask', description: id, tool: false, regex: new RegExp(pattern), source: 'the repository config (/repo/.atlasent/hooks.json)' });

test('custom patterns: matched on the worker, one result per rule in order', async () => {
  const r = await matchCustom('psql postgres://prod-db/app', [rule('a', 'psql .*prod'), rule('b', '^terraform'), rule('c', 'prod-db')]);
  assert.deepEqual(r, { matched: [true, false, true] });
});

test('custom patterns: with no rule to match, no worker is started', async () => {
  // A worker that fails would turn this into a refusal if it were started.
  assert.deepEqual(await matchCustom('anything', [], { workerUrl: FAULTS }), { matched: [] });
});

test('custom patterns: one that does not finish in time is stopped, and names itself', async () => {
  const start = Date.now();
  const rules = [rule('team.ok', 'psql'), rule('team.slow', '^(a|a)*$')];
  const r = await matchCustom('a'.repeat(40) + '!', rules);
  const took = Date.now() - start;
  assert.deepEqual(r, { failed: { why: 'timeout', index: 1 } });
  assert.ok(took >= CUSTOM_DEADLINE_MS - 50 && took < CUSTOM_DEADLINE_MS + 1500, `took ${took} ms`);
  const d = customFailure(r.failed, rules);
  assert.equal(d.effect, 'deny');
  assert.match(d.reason, /"team\.slow" from the repository config \(\/repo\/\.atlasent\/hooks\.json\)/);
  assert.match(d.reason, /fail-closed/);
});

test('custom patterns: a worker that fails or answers wrongly is a refusal, never a pass', async () => {
  const rules = [rule('team.a', 'x'), rule('team.b', 'y')];
  for (const text of ['throw', 'exit', 'malformed', 'short', 'truthy']) {
    const r = await matchCustom(text, rules, { workerUrl: FAULTS });
    assert.equal(r.failed?.why, 'crash', text);
    assert.equal(customFailure(r.failed, rules).effect, 'deny', text);
  }
  const missing = await matchCustom('x', rules, { workerUrl: new URL('./no-such-worker.mjs', import.meta.url) });
  assert.equal(missing.failed?.why, 'crash');
  // A failure before any rule started names every file the rules came from.
  assert.match(customFailure({ why: 'crash', index: -1 }, rules).reason, /The custom rules from the repository config/);
});

import { Worker } from 'node:worker_threads';

// Custom rules come from config files, and a repository can ship one. A pattern can take
// time exponential in the text it is matched against (`^(a|a)*$` on a long run of `a`),
// and a regular expression cannot be interrupted on the thread running it. A hook that
// outlasts its timeout does not stop the action, so a slow pattern would switch the guard
// off. The patterns therefore run on a worker thread; if they have not all finished by
// the deadline, the worker is stopped and the action is refused. The deadline leaves the
// rest of hooks.json's 30 s for everything else the hook does.
export const CUSTOM_DEADLINE_MS = 2_000;
const WORKER = new URL('./custom-worker.mjs', import.meta.url);

// Resolves to { matched: [boolean, ...] }, one per rule in order, or to
// { failed: { why: 'timeout' | 'crash', index } }, where index is the rule being matched
// when it failed (-1 if none had started). Never rejects. No rules, no worker.
export function matchCustom(text, rules, { deadlineMs = CUSTOM_DEADLINE_MS, workerUrl = WORKER } = {}) {
  if (rules.length === 0) return Promise.resolve({ matched: [] });
  return new Promise(resolve => {
    // The worker writes the index of the rule it is about to match here, so a rule that
    // never finishes can be named.
    const progress = new Int32Array(new SharedArrayBuffer(4));
    progress[0] = -1;
    let worker = null;
    let timer = null;
    let done = false;
    const finish = result => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (worker) worker.terminate().catch(() => {});
      resolve(result);
    };
    const failed = why => finish({ failed: { why, index: Atomics.load(progress, 0) } });
    timer = setTimeout(() => failed('timeout'), deadlineMs);
    try {
      worker = new Worker(workerUrl, { workerData: { text, patterns: rules.map(r => ({ source: r.regex.source, flags: r.regex.flags })), progress } });
    } catch {
      failed('crash');
      return;
    }
    worker.on('message', m => {
      const ok = m !== null && typeof m === 'object' && Array.isArray(m.matched) && m.matched.length === rules.length
        && m.matched.every(x => typeof x === 'boolean');
      if (ok) finish({ matched: m.matched });
      else failed('crash');
    });
    worker.on('error', () => failed('crash'));
    worker.on('exit', () => failed('crash'));
  });
}

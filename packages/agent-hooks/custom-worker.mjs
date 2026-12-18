// Runs custom rule patterns for custom.mjs, off the hook's main thread, so that a pattern
// that never finishes can be stopped.
import { parentPort, workerData } from 'node:worker_threads';

const { text, patterns, progress } = workerData;
const matched = [];
for (let i = 0; i < patterns.length; i++) {
  Atomics.store(progress, 0, i);
  matched.push(new RegExp(patterns[i].source, patterns[i].flags).test(text));
}
parentPort.postMessage({ matched });

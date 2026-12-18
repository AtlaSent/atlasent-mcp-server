// A stand-in for custom-worker.mjs that fails in the way its text names, for
// custom.node.mjs. Not a test file itself.
import { parentPort, workerData } from 'node:worker_threads';

const { text, patterns } = workerData;
if (text === 'throw') throw new Error('worker failed');
if (text === 'exit') process.exit(0);
if (text === 'malformed') parentPort.postMessage({ matched: 'yes' });
if (text === 'short') parentPort.postMessage({ matched: patterns.slice(1).map(() => true) });
if (text === 'truthy') parentPort.postMessage({ matched: patterns.map(() => 1) });

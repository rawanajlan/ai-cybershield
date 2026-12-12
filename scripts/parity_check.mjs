// Checks that the browser engines (frontend/src/engine/*.js) give the same answers as Python.
// Run after `python -m ml.export_web`:   node scripts/parity_check.mjs
import { readFileSync } from 'node:fs';
import { rfProba, xgbProba } from '../frontend/src/engine/models.js';
import { analyzeLines } from '../frontend/src/engine/logEngine.js';

const root = new URL('..', import.meta.url).pathname;
const read = (p) => JSON.parse(readFileSync(root + p, 'utf8'));
const rf = read('frontend/public/models/rf.json');
const xgb = read('frontend/public/models/xgb.json');
const fx = read('tests/fixtures/model_parity.json');
const argmax = (a) => a.indexOf(Math.max(...a));
let fail = 0;

for (const [name, fn, ref] of [['RandomForest', (x) => rfProba(rf, x), fx.rf], ['XGBoost', (x) => xgbProba(xgb, x), fx.xgb]]) {
  let maxDiff = 0; let mism = 0;
  fx.X.forEach((x, i) => {
    const p = fn(x);
    p.forEach((v, c) => { maxDiff = Math.max(maxDiff, Math.abs(v - ref[i][c])); });
    if (argmax(p) !== argmax(ref[i])) mism += 1;
  });
  const ok = maxDiff < 1e-3 && mism === 0;
  if (!ok) fail += 1;
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}: ${fx.X.length} rows, max |Δp| = ${maxDiff.toExponential(2)}, class mismatches = ${mism}`);
}

const logs = read('tests/fixtures/log_parity.json');
for (const [file, ref] of Object.entries(logs)) {
  const lines = readFileSync(`${root}data/raw/loghub/${file}`, 'utf8').split('\n');
  const res = analyzeLines(lines);
  const ev = res.events.map((e) => [e.type, e.src, e.user, e.n, e.label]);
  const al = res.alerts.map((a) => [a.rule, a.src, a.ts, a.count]);
  const evBad = ev.filter((e, i) => JSON.stringify(e) !== JSON.stringify(ref.events[i])).length + Math.abs(ev.length - ref.events.length);
  const alBad = JSON.stringify(al) !== JSON.stringify(ref.alerts);
  const ok = evBad === 0 && !alBad;
  if (!ok) fail += 1;
  console.log(`${ok ? 'PASS' : 'FAIL'} log engine ${file}: ${ev.length} events (${evBad} differ), ${al.length} alerts${alBad ? ' (alerts differ)' : ''}`);
}
process.exit(fail ? 1 : 0);

// In-browser inference for the Random Forest and XGBoost models exported by ml/export_web.py.
// Comparisons use float32 (Math.fround) exactly like scikit-learn and XGBoost do internally,
// so predictions match the Python models (verified by scripts/parity_check.mjs).

export function encodeRaw(x, meta) {
  const out = new Array(meta.features.length);
  for (let i = 0; i < meta.features.length; i++) {
    const f = meta.features[i];
    const v = x[i];
    const vocab = meta.vocab[f];
    if (vocab) {
      const code = vocab[String(v)];
      out[i] = code === undefined ? -1 : code;
    } else {
      const n = Number(v);
      out[i] = Number.isFinite(n) ? n : 0;
    }
  }
  return out;
}

export function rfProba(rf, x) {
  const k = rf.n_classes;
  const out = new Array(k).fill(0);
  const xf = x.map((v) => Math.fround(v));
  for (const t of rf.trees) {
    let i = 0;
    while (t.f[i] !== -1) i = xf[t.f[i]] <= t.t[i] ? t.l[i] : t.r[i];
    const base = t.t[i] * k;
    for (let c = 0; c < k; c++) out[c] += t.v[base + c];
  }
  const n = rf.trees.length;
  return out.map((v) => v / n);
}

export function xgbProba(xgb, x) {
  const k = xgb.n_classes;
  const m = xgb.base_margin.slice();
  const xf = x.map((v) => Math.fround(v));
  const trees = xgb.trees;
  for (let ti = 0; ti < trees.length; ti++) {
    const t = trees[ti];
    let i = 0;
    while (t.f[i] !== -1) {
      const v = xf[t.f[i]];
      i = Number.isNaN(v) ? t.m[i] : v < Math.fround(t.t[i]) ? t.y[i] : t.n[i];
    }
    m[ti % k] += Math.fround(t.t[i]);
  }
  const mx = Math.max(...m);
  const e = m.map((v) => Math.exp(v - mx));
  const s = e.reduce((a, b) => a + b, 0);
  return e.map((v) => v / s);
}

const argmax = (a) => a.reduce((bi, v, i) => (v > a[bi] ? i : bi), 0);

/**
 * Classify one raw network record (array of 41 NSL-KDD feature values).
 * opts.model: 'ensemble' | 'rf' | 'xgb'; opts.sensitivity: 'standard' | 'high'
 */
export function predict(models, xRaw, opts = {}) {
  const { meta } = models;
  const x = encodeRaw(xRaw, meta);
  const rf = rfProba(models.rf, x);
  const xgb = xgbProba(models.xgb, x);
  const ens = rf.map((v, i) => (v + xgb[i]) / 2);
  const probs = opts.model === 'rf' ? rf : opts.model === 'xgb' ? xgb : ens;
  const cats = meta.categories;
  let catIdx = argmax(probs);
  let category = cats[catIdx];
  let verdict = meta.verdict_of_category[category];
  const pAttack = 1 - probs[cats.indexOf('normal')];
  let uncertain = false;
  if (opts.sensitivity === 'high' && verdict === 'benign' && pAttack >= 0.3) {
    // Flag low-confidence "normal" traffic for review instead of silently passing it.
    const attackProbs = probs.map((p, i) => (cats[i] === 'normal' ? -1 : p));
    catIdx = argmax(attackProbs);
    category = cats[catIdx];
    verdict = 'suspicious';
    uncertain = true;
  }
  const verdictConf = uncertain
    ? pAttack
    : probs.reduce((s, p, i) => s + (meta.verdict_of_category[cats[i]] === verdict ? p : 0), 0);
  return {
    rf, xgb, ens, probs, category, verdict, uncertain,
    confidence: Math.min(1, verdictConf),
    categoryConfidence: probs[catIdx],
    pAttack,
    agree: argmax(rf) === argmax(xgb),
    rfCategory: cats[argmax(rf)],
    xgbCategory: cats[argmax(xgb)],
  };
}

export async function loadModels(base, onProgress) {
  const files = ['models/meta.json', 'models/rf.json', 'models/xgb.json'];
  let done = 0;
  const [meta, rf, xgb] = await Promise.all(files.map(async (f) => {
    const r = await fetch(base + f);
    if (!r.ok) throw new Error(`Could not load ${f} (${r.status})`);
    const j = await r.json();
    done += 1;
    onProgress?.(done, files.length, f);
    return j;
  }));
  return { meta, rf, xgb };
}

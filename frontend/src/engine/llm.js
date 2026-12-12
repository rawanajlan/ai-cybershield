// LLM investigation. Providers: OpenAI (Chat Completions), Anthropic Claude (Messages API),
// or the project's FastAPI backend (which keeps the API key on the server).
// The offline analyst's findings are sent along as grounding facts.

export const DEFAULT_MODELS = { openai: 'gpt-5.4-mini', anthropic: 'claude-haiku-5-5' };
const ALLOWED_ACTIONS = ['block_ip', 'isolate_host', 'notify_admin', 'watchlist', 'lock_account', 'rate_limit', 'no_action'];

export const SYSTEM_PROMPT = `You are a senior SOC (security operations center) analyst inside the AI CyberShield SIEM.
You receive one security alert produced by machine-learning models (Random Forest + XGBoost on network
connection features) or by log-correlation rules, plus an automated pre-analysis.
Decide whether it is a real threat, explain why in plain language a junior analyst understands,
map it to MITRE ATT&CK, and recommend proportionate DEFENSIVE actions only.
Respond with ONLY a JSON object, no markdown, with exactly these keys:
{"verdict": "benign"|"suspicious"|"malicious",
 "confidence": number between 0 and 1,
 "headline": short title (max 8 words),
 "summary": 2-4 sentences,
 "reasoning": array of 2-5 short bullet strings citing the evidence,
 "mitre": array of strings like "T1110 Brute Force",
 "actions": array of {"type": one of ${ALLOWED_ACTIONS.join('|')}, "target": IP/host/user/message, "why": short reason}}`;

export function buildAlertFacts(alert, offline, meta) {
  const facts = {
    id: alert.id, source: alert.source, title: alert.title, detected_at: new Date(alert.ts).toISOString(),
    model_verdict: alert.verdict, severity: alert.severity, confidence: Number(alert.confidence?.toFixed(3)),
    source_ip: alert.src, destination: alert.dst, occurrences: alert.count,
  };
  if (alert.source === 'network' && meta) {
    facts.predicted_category = alert.category;
    facts.model_probabilities = Object.fromEntries(['rf', 'xgb', 'ens'].map((k) => [k,
      Object.fromEntries(meta.categories.map((c, i) => [c, Number(alert.probs[k][i].toFixed(3))]))]));
    facts.connection = Object.fromEntries(meta.features.map((f, i) => [f, alert.features[i]])
      .filter(([, v]) => v !== 0 && v !== '0'));
    facts.unusual_features = offline.indicators.map((i) => ({ feature: i.feature, value: i.value, normal_p95: i.p95, meaning: i.desc }));
  } else {
    Object.assign(facts, { rule: alert.rule, window_seconds: alert.window, accounts: alert.users,
      evidence_log_lines: (alert.evidenceLines || []).slice(-15) });
  }
  facts.pre_analysis = { headline: offline.headline, summary: offline.summary, mitre: offline.mitre };
  return facts;
}

function parseJson(text) {
  const t = String(text || '').replace(/^```(?:json)?/i, '').replace(/```$/, '').trim();
  const s = t.indexOf('{'); const e = t.lastIndexOf('}');
  if (s < 0 || e < 0) throw new Error('The model did not return JSON.');
  const j = JSON.parse(t.slice(s, e + 1));
  const verdict = ['benign', 'suspicious', 'malicious'].includes(j.verdict) ? j.verdict : 'suspicious';
  return {
    verdict, confidence: Math.max(0, Math.min(1, Number(j.confidence) || 0.5)),
    headline: String(j.headline || '').slice(0, 120), summary: String(j.summary || ''),
    reasoning: Array.isArray(j.reasoning) ? j.reasoning.map(String).slice(0, 6) : [],
    mitre: Array.isArray(j.mitre) ? j.mitre.map(String).slice(0, 6) : [],
    actions: (Array.isArray(j.actions) ? j.actions : [])
      .filter((a) => a && ALLOWED_ACTIONS.includes(a.type))
      .map((a) => ({ type: a.type, target: String(a.target || ''), why: String(a.why || '') })).slice(0, 6),
  };
}

async function postJson(url, headers, body, timeoutMs = 45000) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body), signal: ctl.signal });
    const text = await r.text();
    if (!r.ok) {
      let msg = text.slice(0, 300);
      try { msg = JSON.parse(text).error?.message || JSON.parse(text).detail || msg; } catch { /* keep text */ }
      throw new Error(`${r.status}: ${msg}`);
    }
    return JSON.parse(text);
  } catch (e) {
    if (e.name === 'AbortError') throw new Error('The request timed out.');
    if (e instanceof TypeError) throw new Error('Network request blocked or failed (CORS, offline, or this page cannot reach outside APIs).');
    throw e;
  } finally { clearTimeout(timer); }
}

export async function llmInvestigate(alert, offline, meta, settings) {
  const provider = settings.llmProvider;
  const facts = buildAlertFacts(alert, offline, meta);
  const user = `Investigate this alert:\n${JSON.stringify(facts, null, 1)}`;
  if (provider === 'backend') {
    const base = String(settings.backendUrl || '').replace(/\/+$/, '');
    if (!base) throw new Error('Set the backend URL in Settings first.');
    const j = await postJson(`${base}/api/investigate`, {}, { alert: facts });
    return { ...parseJson(JSON.stringify(j.result || j)), analyst: `backend · ${j.model || 'LLM'}` };
  }
  if (!settings.apiKey) throw new Error('Add an API key in Settings first.');
  if (provider === 'openai') {
    const model = settings.llmModel?.openai || DEFAULT_MODELS.openai;
    const j = await postJson('https://api.openai.com/v1/chat/completions',
      { Authorization: `Bearer ${settings.apiKey}` },
      { model, messages: [{ role: 'system', content: SYSTEM_PROMPT }, { role: 'user', content: user }], max_completion_tokens: 2500 });
    return { ...parseJson(j.choices?.[0]?.message?.content), analyst: `OpenAI · ${model}` };
  }
  if (provider === 'anthropic') {
    const model = settings.llmModel?.anthropic || DEFAULT_MODELS.anthropic;
    const j = await postJson('https://api.anthropic.com/v1/messages',
      { 'x-api-key': settings.apiKey, 'anthropic-version': '2023-06-01', 'anthropic-dangerous-direct-browser-access': 'true' },
      { model, max_tokens: 1200, system: SYSTEM_PROMPT, messages: [{ role: 'user', content: user }] });
    const text = (j.content || []).filter((b) => b.type === 'text').map((b) => b.text).join('');
    return { ...parseJson(text), analyst: `Claude · ${model}` };
  }
  throw new Error('No LLM provider selected.');
}

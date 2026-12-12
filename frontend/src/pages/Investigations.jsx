import { useMemo, useState } from 'react';
import { BrainCircuit, Bot, Sparkles, Loader2, Siren, CheckCircle2, XCircle, Search, FlaskConical, Zap, Settings } from 'lucide-react';
import { engine, severityFor } from '../engine/engine.js';
import { ACTIONS, describeNetwork, indicators, riskScore } from '../engine/analyst.js';
import { predict } from '../engine/models.js';
import { fmtDateTime, ago, titleCase } from '../engine/util.js';
import { Card, VerdictBadge, SeverityBadge, SevIcon, ProbBars, Seg, Empty, SourceChip, go } from '../components/ui.jsx';

const PROVIDER_NAME = { offline: 'Offline analyst', openai: 'OpenAI', anthropic: 'Claude', backend: 'Backend LLM' };
const BANNER = {
  malicious: ['Threat confirmed', 'var(--mal)', XCircle],
  suspicious: ['Needs review', 'var(--susp)', Siren],
  benign: ['Likely benign', 'var(--benign)', CheckCircle2],
};

function applied(a, act) {
  if (act.type === 'block_ip') return engine.isBlocked(act.target, Date.now());
  if (act.type === 'isolate_host') return engine.isolated.has(act.target);
  if (act.type === 'watchlist') return engine.watchlist.has(act.target) || engine.isBlocked(act.target, Date.now());
  if (act.type === 'lock_account') return engine.locked.has(act.target);
  if (act.type === 'rate_limit') return engine.rateLimited.has(act.target);
  if (act.type === 'notify_admin') return (a.actions || []).some((id) => engine.actions.find((x) => x.id === id)?.type === 'notify_admin');
  return true;
}

function Analysis({ a }) {
  const inv = engine.investigation(a.id);
  const [view, setView] = useState(null);
  const provider = engine.settings.llmProvider;
  const showLlm = inv.llm && view !== 'offline';
  const r = showLlm ? inv.llm : inv.offline;
  const [label, color, Icon] = BANNER[r.verdict] || BANNER.suspicious;
  const risk = r.risk ?? riskScore(r.verdict, a.severity, r.confidence);
  const pending = r.actions.filter((x) => x.type !== 'no_action' && !applied(a, x));

  return (
    <section className="ai-box">
      <div className="card-h">
        <Bot size={20} color="#B9A2FF" aria-hidden />
        <div><h2>AI analysis</h2><div className="sub">{showLlm ? inv.llm.analyst : 'Offline analyst (rule-based, no LLM)'}</div></div>
        <div className="right">
          <span className="verdict-banner" style={{ borderColor: color, background: `color-mix(in srgb, ${color} 16%, transparent)` }}><Icon size={15} color={color} aria-hidden /> {label}</span>
        </div>
      </div>
      {inv.llm && <Seg label="Analysis source" value={showLlm ? 'llm' : 'offline'} onChange={setView} options={[['llm', inv.llm.analyst.split(' · ')[0]], ['offline', 'Offline analyst']]} />}
      <div className="row"><b style={{ fontSize: 16 }}>{r.headline}</b><span className="chip">Risk {risk}/100</span><span className="chip">Confidence {Math.round(r.confidence * 100)}%</span></div>
      <div className="summary">{r.summary}</div>
      {r.reasoning?.length > 0 && <ul>{r.reasoning.map((x, i) => <li key={i}>{x}</li>)}</ul>}
      {r.mitre?.length > 0 && <div className="row">{r.mitre.map((m) => <span key={m} className="chip mitre">MITRE {m}</span>)}</div>}
      <div className="stack">
        <div className="row"><b>Recommended response</b>
          {pending.length > 1 && <button className="btn sm pri right-al" onClick={() => pending.forEach((x) => engine.execute(x.type, x.target, { alert: a, why: `Analyst: ${x.why}` }))}><Zap size={14} /> Apply all ({pending.length})</button>}
        </div>
        {r.actions.map((x, i) => {
          const done = x.type === 'no_action' || applied(a, x);
          return (
            <div key={i} className="act">
              <div style={{ flex: 1, minWidth: 0 }}>
                <div className="what">{ACTIONS[x.type]?.label} {x.type !== 'no_action' && <span className="mono" style={{ fontWeight: 500 }}>{x.target}</span>}</div>
                <div className="why">{x.why}</div>
              </div>
              {x.type !== 'no_action' && <button className={`btn sm ${done ? '' : 'pri'}`} disabled={done} onClick={() => engine.execute(x.type, x.target, { alert: a, why: `Analyst: ${x.why}` })}>{done ? 'Applied' : 'Apply'}</button>}
            </div>
          );
        })}
      </div>
      {provider === 'offline' ? (
        <div className="notice"><Sparkles size={16} /> <span>Connect OpenAI, Claude or the FastAPI backend in Settings to get an LLM investigation on top of this offline analysis. <button className="btn ghost sm" onClick={() => go('setup')}><Settings size={13} /> Settings</button></span></div>
      ) : (
        <button className="btn pri" disabled={inv.loading} onClick={() => engine.runLLM(a.id)}>
          {inv.loading ? <><Loader2 size={15} /> Asking {PROVIDER_NAME[provider]}…</> : <><Sparkles size={15} /> {inv.llm ? 'Re-run' : 'Run'} {PROVIDER_NAME[provider]} investigation</>}
        </button>
      )}
      {inv.error && <div className="notice err">LLM request failed: {inv.error} — showing the offline analysis.</div>}
    </section>
  );
}

function AlertDetail({ a }) {
  const meta = engine.meta;
  const inc = a.incidentId && engine.incidents.find((i) => i.id === a.incidentId);
  const ind = a.source === 'network' ? indicators(meta, a.features, 6) : [];
  return (
    <div className="stack" id="alert-detail">
      <Card>
        <div className="row" style={{ alignItems: 'flex-start' }}>
          <SevIcon s={a.severity} />
          <div style={{ flex: 1 }}>
            <h2 style={{ fontSize: 18 }}>{a.title}</h2>
            <div className="row small muted" style={{ marginTop: 4 }}><span className="chip">{a.id}</span><SourceChip source={a.source} /><VerdictBadge v={a.verdict} /><SeverityBadge s={a.severity} /><span>{ago(a.ts)}</span></div>
          </div>
        </div>
        <div className="row">
          {inc ? <button className="btn sm" onClick={() => go('incidents', { incidentId: inc.id })}><Siren size={14} /> Open {inc.id}</button>
            : <button className="btn sm" onClick={() => engine.createIncident(a)}><Siren size={14} /> Create incident</button>}
          <select className="input" style={{ width: 'auto' }} value={a.status} onChange={(e) => engine.setAlertStatus(a.id, e.target.value)} aria-label="Alert status">
            <option value="new">New</option><option value="investigating">Investigating</option><option value="resolved">Resolved</option><option value="false_positive">False positive</option>
          </select>
        </div>
      </Card>
      <div className="grid g2">
        <Card title="Alert details">
          <dl className="kv">
            <dt>Event</dt><dd>{a.title}</dd>
            <dt>Source IP</dt><dd className="mono">{a.src || '—'}</dd>
            <dt>Target</dt><dd>{a.dst}{a.dstIp ? <span className="mono muted"> ({a.dstIp})</span> : ''}</dd>
            <dt>Detected</dt><dd>{fmtDateTime(a.ts)}</dd>
            <dt>{a.source === 'network' ? 'Occurrences' : 'Attempts'}</dt><dd>{a.count}{a.window ? ` in ${a.window}s` : ''}</dd>
            <dt>Detection</dt><dd>{a.source === 'network' ? `ML ensemble · ${meta.category_info[a.category]?.label}` : `Correlation rule ${a.rule}`}</dd>
            <dt>Confidence</dt><dd>{Math.round(a.confidence * 100)}%</dd>
            {a.users?.length > 0 && <><dt>Accounts</dt><dd>{a.users.join(', ')}</dd></>}
            {a.truth && <><dt>Dataset label</dt><dd>{a.truth.attack} ({a.truth.category}) {a.truth.verdict === a.verdict ? <span style={{ color: 'var(--benign)' }}>✓ correct</span> : <span style={{ color: 'var(--susp)' }}>✗ model differs</span>}</dd></>}
          </dl>
        </Card>
        <Analysis a={a} key={a.id} />
      </div>
      {a.source === 'network' ? (
        <div className="grid g2">
          <Card title="Model output" sub={a.probs.agree ? 'Random Forest and XGBoost agree' : 'Models disagree — review manually'}>
            {[['Ensemble (average)', a.probs.ens], ['Random Forest', a.probs.rf], ['XGBoost', a.probs.xgb]].map(([n, p]) => (
              <div key={n} className="stack" style={{ gap: 6 }}><b className="small">{n}</b><ProbBars probs={p} cats={meta.categories} /></div>
            ))}
          </Card>
          <Card title="Why it looks unusual" sub="Features far above normal traffic (95th percentile of benign training data)">
            {ind.length ? (
              <div className="tbl-wrap"><table className="tbl"><thead><tr><th>Feature</th><th className="num">Value</th><th className="num">Normal ≤</th></tr></thead>
                <tbody>{ind.map((i) => <tr key={i.feature}><td>{i.desc}<div className="faint mono small">{i.feature}</div></td><td className="num">{+i.value.toFixed(2)}</td><td className="num">{+i.p95.toFixed(2)}</td></tr>)}</tbody></table></div>
            ) : <Empty>No single feature stands out — the models are relying on combinations of features.</Empty>}
          </Card>
        </div>
      ) : (
        <Card title="Evidence" sub={`${a.evidenceLines?.length || 0} correlated log line(s)${a.fileName ? ` from ${a.fileName}` : ''}`}>
          <pre className="raw">{(a.evidenceLines || []).join('\n') || 'No evidence lines kept.'}</pre>
        </Card>
      )}
    </div>
  );
}

function Queue() {
  const [filter, setFilter] = useState('open');
  const [q, setQ] = useState('');
  const ql = q.trim().toLowerCase();
  const list = engine.alerts.filter((a) => (filter === 'all' || (filter === 'open' && (a.status === 'new' || a.status === 'investigating'))
    || (filter === 'critical' && (a.severity === 'critical' || a.severity === 'high')) || filter === a.verdict)
    && (!ql || `${a.id} ${a.title} ${a.src} ${a.dst}`.toLowerCase().includes(ql)));
  let sel = engine.ui.alertId && engine.alertById.get(engine.ui.alertId);
  if (!sel) sel = list[0];
  const pick = (id) => { engine.ui.alertId = id; engine.emit(); if (window.innerWidth < 900) setTimeout(() => document.getElementById('alert-detail')?.scrollIntoView({ behavior: 'smooth' }), 30); };
  return (
    <div className="grid g12">
      <Card title="Alert queue" sub={`${list.length} alert(s)`} icon={BrainCircuit}>
        <Seg label="Filter" value={filter} onChange={setFilter} options={[['open', 'Open'], ['critical', 'High+'], ['malicious', 'Malicious'], ['suspicious', 'Suspicious'], ['all', 'All']]} />
        <label className="row" style={{ position: 'relative' }}>
          <Search size={16} style={{ position: 'absolute', left: 12, color: 'var(--faint)' }} aria-hidden />
          <input className="input" style={{ paddingLeft: 36 }} placeholder="Search alerts" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search alerts" />
        </label>
        <div className="list queue-list">
          {list.slice(0, 150).map((a) => (
            <button key={a.id} className={`li ${sel?.id === a.id ? 'on' : ''}`} onClick={() => pick(a.id)}>
              <SevIcon s={a.severity} />
              <div><div className="t">{a.title}</div>
                <div className="m"><span className="mono">{a.src || a.dst}</span><span>{ago(a.ts)}</span>{a.count > 1 && <span>×{a.count}</span>}{a.status !== 'new' && <span className="chip">{titleCase(a.status)}</span>}</div></div>
            </button>
          ))}
          {!list.length && <Empty>No alerts match</Empty>}
        </div>
      </Card>
      {sel ? <AlertDetail a={sel} /> : <Card><Empty>Select an alert to investigate</Empty></Card>}
    </div>
  );
}

const PLAY_FIELDS = ['duration', 'src_bytes', 'dst_bytes', 'count', 'srv_count', 'serror_rate', 'rerror_rate', 'same_srv_rate', 'diff_srv_rate',
  'dst_host_count', 'dst_host_srv_count', 'dst_host_serror_rate', 'num_failed_logins', 'logged_in', 'hot', 'root_shell', 'num_file_creations', 'wrong_fragment'];

function Playground() {
  const meta = engine.meta;
  const presets = useMemo(() => {
    const seen = new Map();
    for (const e of engine.stream) {
      const key = e.attack === 'normal' ? `normal · ${e.x[2]}` : e.attack;
      if (!seen.has(key) && (e.attack !== 'normal' || ['http', 'smtp', 'ftp_data', 'domain_u', 'private', 'telnet'].includes(e.x[2]))) seen.set(key, e);
    }
    return [...seen.entries()].sort((a, b) => a[1].category.localeCompare(b[1].category) || a[0].localeCompare(b[0]));
  }, []);
  const [preset, setPreset] = useState(presets.find(([k]) => k === 'neptune')?.[0] || presets[0][0]);
  const [x, setX] = useState(() => [...(presets.find(([k]) => k === preset) || presets[0])[1].x]);
  const choose = (k) => { setPreset(k); setX([...presets.find(([p]) => p === k)[1].x]); };
  const setF = (name, v) => { const i = meta.features.indexOf(name); const nx = [...x]; nx[i] = v; setX(nx); };
  const p = predict(engine.models, x, { model: engine.settings.model, sensitivity: engine.settings.sensitivity });
  const d = describeNetwork(meta, x, p.category);
  const ind = indicators(meta, x, 4);
  const truth = presets.find(([k]) => k === preset)?.[1];

  return (
    <div className="grid g2">
      <Card title="Model playground" sub="Pick a real event from the test set, change its features and watch both models react" icon={FlaskConical}>
        <label className="field"><span>Start from a dataset event</span>
          <select className="input" value={preset} onChange={(e) => choose(e.target.value)}>
            {['normal', 'Probe', 'DoS', 'R2L', 'U2R'].map((cat) => (
              <optgroup key={cat} label={meta.category_info[cat].label}>
                {presets.filter(([, e]) => e.category === cat).map(([k]) => <option key={k} value={k}>{k}</option>)}
              </optgroup>
            ))}
          </select>
        </label>
        <div className="grid g3" style={{ gap: 10 }}>
          {['protocol_type', 'service', 'flag'].map((f) => (
            <label key={f} className="field"><span>{f}</span>
              <select className="input" value={x[meta.features.indexOf(f)]} onChange={(e) => setF(f, e.target.value)}>
                {Object.keys(meta.vocab[f]).map((v) => <option key={v}>{v}</option>)}
              </select>
            </label>
          ))}
          {PLAY_FIELDS.map((f) => (
            <label key={f} className="field"><span title={meta.feature_descriptions[f]}>{f}</span>
              <input className="input" type="number" inputMode="decimal" step={/rate/.test(f) ? 0.01 : 1} min={0} value={x[meta.features.indexOf(f)]} onChange={(e) => setF(f, e.target.value === '' ? 0 : Number(e.target.value))} />
            </label>
          ))}
        </div>
        <div className="small faint">Other {meta.features.length - PLAY_FIELDS.length - 3} features keep the values of the chosen event.</div>
      </Card>
      <div className="stack">
        <Card title="Prediction">
          <div className="row"><VerdictBadge v={p.verdict} /><SeverityBadge s={severityFor(p.category, p.confidence, p.uncertain)} /><span className="chip">{meta.category_info[p.category].label}</span><span className="chip">{Math.round(p.confidence * 100)}% confidence</span></div>
          <b>{d.title}</b>
          <div className="muted">{d.narrative}</div>
          {ind.length > 0 && <ul className="small" style={{ margin: 0, paddingLeft: 18, color: 'var(--ink2)' }}>{ind.map((i) => <li key={i.feature}>{i.desc}: {+i.value.toFixed(2)} (normal ≤ {+i.p95.toFixed(2)})</li>)}</ul>}
          {truth && <div className="small faint">Original dataset label: {truth.attack} ({truth.category})</div>}
        </Card>
        <Card title="Class probabilities">
          {[['Ensemble', p.ens], ['Random Forest', p.rf], ['XGBoost', p.xgb]].map(([n, pr]) => (
            <div key={n} className="stack" style={{ gap: 6 }}><b className="small">{n}</b><ProbBars probs={pr} cats={meta.categories} /></div>
          ))}
        </Card>
      </div>
    </div>
  );
}

export default function Investigations() {
  const [tab, setTab] = useState('queue');
  return (
    <>
      <div className="tabs" role="tablist">
        <button role="tab" aria-selected={tab === 'queue'} className={tab === 'queue' ? 'on' : ''} onClick={() => setTab('queue')}>Alert queue</button>
        <button role="tab" aria-selected={tab === 'play'} className={tab === 'play' ? 'on' : ''} onClick={() => setTab('play')}>Model playground</button>
      </div>
      {tab === 'queue' ? <Queue /> : <Playground />}
    </>
  );
}

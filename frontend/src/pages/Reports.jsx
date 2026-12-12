import { useState } from 'react';
import { BarChart3, Download, Copy, Printer, Cpu, Database, Target } from 'lucide-react';
import { engine, SOURCE_LABEL } from '../engine/engine.js';
import { RULES } from '../engine/logEngine.js';
import { pct, toCsv, downloadText, copyText, fmtDateTime } from '../engine/util.js';
import { Card, Bars, Seg, Kpi } from '../components/ui.jsx';
import { Activity, ShieldAlert, Ban, Siren } from 'lucide-react';

const SEV_COLOR = { low: 'var(--sev-low)', medium: 'var(--sev-medium)', high: 'var(--sev-high)', critical: 'var(--sev-critical)' };

function Confusion({ m, labels }) {
  return (
    <div className="tbl-wrap"><table className="tbl cm">
      <thead><tr><th style={{ textAlign: 'left' }}>True ↓ / Predicted →</th>{labels.map((l) => <th key={l} className="num">{l}</th>)}</tr></thead>
      <tbody>{m.map((row, i) => {
        const tot = row.reduce((a, b) => a + b, 0) || 1;
        return (
          <tr key={labels[i]}><th style={{ textAlign: 'left' }}>{labels[i]}</th>
            {row.map((v, j) => <td key={j} title={`${v} of ${tot} (${pct(v / tot, 1)})`} style={{ background: `rgba(79,140,255,${(0.08 + 0.7 * (v / tot)).toFixed(2)})`, color: v / tot > 0.5 ? '#fff' : 'var(--ink2)' }}>{v.toLocaleString()}<div className="small" style={{ fontWeight: 400 }}>{pct(v / tot, 0)}</div></td>)}
          </tr>
        );
      })}</tbody>
    </table></div>
  );
}

function buildReport() {
  const c = engine.counters; const met = engine.meta.metrics;
  return {
    generated: new Date().toISOString(), session_started: new Date(engine.startedAt).toISOString(),
    totals: { events: c.total, benign: c.benign, suspicious: c.suspicious, malicious: c.malicious, blocked: c.blocked, alerts: c.alerts },
    alerts_by_severity: c.bySeverity, ml_categories: c.byCategory, log_rules: c.byRule,
    live_model: { evaluated: c.netEval, accuracy: c.netCorrect / Math.max(1, c.netEval), detection_rate: c.truthDetected / Math.max(1, c.truthAttacks), false_positive_rate: c.falsePos / Math.max(1, c.truthBenign) },
    benchmark: { holdout: met.holdout.ensemble, kddtest: met.test.ensemble },
    defense: { blocked_ips: [...engine.blocklist.keys()], isolated: [...engine.isolated.keys()], actions: engine.actions.length },
    incidents: engine.incidents.map((i) => ({ id: i.id, title: i.title, severity: i.severity, status: i.status, alerts: i.alertIds.length })),
  };
}

export default function Reports() {
  const [imp, setImp] = useState('xgb');
  const [split, setSplit] = useState('test');
  const [msg, setMsg] = useState('');
  const c = engine.counters;
  const meta = engine.meta; const met = meta.metrics;
  const fi = Object.entries(met.feature_importance[imp]).sort((a, b) => b[1] - a[1]).slice(0, 10);
  const top = Object.entries(c.threatSrc).sort((a, b) => b[1] - a[1]).slice(0, 8);
  const alertsCsv = () => toCsv(engine.alerts.map((a) => ({ id: a.id, time: new Date(a.ts).toISOString(), source: a.source, title: a.title, verdict: a.verdict, severity: a.severity, confidence: a.confidence.toFixed(3), src: a.src, dst: a.dst, count: a.count, status: a.status, incident: a.incidentId || '' })),
    ['id', 'time', 'source', 'title', 'verdict', 'severity', 'confidence', 'src', 'dst', 'count', 'status', 'incident']);
  const summary = () => {
    const r = buildReport();
    return `AI CyberShield report — ${fmtDateTime(Date.now())}\nEvents analysed: ${r.totals.events} (benign ${r.totals.benign}, suspicious ${r.totals.suspicious}, malicious ${r.totals.malicious}, blocked ${r.totals.blocked})\nAlerts: ${r.totals.alerts} — critical ${c.bySeverity.critical || 0}, high ${c.bySeverity.high || 0}, medium ${c.bySeverity.medium || 0}\nIncidents: ${engine.incidents.length} (${engine.incidents.filter((i) => i.status !== 'resolved').length} open)\nBlocked IPs now: ${engine.blocklist.size}; isolated hosts: ${engine.isolated.size}\nLive model accuracy: ${pct(r.live_model.accuracy, 1)}; attacks caught ${pct(r.live_model.detection_rate, 1)}; false alarms ${pct(r.live_model.false_positive_rate, 1)}\nTop sources: ${top.slice(0, 5).map(([k, v]) => `${k} (${v})`).join(', ')}`;
  };
  const dl = (name, text, mime) => setMsg(downloadText(name, text, mime) ? `${name} downloaded` : 'Downloads are blocked here — use Copy instead');

  return (
    <>
      <Card title="Session report" sub={`Since ${fmtDateTime(engine.startedAt)} (includes the 15-minute replay at startup)`} icon={BarChart3}
        right={<div className="row no-print">
          <button className="btn sm" onClick={() => dl('cybershield-report.json', JSON.stringify(buildReport(), null, 2), 'application/json')}><Download size={14} /> Report JSON</button>
          <button className="btn sm" onClick={() => dl('cybershield-alerts.csv', alertsCsv(), 'text/csv')}><Download size={14} /> Alerts CSV</button>
          <button className="btn sm" onClick={async () => setMsg((await copyText(summary())) ? 'Summary copied' : 'Copy failed')}><Copy size={14} /> Copy summary</button>
          <button className="btn sm" onClick={() => { try { window.print(); } catch { setMsg('Printing is blocked here'); } }}><Printer size={14} /> Print</button>
        </div>}>
        {msg && <div className="small muted">{msg}</div>}
        <div className="grid g4">
          <Kpi label="Events analysed" value={c.total} icon={Activity} color="var(--primary2)" />
          <Kpi label="Alerts raised" value={c.alerts} icon={ShieldAlert} color="var(--mal)" />
          <Kpi label="Events blocked" value={c.blocked} icon={Ban} color="var(--blocked)" />
          <Kpi label="Incidents" value={engine.incidents.length} icon={Siren} color="var(--sev-critical)" />
        </div>
      </Card>

      <div className="grid g3">
        <Card title="Verdicts">
          <Bars rows={[['benign', 'Benign', 'var(--benign)'], ['suspicious', 'Suspicious', 'var(--susp)'], ['malicious', 'Malicious', 'var(--mal)'], ['blocked', 'Blocked', 'var(--blocked)']].map(([k, l, col]) => ({ label: l, value: c[k], color: col }))} />
        </Card>
        <Card title="Alerts by severity">
          <Bars rows={['critical', 'high', 'medium', 'low'].map((k) => ({ label: k[0].toUpperCase() + k.slice(1), value: c.bySeverity[k] || 0, color: SEV_COLOR[k] }))} />
        </Card>
        <Card title="Events by source">
          <Bars rows={Object.entries(c.bySource).filter(([, v]) => v).map(([k, v]) => ({ label: SOURCE_LABEL[k], value: v }))} />
        </Card>
        <Card title="Attack types (ML alerts)">
          <Bars rows={['DoS', 'Probe', 'R2L', 'U2R'].map((k) => ({ label: meta.category_info[k].label.split(' (')[0], value: c.byCategory[k] || 0 }))} />
        </Card>
        <Card title="Log correlation rules fired">
          <Bars rows={Object.keys(RULES).map((k) => ({ label: RULES[k].title.split(' (')[0], value: c.byRule[k] || 0 })).filter((r) => r.value)} />
        </Card>
        <Card title="Top threat sources">
          <Bars rows={top.map(([k, v]) => ({ label: k, value: v }))} />
        </Card>
      </div>

      <Card title="Model performance" sub="Trained on NSL-KDD KDDTrain+ (125,973 connections); 5 classes mapped to benign / suspicious / malicious" icon={Cpu}
        right={<Seg label="Evaluation split" value={split} onChange={setSplit} options={[['test', 'KDDTest+ (harder)'], ['holdout', 'Hold-out (seen attacks)']]} />}>
        <div className="notice">{split === 'test'
          ? `KDDTest+ (22,544 connections) adds 17 attack types never seen in training — ${met.test_novel_attacks.rows.toLocaleString()} rows, of which the ensemble flags ${pct(met.test_novel_attacks.detected_as_threat)} as a threat. This is the realistic, harder benchmark.`
          : 'A 20% stratified hold-out of KDDTrain+: the same attack types as training, so scores are near-perfect.'}</div>
        <div className="tbl-wrap"><table className="tbl">
          <thead><tr><th>Model</th><th className="num">Accuracy</th><th className="num">Macro F1</th><th className="num">Attacks detected</th><th className="num">False alarms</th><th className="num">5-class accuracy</th></tr></thead>
          <tbody>{[['rf', 'Random Forest'], ['xgb', 'XGBoost'], ['ensemble', 'Ensemble (used)']].map(([k, l]) => {
            const e = met[split][k];
            return <tr key={k}><td><b>{l}</b></td><td className="num">{pct(e.accuracy_verdict, 1)}</td><td className="num">{e.macro_f1_verdict.toFixed(3)}</td><td className="num">{pct(e.detection_rate, 1)}</td><td className="num">{pct(e.false_positive_rate, 1)}</td><td className="num">{pct(e.accuracy_category, 1)}</td></tr>;
          })}</tbody>
        </table></div>
        <div className="grid g2">
          <div className="stack"><b>Ensemble confusion matrix (verdict)</b><Confusion m={met[split].ensemble.confusion_verdict} labels={['benign', 'suspicious', 'malicious']} /></div>
          <div className="stack"><b>Recall by attack category (ensemble)</b>
            <Bars rows={meta.categories.map((k) => ({ label: k, value: met[split].ensemble.per_category[k].recall, color: k === 'normal' ? 'var(--benign)' : 'var(--primary2)' }))} max={1} fmt={(v) => pct(v, 1)} />
            <div className="small faint">Support: {meta.categories.map((k) => `${k} ${met[split].ensemble.per_category[k].support.toLocaleString()}`).join(' · ')}</div>
          </div>
        </div>
      </Card>

      <div className="grid g2">
        <Card title="Feature importance" sub="Top 10 features the models rely on" icon={Target} right={<Seg label="Model" value={imp} onChange={setImp} options={[['xgb', 'XGBoost (gain)'], ['rf', 'Random Forest']]} />}>
          <Bars rows={fi.map(([k, v]) => ({ label: k, value: v }))} fmt={(v) => v.toFixed(3)} />
        </Card>
        <Card title="Live performance this session" sub="Model verdicts vs the dataset's ground-truth labels" icon={Cpu}>
          <dl className="kv">
            <dt>Labelled events</dt><dd>{c.netEval.toLocaleString()}</dd>
            <dt>Accuracy</dt><dd>{pct(c.netCorrect / Math.max(1, c.netEval), 1)}</dd>
            <dt>Attacks caught</dt><dd>{pct(c.truthDetected / Math.max(1, c.truthAttacks), 1)} of {c.truthAttacks.toLocaleString()}</dd>
            <dt>False alarms</dt><dd>{pct(c.falsePos / Math.max(1, c.truthBenign), 1)} of {c.truthBenign.toLocaleString()} benign</dd>
          </dl>
          <div className="small faint">Network events replay a sample of KDDTest+, so these numbers move around the benchmark above.</div>
        </Card>
      </div>

      <Card title="Datasets" icon={Database}>
        <div className="tbl-wrap"><table className="tbl">
          <thead><tr><th>Dataset</th><th>Used for</th><th>Size</th><th>Source</th></tr></thead>
          <tbody>
            <tr><td><b>NSL-KDD</b> (KDDTrain+, KDDTest+)</td><td>Training & evaluating the ML models; network event stream</td><td>125,973 + 22,544 connections, 41 features</td><td><a href="https://www.unb.ca/cic/datasets/nsl.html" target="_blank" rel="noreferrer">Canadian Institute for Cybersecurity, UNB</a></td></tr>
            <tr><td><b>Loghub</b> OpenSSH, Linux, Apache</td><td>Log monitoring & correlation rules</td><td>3 × 2,000 real log lines</td><td><a href="https://github.com/logpai/loghub" target="_blank" rel="noreferrer">LogPAI / Loghub (Zhu et al., ISSRE 2023)</a></td></tr>
          </tbody>
        </table></div>
        <div className="small faint">Source IPs and host names on network events are synthetic display labels (documentation IP ranges); NSL-KDD records carry no addresses.</div>
      </Card>
    </>
  );
}

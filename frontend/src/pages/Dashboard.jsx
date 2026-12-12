import { Activity, ShieldAlert, CheckCircle2, Flame, BrainCircuit, ShieldCheck, Cpu, ArrowRight, Ban, Eye, Server } from 'lucide-react';
import { engine, SOURCE_LABEL } from '../engine/engine.js';
import { ACTIONS } from '../engine/analyst.js';
import { ago, pct } from '../engine/util.js';
import { Card, Kpi, SevIcon, SeverityBadge, VerdictBadge, Bars, go, Empty } from '../components/ui.jsx';
import { TrendChart } from '../components/charts.jsx';

const delta = (cur, prev) => (prev > 0 ? (cur - prev) / prev : null);

export default function Dashboard() {
  const c = engine.counters;
  const now = Date.now();
  const { cur, prev } = engine.windowTotals(now);
  const critical = engine.incidents.filter((i) => i.severity === 'critical');
  const spotlight = engine.alerts.find((a) => a.severity === 'critical' && a.status !== 'resolved')
    || engine.alerts.find((a) => a.verdict === 'malicious' && a.status !== 'resolved') || engine.alerts[0];
  const inv = spotlight && engine.investigation(spotlight.id);
  const meta = engine.meta;
  const m = meta.metrics.test.ensemble;

  return (
    <>
      <div className="grid g4">
        <Kpi label="Events analysed" value={c.total} icon={Activity} color="var(--primary2)" delta={delta(cur.total, prev.total)} />
        <Kpi label="Detected threats" value={c.malicious} icon={ShieldAlert} color="var(--mal)" delta={delta(cur.malicious, prev.malicious)} foot={`${c.suspicious.toLocaleString()} suspicious · ${c.blocked.toLocaleString()} blocked`} />
        <Kpi label="Harmless events" value={c.benign} icon={CheckCircle2} color="var(--benign)" delta={delta(cur.benign, prev.benign)} />
        <Kpi label="Critical incidents" value={critical.length} icon={Flame} color="var(--sev-critical)" foot={`${engine.incidents.filter((i) => i.status !== 'resolved').length} open incident(s)`} />
      </div>

      <div className="grid g21">
        <Card title="Threat trend" sub="Last 15 minutes · events per 30 s, all sources" icon={Activity}>
          <TrendChart data={engine.trendSeries(now)} tall />
        </Card>
        <Card title="Recent alerts" icon={ShieldAlert} right={<button className="btn ghost sm" onClick={() => go('investigations')}>View all <ArrowRight size={14} /></button>}>
          <div className="list">
            {engine.alerts.slice(0, 6).map((a) => (
              <button key={a.id} className="li" onClick={() => go('investigations', { alertId: a.id })}>
                <SevIcon s={a.severity} />
                <div>
                  <div className="t">{a.title}</div>
                  <div className="m"><SeverityBadge s={a.severity} /> <span>{a.src || a.dst}</span> <span>{ago(a.ts, now)}</span>{a.count > 1 && <span>×{a.count}</span>}</div>
                </div>
              </button>
            ))}
            {!engine.alerts.length && <Empty>No alerts yet</Empty>}
          </div>
        </Card>
      </div>

      <div className="grid g3">
        <Card title="AI investigation" sub="Highest-priority open alert" icon={BrainCircuit}>
          {spotlight && inv ? (
            <div className="stack">
              <div className="row"><VerdictBadge v={inv.offline.verdict} /><SeverityBadge s={spotlight.severity} /><span className="chip">{spotlight.id}</span></div>
              <b>{inv.offline.headline}</b>
              <dl className="kv">
                <dt>Source</dt><dd className="mono">{spotlight.src || '—'}</dd>
                <dt>Target</dt><dd>{spotlight.dst || '—'}</dd>
                <dt>{spotlight.source === 'network' ? 'Occurrences' : 'Attempts'}</dt><dd>{spotlight.count}{spotlight.window ? ` in ${spotlight.window}s` : ''}</dd>
              </dl>
              <div className="ai-box" style={{ padding: 12 }}><div className="small" style={{ lineHeight: 1.55 }}>{(inv.llm || inv.offline).summary}</div></div>
              <button className="btn pri" onClick={() => go('investigations', { alertId: spotlight.id })}>Open investigation <ArrowRight size={15} /></button>
            </div>
          ) : <Empty>No alerts to investigate</Empty>}
        </Card>

        <Card title="Automated defense" sub="Simulated firewall & endpoint actions" icon={ShieldCheck} right={<button className="btn ghost sm" onClick={() => go('defense')}>Manage <ArrowRight size={14} /></button>}>
          <div className="grid g3" style={{ gap: 8 }}>
            {[[Ban, 'Blocked IPs', engine.blocklist.size, 'var(--mal)'], [Server, 'Isolated', engine.isolated.size, 'var(--sev-high)'], [Eye, 'Watchlist', engine.watchlist.size, 'var(--susp)']].map(([I, l, v, col]) => (
              <div key={l} style={{ padding: 10, border: '1px solid var(--line)', borderRadius: 10, display: 'grid', gap: 2 }}>
                <I size={16} color={col} aria-hidden /><b style={{ fontSize: 20, fontFamily: 'var(--display)' }}>{v}</b><span className="small muted">{l}</span>
              </div>
            ))}
          </div>
          <div className="list">
            {engine.actions.filter((a) => !a.type.startsWith('undo_')).slice(0, 5).map((a) => (
              <div key={a.id} className="li" style={{ cursor: 'default' }}>
                <div style={{ minWidth: 0 }}>
                  <div className="t" style={{ fontSize: 13 }}>{a.label || ACTIONS[a.type]?.label}: <span className="mono">{a.target}</span></div>
                  <div className="m"><span className="chip">{a.auto ? 'Auto' : 'Manual'}</span>{ago(a.ts, now)}</div>
                </div>
              </div>
            ))}
            {!engine.actions.length && <Empty>No actions yet</Empty>}
          </div>
        </Card>

        <Card title="Detection engine" sub="Random Forest + XGBoost ensemble, in your browser" icon={Cpu}>
          <dl className="kv">
            <dt>Live accuracy</dt><dd>{pct(c.netCorrect / Math.max(1, c.netEval), 1)} <span className="muted small">on {c.netEval.toLocaleString()} labelled events</span></dd>
            <dt>Attacks caught</dt><dd>{pct(c.truthDetected / Math.max(1, c.truthAttacks), 1)}</dd>
            <dt>False alarms</dt><dd>{pct(c.falsePos / Math.max(1, c.truthBenign), 1)} of benign traffic</dd>
            <dt>Benchmark</dt><dd>{pct(m.accuracy_verdict, 1)} accuracy on KDDTest+</dd>
          </dl>
          <div className="small muted">Events by source</div>
          <Bars rows={Object.entries(c.bySource).filter(([, v]) => v > 0).map(([k, v]) => ({ label: SOURCE_LABEL[k], value: v }))} />
        </Card>
      </div>
    </>
  );
}

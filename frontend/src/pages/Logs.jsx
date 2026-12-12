import { useState } from 'react';
import { ScrollText, Search, Upload, FileText, Send, Download, Copy, Pause, Play } from 'lucide-react';
import { engine } from '../engine/engine.js';
import { EVENT_TEXT } from '../engine/logEngine.js';
import { fmtTime, toCsv, downloadText, copyText } from '../engine/util.js';
import { Card, VerdictBadge, SourceChip, Seg, Empty, SeverityBadge, go } from '../components/ui.jsx';

function LiveFeed() {
  const [source, setSource] = useState('all');
  const [verdict, setVerdict] = useState('all');
  const [q, setQ] = useState('');
  const [open, setOpen] = useState(null);
  const [limit, setLimit] = useState(80);
  const [frozen, setFrozen] = useState(null);
  const meta = engine.meta;
  const base = frozen || engine.events;
  const ql = q.trim().toLowerCase();
  const rows = base.filter((e) => (source === 'all' || e.source === source) && (verdict === 'all' || e.verdict === verdict)
    && (!ql || `${e.summary} ${e.src || ''} ${e.dst || ''} ${e.raw || ''}`.toLowerCase().includes(ql)));

  return (
    <Card title="Live log monitoring" sub={`${engine.events.length} most recent events from network sensors and system logs`} icon={ScrollText}
      right={<button className="btn sm" onClick={() => setFrozen(frozen ? null : [...engine.events])}>{frozen ? <><Play size={14} /> Resume feed</> : <><Pause size={14} /> Freeze feed</>}</button>}>
      <div className="row">
        <Seg label="Source" value={source} onChange={setSource} options={[['all', 'All'], ['network', 'Network'], ['openssh', 'SSH'], ['linux', 'Linux'], ['apache', 'Apache']]} />
        <select className="input" style={{ width: 'auto', minWidth: 150 }} value={verdict} onChange={(e) => setVerdict(e.target.value)} aria-label="Verdict filter">
          <option value="all">All verdicts</option><option value="malicious">Malicious</option><option value="suspicious">Suspicious</option><option value="benign">Benign</option><option value="blocked">Blocked</option>
        </select>
        <label className="row" style={{ flex: '1 1 220px', position: 'relative' }}>
          <Search size={16} style={{ position: 'absolute', left: 12, color: 'var(--faint)' }} aria-hidden />
          <input className="input" style={{ paddingLeft: 36 }} placeholder="Search IP, host, message…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search events" />
        </label>
      </div>
      <div role="list">
        {rows.slice(0, limit).map((e) => (
          <div key={e.id} role="listitem">
            <button className="logrow" onClick={() => setOpen(open === e.id ? null : e.id)} aria-expanded={open === e.id}>
              <span className="mono faint">{fmtTime(e.ts)}</span>
              <span><SourceChip source={e.source} /></span>
              <span><VerdictBadge v={e.verdict} /></span>
              <span className="sum" title={e.summary}>{e.summary}</span>
            </button>
            {open === e.id && (
              <div className="logdetail">
                {e.raw && <pre className="raw">{e.raw}</pre>}
                <dl className="kv">
                  {e.src && <><dt>Source</dt><dd className="mono">{e.src}</dd></>}
                  {e.dst && <><dt>Destination</dt><dd>{e.dst}</dd></>}
                  {e.type && <><dt>Event type</dt><dd>{EVENT_TEXT[e.type] || e.type}{e.user ? ` · user "${e.user}"` : ''}</dd></>}
                  {e.category && <><dt>ML prediction</dt><dd>{meta.category_info[e.category]?.label} · {Math.round(e.conf * 100)}% confidence</dd></>}
                  {e.truth && <><dt>Dataset label</dt><dd>{e.truth.attack} ({e.truth.category}) {e.verdict !== 'blocked' && (e.truth.verdict === e.verdict ? '✓ matches' : '✗ differs from model')}</dd></>}
                  {e.note && <><dt>Note</dt><dd>{e.note}</dd></>}
                </dl>
                {e.alertId && engine.alertById.has(e.alertId) && <div><button className="btn sm pri" onClick={() => go('investigations', { alertId: e.alertId })}>Open alert {e.alertId}</button></div>}
              </div>
            )}
          </div>
        ))}
        {!rows.length && <Empty>No events match the filters</Empty>}
      </div>
      {rows.length > limit && <button className="btn" onClick={() => setLimit(limit + 100)}>Show more ({rows.length - limit} hidden)</button>}
    </Card>
  );
}

function Analyzer() {
  const [text, setText] = useState('');
  const [name, setName] = useState('pasted-log');
  const [res, setRes] = useState(null);
  const [msg, setMsg] = useState('');
  const run = (t = text) => { setRes(t.trim() ? engine.analyzeText(t) : null); setMsg(''); };
  const onFile = async (f) => {
    if (!f) return;
    const t = await f.text();
    setText(t.slice(0, 2_000_000)); setName(f.name); run(t);
  };
  const sample = (key) => { const t = engine.logs[key].join('\n'); setText(t); setName(`${key}-sample.log`); run(t); };
  const csv = () => toCsv(res.events.map((e) => ({ line: e.idx + 1, label: e.final_label, event_type: e.type, src: e.src, user: e.user, rule: e.alert_rule, raw: e.raw })), ['line', 'label', 'event_type', 'src', 'user', 'rule', 'raw']);

  return (
    <Card title="Analyze your own logs" sub="Paste or upload OpenSSH auth logs, Linux syslog or Apache error logs — parsed and correlated in your browser" icon={FileText}>
      <div className="row">
        <label className="btn sm"><Upload size={14} /> Upload file<input type="file" accept=".log,.txt,text/plain" hidden onChange={(e) => onFile(e.target.files?.[0])} /></label>
        <button className="btn sm" onClick={() => sample('openssh')}>Load SSH sample</button>
        <button className="btn sm" onClick={() => sample('linux')}>Load Linux sample</button>
        <button className="btn sm" onClick={() => sample('apache')}>Load Apache sample</button>
      </div>
      <textarea className="input" rows={6} value={text} onChange={(e) => setText(e.target.value)} placeholder={'Dec 10 06:55:46 server sshd[24200]: Failed password for root from 192.0.2.45 port 50620 ssh2\n…'} aria-label="Log text" />
      <div className="row"><button className="btn pri" onClick={() => run()} disabled={!text.trim()}><Search size={15} /> Analyze</button>{msg && <span className="small muted">{msg}</span>}</div>
      {res && (
        <div className="stack">
          <div className="row">
            <span className="chip">{res.stats.lines} lines</span>
            <VerdictBadge v="benign" /> {res.stats.by_label.benign}
            <VerdictBadge v="suspicious" /> {res.stats.by_label.suspicious}
            <VerdictBadge v="malicious" /> {res.stats.by_label.malicious}
            <span className="chip">{res.alerts.length} correlated alert(s)</span>
          </div>
          {res.alerts.length > 0 && (
            <div className="tbl-wrap"><table className="tbl">
              <thead><tr><th>Rule</th><th>Source</th><th>Severity</th><th className="num">Count</th><th>Accounts</th></tr></thead>
              <tbody>{res.alerts.slice(0, 50).map((a) => (
                <tr key={a.id}><td>{a.title}</td><td className="mono">{a.src}</td><td><SeverityBadge s={a.severity} /></td><td className="num">{a.count} / {a.window}s</td><td className="small">{(a.users || []).slice(0, 5).join(', ')}</td></tr>
              ))}</tbody>
            </table></div>
          )}
          <div className="row">
            <button className="btn pri sm" disabled={!res.alerts.length} onClick={() => { const n = engine.importAlerts(res, name); setMsg(`${n} alert(s) added to the investigation queue`); }}><Send size={14} /> Send alerts to investigation queue</button>
            <button className="btn sm" onClick={() => { if (!downloadText('labeled-events.csv', csv(), 'text/csv')) setMsg('Download blocked here — use Copy instead'); }}><Download size={14} /> Labelled CSV</button>
            <button className="btn sm" onClick={async () => setMsg((await copyText(csv())) ? 'CSV copied' : 'Copy failed')}><Copy size={14} /> Copy CSV</button>
          </div>
          <div style={{ maxHeight: 320, overflow: 'auto', border: '1px solid var(--line)', borderRadius: 10 }}>
            {res.events.slice(0, 300).map((e) => (
              <div key={e.idx} className="logrow" style={{ cursor: 'default' }}>
                <span className="mono faint">#{e.idx + 1}</span><span className="src-col"><span className="chip">{EVENT_TEXT[e.type] || e.type}</span></span>
                <span><VerdictBadge v={e.final_label} /></span><span className="sum">{e.raw}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </Card>
  );
}

export default function Logs() {
  return (<><LiveFeed /><Analyzer /></>);
}

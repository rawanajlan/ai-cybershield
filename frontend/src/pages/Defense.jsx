import { useState } from 'react';
import { ShieldCheck, Ban, Server, Eye, ListChecks, Copy, Undo2, Zap, Info } from 'lucide-react';
import { engine } from '../engine/engine.js';
import { ACTIONS } from '../engine/analyst.js';
import { fmtTime, ago, isIPv4, copyText } from '../engine/util.js';
import { Card, Switch, Empty, go } from '../components/ui.jsx';

function Table({ rows, cols, empty, limit = 12 }) {
  const [n, setN] = useState(limit);
  if (!rows.length) return <Empty>{empty}</Empty>;
  return (
    <>
    <div className="tbl-wrap"><table className="tbl">
      <thead><tr>{cols.map(([k, l, cls]) => <th key={k} className={cls}>{l}</th>)}</tr></thead>
      <tbody>{rows.slice(0, n).map((r, i) => <tr key={i}>{cols.map(([k, , cls, fn]) => <td key={k} className={cls}>{fn ? fn(r) : r[k]}</td>)}</tr>)}</tbody>
    </table></div>
    {rows.length > n && <button className="btn sm" onClick={() => setN(n + 25)}>Show more ({rows.length - n} more)</button>}
    </>
  );
}

export default function Defense() {
  const s = engine.settings;
  const [ip, setIp] = useState('');
  const [host, setHost] = useState('');
  const [err, setErr] = useState('');
  const now = Date.now();
  const set = (patch) => engine.updateSettings(patch);
  const alertLink = (r) => r.alertId ? <button className="btn ghost sm" onClick={() => go('investigations', { alertId: r.alertId })}>{r.alertId}</button> : '—';

  return (
    <>
      <div className="notice"><Info size={16} /> <span>In the browser, defense actions are <b>simulated</b>: blocked sources are dropped from the live stream and the matching firewall command is recorded. The FastAPI backend can apply blocks to a real Linux firewall (opt-in, see README). Responses are defensive only — CyberShield never attacks back.</span></div>
      <div className="grid g2">
        <Card title="Automated defense policies" sub="Applied to every new alert" icon={Zap}>
          <div>
            <Switch id="ab" checked={s.autoBlock} onChange={(v) => set({ autoBlock: v })} title="Auto-block malicious sources" desc={`Firewall-block external IPs on malicious alerts with ≥ ${Math.round(s.blockThreshold * 100)}% confidence`} />
            <label className="field" style={{ padding: '8px 0' }}><span>Confidence threshold: {Math.round(s.blockThreshold * 100)}%</span>
              <input type="range" min={0.5} max={0.99} step={0.01} value={s.blockThreshold} onChange={(e) => set({ blockThreshold: Number(e.target.value) })} /></label>
            <label className="field" style={{ padding: '4px 0 10px' }}><span>Block duration</span>
              <select className="input" value={s.blockMinutes} onChange={(e) => set({ blockMinutes: Number(e.target.value) })}>
                <option value={2}>2 minutes</option><option value={5}>5 minutes</option><option value={15}>15 minutes</option><option value={60}>1 hour</option><option value={0}>Until removed</option>
              </select></label>
            <Switch id="ai" checked={s.autoIsolate} onChange={(v) => set({ autoIsolate: v })} title="Auto-isolate endpoints on critical alerts" desc="Quarantine the target host (privilege escalation, account compromise)" />
            <Switch id="an" checked={s.autoNotify} onChange={(v) => set({ autoNotify: v })} title="Notify administrator on critical alerts" desc="Sends to the SOC on-call channel (simulated)" />
            <Switch id="aw" checked={s.autoWatch} onChange={(v) => set({ autoWatch: v })} title="Watchlist suspicious sources" desc="Track scanners and weak signals without blocking" />
          </div>
        </Card>
        <Card title="Manual response" icon={ShieldCheck}>
          <form className="field" onSubmit={(e) => { e.preventDefault(); if (!isIPv4(ip)) { setErr('Enter a valid IPv4 address'); return; } setErr(''); engine.execute('block_ip', ip.trim(), { why: 'Manual block' }); setIp(''); }}>
            <span>Block an IP address</span>
            <div className="row" style={{ flexWrap: 'nowrap' }}><input className="input" inputMode="decimal" value={ip} onChange={(e) => setIp(e.target.value)} placeholder="e.g. 203.0.113.7" aria-label="IP address" /><button className="btn danger" type="submit"><Ban size={15} /> Block</button></div>
          </form>
          <form className="field" onSubmit={(e) => { e.preventDefault(); if (!host.trim()) return; engine.execute('isolate_host', host.trim(), { why: 'Manual isolation' }); setHost(''); }}>
            <span>Isolate an endpoint</span>
            <div className="row" style={{ flexWrap: 'nowrap' }}><input className="input" value={host} onChange={(e) => setHost(e.target.value)} placeholder="e.g. web-01" aria-label="Host name" /><button className="btn" type="submit"><Server size={15} /> Isolate</button></div>
          </form>
          {err && <div className="notice err">{err}</div>}
          <dl className="kv">
            <dt>Blocked IPs</dt><dd>{engine.blocklist.size}</dd>
            <dt>Dropped events</dt><dd>{engine.counters.blocked.toLocaleString()}</dd>
            <dt>Isolated hosts</dt><dd>{engine.isolated.size}</dd>
            <dt>Locked accounts</dt><dd>{engine.locked.size}</dd>
          </dl>
        </Card>
      </div>

      <Card title="Firewall blocklist" sub="Traffic and log events from these sources are dropped" icon={Ban}>
        <Table rows={[...engine.blocklist.values()].reverse()} empty="No blocked IPs" cols={[
          ['ip', 'Source', 'mono'], ['ts', 'Since', '', (r) => fmtTime(r.ts)],
          ['expires', 'Expires', '', (r) => (r.expires ? `in ${Math.max(0, Math.round((r.expires - now) / 1000))}s` : 'Never')],
          ['hits', 'Dropped', 'num'], ['auto', 'Trigger', '', (r) => (r.auto ? 'Auto' : 'Manual')], ['alertId', 'Alert', '', alertLink],
          ['x', '', '', (r) => <button className="btn sm" onClick={() => engine.undo('block_ip', r.ip)}><Undo2 size={13} /> Unblock</button>],
        ]} />
      </Card>

      <div className="grid g2">
        <Card title="Isolated endpoints" icon={Server}>
          <Table rows={[...engine.isolated.values()].reverse()} empty="No isolated endpoints" cols={[
            ['host', 'Host'], ['ts', 'Since', '', (r) => fmtTime(r.ts)], ['alertId', 'Alert', '', alertLink],
            ['x', '', '', (r) => <button className="btn sm" onClick={() => engine.undo('isolate_host', r.host)}><Undo2 size={13} /> Release</button>],
          ]} />
        </Card>
        <Card title="Watchlist" icon={Eye}>
          <Table limit={10} rows={[...engine.watchlist.values()].reverse()} empty="Watchlist is empty" cols={[
            ['ip', 'Source', 'mono'], ['hits', 'Seen', 'num'], ['ts', 'Added', '', (r) => ago(r.ts, now)],
            ['x', '', '', (r) => <div className="row" style={{ flexWrap: 'nowrap' }}><button className="btn sm danger" onClick={() => engine.execute('block_ip', r.ip, { why: 'Escalated from watchlist' })}>Block</button><button className="btn sm" onClick={() => engine.undo('watchlist', r.ip)}>Remove</button></div>],
          ]} />
        </Card>
      </div>

      <Card title="Response action log" sub="Every automated and manual action, with the command a real deployment would run" icon={ListChecks}>
        <Table limit={25} rows={engine.actions} empty="No actions yet" cols={[
          ['ts', 'Time', '', (r) => <span className="mono">{fmtTime(r.ts)}</span>],
          ['type', 'Action', '', (r) => r.label || ACTIONS[r.type]?.label || r.type],
          ['target', 'Target', 'mono'], ['auto', 'Trigger', '', (r) => (r.auto ? 'Auto' : 'Manual')],
          ['why', 'Reason', 'small'],
          ['cmd', 'Command', '', (r) => r.cmd ? <button className="btn ghost sm" title={r.cmd} onClick={() => copyText(r.cmd)}><Copy size={13} /> Copy</button> : '—'],
        ]} />
      </Card>
    </>
  );
}

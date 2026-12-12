import { useState } from 'react';
import { Siren, MessageSquarePlus } from 'lucide-react';
import { engine } from '../engine/engine.js';
import { fmtDateTime, ago, titleCase } from '../engine/util.js';
import { Card, SeverityBadge, SevIcon, Seg, Empty, VerdictBadge, go } from '../components/ui.jsx';

const STATUSES = [['open', 'Open'], ['investigating', 'Investigating'], ['contained', 'Contained'], ['resolved', 'Resolved']];

function Detail({ inc }) {
  const [note, setNote] = useState('');
  const [who, setWho] = useState(inc.assignee);
  const alerts = inc.alertIds.map((id) => engine.alertById.get(id)).filter(Boolean);
  return (
    <div className="stack" id="incident-detail">
      <Card>
        <div className="row" style={{ alignItems: 'flex-start' }}>
          <SevIcon s={inc.severity} />
          <div style={{ flex: 1 }}>
            <h2 style={{ fontSize: 18 }}>{inc.title}</h2>
            <div className="row small muted" style={{ marginTop: 4 }}><span className="chip">{inc.id}</span><SeverityBadge s={inc.severity} /><span>Opened {fmtDateTime(inc.created)}</span>{inc.auto && <span className="chip">Auto-created</span>}</div>
          </div>
        </div>
        <Seg label="Status" value={inc.status} onChange={(s) => engine.updateIncident(inc.id, { status: s })} options={STATUSES} />
        <div className="grid g2" style={{ gap: 10 }}>
          <dl className="kv"><dt>Source</dt><dd className="mono">{inc.src || '—'}</dd><dt>Hosts</dt><dd>{inc.hosts.join(', ') || '—'}</dd><dt>Alerts</dt><dd>{inc.alertIds.length}</dd><dt>Last update</dt><dd>{ago(inc.updated)}</dd></dl>
          <form className="field" onSubmit={(e) => { e.preventDefault(); engine.updateIncident(inc.id, { assignee: who.trim() }); }}>
            <span>Assignee</span>
            <div className="row" style={{ flexWrap: 'nowrap' }}><input className="input" value={who} onChange={(e) => setWho(e.target.value)} placeholder="Analyst name" /><button className="btn sm" type="submit">Save</button></div>
          </form>
        </div>
      </Card>
      <div className="grid g2">
        <Card title="Timeline">
          <div className="timeline">
            {[...inc.timeline].reverse().map((t, i) => <div key={i}><div className="when">{fmtDateTime(t.ts)} · {t.kind}</div>{t.text}</div>)}
          </div>
          <form className="row" style={{ flexWrap: 'nowrap' }} onSubmit={(e) => { e.preventDefault(); if (note.trim()) { engine.updateIncident(inc.id, {}, note.trim()); setNote(''); } }}>
            <input className="input" value={note} onChange={(e) => setNote(e.target.value)} placeholder="Add an investigation note" aria-label="Note" />
            <button className="btn sm pri" type="submit"><MessageSquarePlus size={14} /> Add</button>
          </form>
        </Card>
        <Card title="Linked alerts">
          <div className="list">
            {alerts.map((a) => (
              <button key={a.id} className="li" onClick={() => go('investigations', { alertId: a.id })}>
                <SevIcon s={a.severity} />
                <div><div className="t">{a.title}</div><div className="m"><span className="chip">{a.id}</span><VerdictBadge v={a.verdict} /><span>{ago(a.ts)}</span></div></div>
              </button>
            ))}
            {!alerts.length && <Empty>Linked alerts have aged out of memory</Empty>}
          </div>
        </Card>
      </div>
    </div>
  );
}

export default function Incidents() {
  const [filter, setFilter] = useState('active');
  const list = engine.incidents.filter((i) => filter === 'all' || (filter === 'active' ? i.status !== 'resolved' : i.status === filter));
  let sel = engine.ui.incidentId && engine.incidents.find((i) => i.id === engine.ui.incidentId);
  if (!sel) sel = list[0];
  const pick = (id) => { engine.ui.incidentId = id; engine.emit(); if (window.innerWidth < 900) setTimeout(() => document.getElementById('incident-detail')?.scrollIntoView({ behavior: 'smooth' }), 30); };
  return (
    <div className="grid g12">
      <Card title="Incidents" sub="Critical alerts open incidents automatically; you can also create one from any alert" icon={Siren}>
        <Seg label="Filter" value={filter} onChange={setFilter} options={[['active', 'Active'], ['resolved', 'Resolved'], ['all', 'All']]} />
        <div className="list">
          {list.map((i) => (
            <button key={i.id} className={`li ${sel?.id === i.id ? 'on' : ''}`} onClick={() => pick(i.id)}>
              <SevIcon s={i.severity} />
              <div><div className="t">{i.title}</div>
                <div className="m"><span className="chip">{i.id}</span><span className="chip">{titleCase(i.status)}</span><span>{i.alertIds.length} alert(s)</span><span>{ago(i.updated)}</span>{i.assignee && <span>· {i.assignee}</span>}</div></div>
            </button>
          ))}
          {!list.length && <Empty>No incidents. Critical alerts (for example privilege escalation or a successful login after brute force) open one automatically.</Empty>}
        </div>
      </Card>
      {sel ? <Detail inc={sel} key={sel.id} /> : <Card><Empty>Select an incident</Empty></Card>}
    </div>
  );
}

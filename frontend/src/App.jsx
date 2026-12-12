import { useEffect, useState, useSyncExternalStore } from 'react';
import { LayoutDashboard, ScrollText, BrainCircuit, Siren, ShieldCheck, BarChart3, Settings, Pause, Play, CheckCircle2, Loader2 } from 'lucide-react';
import { engine } from './engine/engine.js';
import { loadModels } from './engine/models.js';
import { fmtTime } from './engine/util.js';
import { go } from './components/ui.jsx';
import Dashboard from './pages/Dashboard.jsx';
import Logs from './pages/Logs.jsx';
import Investigations from './pages/Investigations.jsx';
import Incidents from './pages/Incidents.jsx';
import Defense from './pages/Defense.jsx';
import Reports from './pages/Reports.jsx';
import Setup from './pages/Setup.jsx';

const PAGES = [
  { id: 'dashboard', label: 'Dashboard', short: 'Home', Icon: LayoutDashboard, C: Dashboard, sub: 'Live security overview' },
  { id: 'logs', label: 'Logs', short: 'Logs', Icon: ScrollText, C: Logs, sub: 'Log monitoring & analysis' },
  { id: 'investigations', label: 'Investigations', short: 'AI', Icon: BrainCircuit, C: Investigations, sub: 'AI-powered alert investigation' },
  { id: 'incidents', label: 'Incidents', short: 'Incidents', Icon: Siren, C: Incidents, sub: 'Track & manage incidents' },
  { id: 'defense', label: 'Defense Actions', short: 'Defense', Icon: ShieldCheck, C: Defense, sub: 'Automated & manual response' },
  { id: 'reports', label: 'Reports', short: 'Reports', Icon: BarChart3, C: Reports, sub: 'Analytics & model performance' },
  // "settings" is reserved by some hosts for their own UI, so the route is #setup
  { id: 'setup', label: 'Settings', short: 'Settings', Icon: Settings, C: Setup, sub: 'AI provider, detection & stream' },
];
const pageFromHash = () => {
  const h = window.location.hash.replace('#', '');
  return PAGES.some((p) => p.id === h) ? h : 'dashboard';
};

export function Logo({ size = 34 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-hidden>
      <path d="M32 4 8 13v17c0 15 10 25.5 24 30 14-4.5 24-15 24-30V13L32 4Z" fill="#2E6EF5" />
      <path d="M32 9.5 13 16.6v13.6c0 12.2 8 20.8 19 24.6 11-3.8 19-12.4 19-24.6V16.6L32 9.5Z" fill="#0A1024" />
      <rect x="22" y="29" width="20" height="15" rx="3" fill="#4F8CFF" />
      <path d="M26 29v-4a6 6 0 0 1 12 0v4" stroke="#4F8CFF" strokeWidth="3.4" fill="none" />
      <circle cx="32" cy="36" r="2.6" fill="#0A1024" />
    </svg>
  );
}

function Boot({ steps, error }) {
  const done = steps.filter((s) => s.done).length;
  return (
    <div className="boot">
      <div className="boot-card">
        <div className="row"><Logo /><b>AI CyberShield</b></div>
        <span>Starting the SOC engine in your browser…</span>
        <div className="boot-bar"><i style={{ width: `${(100 * done) / steps.length}%` }} /></div>
        {steps.map((s) => (
          <div key={s.label} className={`boot-step ${s.done ? 'done' : ''}`}>
            {s.done ? <CheckCircle2 size={16} /> : <Loader2 size={16} />} {s.label}
          </div>
        ))}
        {error && <div className="notice err">{error}</div>}
      </div>
    </div>
  );
}

export default function App() {
  useSyncExternalStore(engine.subscribe, engine.getVersion);
  const [page, setPage] = useState(pageFromHash);
  const [steps, setSteps] = useState([
    { label: 'Random Forest + XGBoost models', done: false },
    { label: 'Network event stream (NSL-KDD)', done: false },
    { label: 'System logs (Loghub)', done: false },
    { label: 'Replaying the last 15 minutes', done: false },
  ]);
  const [error, setError] = useState(null);

  useEffect(() => {
    const onHash = () => setPage(pageFromHash());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    if (engine.ready) return undefined;
    let timer;
    const mark = (i) => setSteps((s) => s.map((x, j) => (j === i ? { ...x, done: true } : x)));
    (async () => {
      try {
        const base = import.meta.env.BASE_URL;
        const models = await loadModels(base);
        mark(0);
        const sr = await fetch(`${base}data/network_stream.json`);
        if (!sr.ok) throw new Error(`Could not load the event stream (${sr.status})`);
        const stream = await sr.json();
        mark(1);
        const files = { openssh: 'OpenSSH_2k.txt', linux: 'Linux_2k.txt', apache: 'Apache_2k.txt' };
        const logs = {};
        await Promise.all(Object.entries(files).map(async ([k, f]) => {
          const r = await fetch(`${base}data/logs/${f}`);
          logs[k] = r.ok ? (await r.text()).split('\n') : [];
        }));
        mark(2);
        engine.init(models, stream, logs);
        engine.backfill(15);
        mark(3);
        timer = setInterval(() => engine.tick(), 500);
      } catch (e) {
        setError(`Startup failed: ${e.message}. If you opened index.html directly from disk, serve the folder instead (npm run dev / npm run preview).`);
      }
    })();
    return () => clearInterval(timer);
  }, []);

  if (!engine.ready || engine.version === 0) return <Boot steps={steps} error={error} />;

  const P = PAGES.find((p) => p.id === page) || PAGES[0];
  const openAlerts = engine.alerts.filter((a) => a.status === 'new' && (a.severity === 'critical' || a.severity === 'high')).length;
  const openInc = engine.incidents.filter((i) => i.status !== 'resolved').length;
  const badge = { investigations: openAlerts, incidents: openInc };

  return (
    <div className="app">
      <aside className="side">
        <div className="brand"><Logo /><div><b>AI CyberShield</b><small>Intelligent SOC platform</small></div></div>
        <nav aria-label="Main">
          {PAGES.map((p) => (
            <button key={p.id} className={`nav-btn ${p.id === page ? 'on' : ''}`} onClick={() => go(p.id)} aria-current={p.id === page ? 'page' : undefined}>
              <p.Icon size={18} aria-hidden /> {p.label}
              {badge[p.id] > 0 && <span className="count">{badge[p.id] > 99 ? '99+' : badge[p.id]}</span>}
            </button>
          ))}
        </nav>
        <div className="side-foot">
          <div className="row"><span className={`dot ${engine.running ? '' : 'off'}`} /> <b style={{ color: 'var(--ink)' }}>{engine.running ? 'System online' : 'Stream paused'}</b></div>
          <div>Models run locally in your browser</div>
          <div>Data: NSL-KDD · Loghub</div>
        </div>
      </aside>
      <div className="main">
        <header className="top">
          <span className="mobile-brand"><Logo size={28} /></span>
          <div><h1>{P.label}</h1><div className="sub">{P.sub}</div></div>
          <div className="top-right">
            <button className={`live-pill ${engine.running ? '' : 'off'}`} onClick={() => engine.setRunning(!engine.running)} aria-label={engine.running ? 'Pause live monitoring' : 'Resume live monitoring'}>
              <span className={`dot ${engine.running ? 'pulse' : 'off'}`} />
              {engine.running ? 'Live' : 'Paused'}
              {engine.running ? <Pause size={14} /> : <Play size={14} />}
            </button>
            <span className="clock small muted">{new Date().toLocaleDateString(undefined, { weekday: 'short', month: 'short', day: 'numeric' })} {fmtTime(Date.now())}</span>
          </div>
        </header>
        <main className="content"><P.C /></main>
      </div>
      <nav className="bottom" aria-label="Main mobile">
        {PAGES.map((p) => (
          <button key={p.id} className={p.id === page ? 'on' : ''} onClick={() => go(p.id)} aria-current={p.id === page ? 'page' : undefined}>
            <p.Icon size={20} aria-hidden />{p.short}
            {badge[p.id] > 0 && <span className="count">{badge[p.id] > 99 ? '99+' : badge[p.id]}</span>}
          </button>
        ))}
      </nav>
      <div className="toasts" aria-live="polite">
        {engine.toasts.map((t) => (
          <button key={t.id} className={`toast ${t.kind}`} onClick={() => t.alertId && go('investigations', { alertId: t.alertId })}>
            {t.kind === 'critical' ? <Siren size={16} color="var(--sev-critical)" /> : <CheckCircle2 size={16} color="var(--benign)" />} {t.text}
          </button>
        ))}
      </div>
    </div>
  );
}

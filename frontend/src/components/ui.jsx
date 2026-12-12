import { AlertTriangle, Ban, CheckCircle2, ShieldAlert, Info, Flame, ArrowUp, ArrowDown } from 'lucide-react';
import { engine } from '../engine/engine.js';

export const VERDICT_STYLE = {
  benign: { color: 'var(--benign)', label: 'Benign', Icon: CheckCircle2 },
  suspicious: { color: 'var(--susp)', label: 'Suspicious', Icon: AlertTriangle },
  malicious: { color: 'var(--mal)', label: 'Malicious', Icon: ShieldAlert },
  blocked: { color: 'var(--blocked)', label: 'Blocked', Icon: Ban },
};
export const SEV_STYLE = {
  info: { color: 'var(--sev-info)', label: 'Info', Icon: Info },
  low: { color: 'var(--sev-low)', label: 'Low', Icon: Info },
  medium: { color: 'var(--sev-medium)', label: 'Medium', Icon: AlertTriangle },
  high: { color: 'var(--sev-high)', label: 'High', Icon: ShieldAlert },
  critical: { color: 'var(--sev-critical)', label: 'Critical', Icon: Flame },
};
const tint = (c, a) => `color-mix(in srgb, ${c} ${a}%, transparent)`;

export function VerdictBadge({ v }) {
  const s = VERDICT_STYLE[v] || VERDICT_STYLE.suspicious;
  return (
    <span className="badge" style={{ borderColor: tint(s.color, 60), background: tint(s.color, 14) }}>
      <s.Icon size={13} color={s.color} aria-hidden /> {s.label}
    </span>
  );
}

export function SeverityBadge({ s }) {
  const st = SEV_STYLE[s] || SEV_STYLE.info;
  return (
    <span className="badge" style={{ borderColor: tint(st.color, 60), background: tint(st.color, 14) }}>
      <st.Icon size={13} color={st.color} aria-hidden /> {st.label}
    </span>
  );
}

export function SevIcon({ s }) {
  const st = SEV_STYLE[s] || SEV_STYLE.info;
  return <span className="sev-ic" style={{ background: tint(st.color, 16), border: `1px solid ${tint(st.color, 45)}` }}><st.Icon size={17} color={st.color} aria-label={st.label} /></span>;
}

export function Card({ title, sub, icon: Icon, right, children, className = '', style }) {
  return (
    <section className={`card ${className}`} style={style}>
      {(title || right) && (
        <div className="card-h">
          {Icon && <Icon size={18} color="var(--primary2)" aria-hidden />}
          <div><h2>{title}</h2>{sub && <div className="sub">{sub}</div>}</div>
          {right && <div className="right">{right}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

export function Kpi({ label, value, icon: Icon, color, delta, foot }) {
  return (
    <section className="card kpi">
      <span className="kpi-ic" style={{ background: tint(color, 18), border: `1px solid ${tint(color, 45)}` }}><Icon size={22} color={color} aria-hidden /></span>
      <div>
        <div className="lbl">{label}</div>
        <div className="val">{Number(value).toLocaleString()}</div>
        {delta != null && Number.isFinite(delta) && (
          <div className="delta">
            {delta >= 0 ? <ArrowUp size={12} /> : <ArrowDown size={12} />}
            {Math.abs(Math.round(delta * 100))}% vs prev. 5 min
          </div>
        )}
        {foot && <div className="delta">{foot}</div>}
      </div>
    </section>
  );
}

export function Bars({ rows, max, fmt = (v) => v.toLocaleString(), color = 'var(--primary2)' }) {
  const m = max ?? Math.max(1, ...rows.map((r) => r.value));
  if (!rows.length) return <div className="empty">No data yet</div>;
  return (
    <div className="bars">
      {rows.map((r) => (
        <div className="bar" key={r.key ?? r.label} title={`${r.label}: ${fmt(r.value)}`}>
          <span className="k">{r.icon}{r.label}</span>
          <span className="track"><span className="fill" style={{ display: 'block', width: r.value > 0 ? `${Math.max(1.5, (100 * r.value) / m)}%` : 0, background: r.color || color }} /></span>
          <span className="v">{fmt(r.value)}</span>
        </div>
      ))}
    </div>
  );
}

export function ProbBars({ probs, cats }) {
  const colors = { normal: 'var(--benign)', Probe: 'var(--susp)', DoS: 'var(--mal)', R2L: 'var(--mal)', U2R: 'var(--mal)' };
  return <Bars rows={cats.map((c, i) => ({ label: c, value: probs[i], color: colors[c] }))} max={1} fmt={(v) => `${(v * 100).toFixed(1)}%`} />;
}

export function Seg({ value, options, onChange, label }) {
  return (
    <div className="seg" role="group" aria-label={label}>
      {options.map(([v, l]) => (
        <button key={v} type="button" className={value === v ? 'on' : ''} aria-pressed={value === v} onClick={() => onChange(v)}>{l}</button>
      ))}
    </div>
  );
}

export function Switch({ checked, onChange, title, desc, id }) {
  return (
    <label className="switch" htmlFor={id}>
      <input id={id} type="checkbox" checked={!!checked} onChange={(e) => onChange(e.target.checked)} />
      <span><b>{title}</b>{desc && <small>{desc}</small>}</span>
    </label>
  );
}

export function SourceChip({ source }) {
  const label = { network: 'Network', openssh: 'SSH', linux: 'Linux', apache: 'Apache', upload: 'Upload' }[source] || source;
  return <span className="chip">{label}</span>;
}

export function Empty({ children }) { return <div className="empty">{children}</div>; }

export function go(page, sel) {
  if (sel) Object.assign(engine.ui, sel);
  if (window.location.hash !== `#${page}`) window.location.hash = page;
  else engine.emit();
  window.scrollTo({ top: 0 });
}

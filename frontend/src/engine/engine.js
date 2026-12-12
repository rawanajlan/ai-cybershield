// The SOC engine: replays real datasets as a live event stream, classifies every event
// (ML models for network traffic, correlation rules for system logs), raises alerts,
// runs automated defense policies and manages incidents. React subscribes to it.
import { predict } from './models.js';
import { LogParser, Correlator, analyzeLines } from './logEngine.js';
import { describeNetwork, offlineInvestigation, ACTIONS } from './analyst.js';
import { llmInvestigate, DEFAULT_MODELS } from './llm.js';
import { isInternal, storage, VERDICT_RANK } from './util.js';

export const LOG_SOURCES = ['openssh', 'linux', 'apache'];
export const SOURCE_LABEL = { network: 'Network', openssh: 'SSH', linux: 'Linux', apache: 'Apache', upload: 'Upload' };
const SOURCE_WEIGHT = { network: 0.6, openssh: 0.17, linux: 0.15, apache: 0.08 };
const DEFAULT_HOST = { openssh: 'LabSZ', linux: 'combo', apache: 'apache-01', upload: 'uploaded-host' };
const RULE_CONF = { SSH_BRUTE_FORCE: 0.95, PASSWORD_SPRAY: 0.9, ACCOUNT_COMPROMISE: 0.85, REVERSE_DNS_MISMATCH: 0.55, SSH_SCAN: 0.6, WEB_SCAN: 0.7, CONNECTION_BURST: 0.6 };
export const BUCKET_MS = 30000;
export const TREND_BUCKETS = 30;
const CAP = { events: 500, alerts: 500, actions: 400 };
const SETTINGS_KEY = 'cybershield.settings.v1';

export const DEFAULT_SETTINGS = {
  speed: 2, sources: { network: true, openssh: true, linux: true, apache: true },
  model: 'ensemble', sensitivity: 'standard',
  autoBlock: true, blockThreshold: 0.9, blockMinutes: 5, autoIsolate: true, autoNotify: true, autoWatch: true,
  llmProvider: 'offline', llmModel: { ...DEFAULT_MODELS }, apiKey: '', rememberKey: false, backendUrl: '',
};

export function severityFor(category, confidence, uncertain) {
  if (uncertain) return 'low';
  if (category === 'normal') return 'info';
  if (category === 'Probe') return 'medium';
  if (category === 'U2R') return 'critical';
  if (category === 'R2L') return confidence >= 0.9 ? 'critical' : 'high';
  return 'high';
}

export class Engine {
  constructor() {
    this.listeners = new Set();
    this.version = 0;
    const saved = storage.get(SETTINGS_KEY, {});
    this.settings = { ...DEFAULT_SETTINGS, ...saved, sources: { ...DEFAULT_SETTINGS.sources, ...(saved.sources || {}) },
      llmModel: { ...DEFAULT_MODELS, ...(saved.llmModel || {}) } };
    this.running = true;
    this.toasts = [];
    this.ui = { alertId: null, incidentId: null };
    this.ready = false;
  }

  subscribe = (fn) => { this.listeners.add(fn); return () => this.listeners.delete(fn); };
  getVersion = () => this.version;
  emit() { this.version += 1; this.listeners.forEach((f) => f()); }

  init(models, stream, logs) {
    this.models = models; this.meta = models.meta;
    this.stream = stream.events; this.logs = logs;
    this.resetState();
    this.ready = true;
  }

  resetState() {
    this.seq = { evt: 0, net: 0, log: 0, inc: 0, act: 0, toast: 0 };
    this.events = []; this.alerts = []; this.alertById = new Map();
    this.incidents = []; this.actions = []; this.notifications = [];
    this.blocklist = new Map(); this.isolated = new Map(); this.watchlist = new Map();
    this.locked = new Map(); this.rateLimited = new Map();
    this.investigations = new Map();
    this.dedup = new Map();
    this.counters = {
      total: 0, benign: 0, suspicious: 0, malicious: 0, blocked: 0, alerts: 0,
      bySource: { network: 0, openssh: 0, linux: 0, apache: 0, upload: 0 },
      bySeverity: { low: 0, medium: 0, high: 0, critical: 0 }, byCategory: {}, byRule: {}, threatSrc: {},
      netEval: 0, netCorrect: 0, truthAttacks: 0, truthDetected: 0, truthBenign: 0, falsePos: 0,
    };
    this.trend = new Map();
    this.cursors = { network: this.stream ? Math.floor(Math.random() * this.stream.length) : 0, openssh: 0, linux: 0, apache: 0 };
    this.loops = { network: 0, openssh: 0, linux: 0, apache: 0 };
    this.parsers = {}; this.corrs = {}; this.raw = {};
    LOG_SOURCES.forEach((s) => this.resetLog(s));
    this.carry = 0; this.lastTick = null; this.quiet = false;
    this.startedAt = Date.now();
  }

  resetLog(source) {
    this.parsers[source] = new LogParser();
    this.corrs[source] = new Correlator();
    this.raw[source] = [];
    this.cursors[source] = 0;
  }

  // ---------------------------------------------------------------- stream
  backfill(minutes = 15) {
    const now = Date.now();
    const span = minutes * 60000;
    const n = Math.round(minutes * 60 * this.settings.speed);
    this.quiet = true;
    for (let i = 0; i < n; i++) this.step(now - span + (i * span) / n);
    this.quiet = false;
    this.expire(now);
    this.lastTick = now;
    this.emit();
  }

  tick() {
    const now = Date.now();
    const dt = Math.min(5, (now - (this.lastTick ?? now)) / 1000);
    this.lastTick = now;
    if (this.running && this.ready) {
      this.carry += dt * this.settings.speed;
      const n = Math.floor(this.carry);
      this.carry -= n;
      for (let i = 0; i < n; i++) this.step(now - ((n - 1 - i) * dt * 1000) / Math.max(n, 1));
    }
    this.expire(now);
    this.toasts = this.toasts.filter((t) => now - t.ts < 5000);
    this.emit();
  }

  setRunning(on) { this.running = on; this.lastTick = Date.now(); this.emit(); }

  pickSource() {
    const enabled = Object.keys(SOURCE_WEIGHT).filter((s) => this.settings.sources[s]);
    if (!enabled.length) return null;
    const total = enabled.reduce((a, s) => a + SOURCE_WEIGHT[s], 0);
    let r = Math.random() * total;
    for (const s of enabled) { r -= SOURCE_WEIGHT[s]; if (r <= 0) return s; }
    return enabled[enabled.length - 1];
  }

  step(ts) {
    const source = this.pickSource();
    if (!source) return;
    if (source === 'network') this.processNetwork(ts);
    else for (let tries = 0; tries < 3 && !this.processLog(source, ts); tries++);
  }

  isBlocked(src, ts) {
    const b = src && this.blocklist.get(src);
    return !!b && (!b.expires || b.expires > ts);
  }

  record(ts, verdict, source) {
    const c = this.counters;
    c.total += 1; c.bySource[source] = (c.bySource[source] || 0) + 1; c[verdict] += 1;
    const b = Math.floor(ts / BUCKET_MS);
    if (!this.trend.has(b)) this.trend.set(b, { t: b * BUCKET_MS, benign: 0, suspicious: 0, malicious: 0, blocked: 0 });
    this.trend.get(b)[verdict] += 1;
  }

  pushEvent(ev) {
    this.events.unshift(ev);
    if (this.events.length > CAP.events) this.events.length = CAP.events;
  }

  processNetwork(ts) {
    const raw = this.stream[this.cursors.network];
    this.cursors.network = (this.cursors.network + 1) % this.stream.length;
    if (this.cursors.network === 0) this.loops.network += 1;
    const meta = this.meta;
    const fx = (n) => raw.x[meta.features.indexOf(n)];
    const summary = `${String(fx('protocol_type')).toUpperCase()} ${fx('service')} · ${raw.src_ip} → ${raw.dst_host} · ${fx('src_bytes')}/${fx('dst_bytes')} B · ${fx('flag')}`;
    const base = { id: ++this.seq.evt, ts, source: 'network', src: raw.src_ip, dst: raw.dst_host, summary,
      truth: { attack: raw.attack, category: raw.category, verdict: meta.verdict_of_category[raw.category] } };
    if (this.isBlocked(raw.src_ip, ts) || this.isolated.has(raw.dst_host)) {
      const blocked = this.blocklist.get(raw.src_ip);
      if (blocked) blocked.hits += 1;
      this.record(ts, 'blocked', 'network');
      this.pushEvent({ ...base, verdict: 'blocked', note: blocked ? 'Dropped by firewall (blocked source)' : 'Dropped: destination endpoint isolated' });
      return;
    }
    const p = predict(this.models, raw.x, { model: this.settings.model, sensitivity: this.settings.sensitivity });
    const c = this.counters;
    c.netEval += 1;
    if (p.verdict === base.truth.verdict) c.netCorrect += 1;
    if (base.truth.verdict !== 'benign') { c.truthAttacks += 1; if (p.verdict !== 'benign') c.truthDetected += 1; }
    else { c.truthBenign += 1; if (p.verdict !== 'benign') c.falsePos += 1; }
    this.record(ts, p.verdict, 'network');
    const watched = this.watchlist.get(raw.src_ip);
    if (watched) watched.hits += 1;
    const ev = { ...base, verdict: p.verdict, category: p.category, conf: p.confidence };
    this.pushEvent(ev);
    if (p.verdict === 'benign') return;

    const key = `${raw.src_ip}|${p.category}`;
    const existing = this.dedup.get(key);
    if (existing && ts - existing.lastTs <= 60000 && this.alertById.has(existing.id)) {
      existing.count += 1; existing.lastTs = ts; ev.alertId = existing.id;
      if (existing.eventIds.length < 50) existing.eventIds.push(ev.id);
      c.threatSrc[raw.src_ip] = (c.threatSrc[raw.src_ip] || 0) + 1;
      return;
    }
    const d = describeNetwork(meta, raw.x, p.category);
    const alert = {
      id: `NET-${String(++this.seq.net).padStart(5, '0')}`, ts, lastTs: ts, source: 'network',
      title: p.uncertain ? `Uncertain: possible ${d.title.toLowerCase()}` : d.title,
      verdict: p.verdict, severity: severityFor(p.category, p.confidence, p.uncertain), confidence: p.confidence,
      src: raw.src_ip, dst: raw.dst_host, dstIp: raw.dst_ip, category: p.category, count: 1,
      features: raw.x, probs: { rf: p.rf, xgb: p.xgb, ens: p.ens, agree: p.agree },
      truth: base.truth, status: 'new', mitre: meta.category_info[p.category]?.mitre || [], eventIds: [ev.id],
      uncertain: p.uncertain,
    };
    ev.alertId = alert.id;
    this.dedup.set(key, alert);
    this.addAlert(alert);
  }

  processLog(source, ts) {
    const lines = this.logs[source];
    if (!lines?.length) return true;
    if (this.cursors[source] >= lines.length) { this.resetLog(source); this.loops[source] += 1; }
    const line = lines[this.cursors[source]++];
    const ev = this.parsers[source].parse(line);
    if (!ev) return false;
    this.raw[source][ev.idx] = ev.raw;
    const host = ev.host || DEFAULT_HOST[source];
    const base = { id: ++this.seq.evt, ts, source, src: ev.src, dst: host, user: ev.user, type: ev.type, summary: ev.msg, raw: ev.raw };
    if (ev.src && this.isBlocked(ev.src, ts)) {
      this.blocklist.get(ev.src).hits += 1;
      this.record(ts, 'blocked', source);
      this.pushEvent({ ...base, verdict: 'blocked', note: 'Dropped by firewall (blocked source)' });
      return true;
    }
    const fired = this.corrs[source].process(ev);
    let verdict = ev.label;
    for (const a of fired) if (VERDICT_RANK[a.verdict] > VERDICT_RANK[verdict]) verdict = a.verdict;
    this.record(ts, verdict, source);
    const evt = { ...base, verdict };
    this.pushEvent(evt);
    for (const a of fired) {
      const alert = this.logAlert(a, source, ts, host, (i) => this.raw[source][i]);
      evt.alertId = alert.id;
      this.addAlert(alert);
    }
    return true;
  }

  logAlert(a, source, ts, host, rawOf) {
    return {
      id: `LOG-${String(++this.seq.log).padStart(5, '0')}`, ts, lastTs: ts, source, title: a.title,
      verdict: a.verdict, severity: a.severity, confidence: RULE_CONF[a.rule] ?? 0.7, src: a.src, dst: host, host,
      rule: a.rule, count: a.count, window: a.window, users: a.users || [], mitre: a.mitre,
      evidenceLines: (a.evidence || []).map(rawOf).filter(Boolean), logTs: a.ts, status: 'new',
    };
  }

  addAlert(alert) {
    this.alerts.unshift(alert);
    this.alertById.set(alert.id, alert);
    while (this.alerts.length > CAP.alerts) {
      const old = this.alerts.pop();
      if (!old.incidentId) this.alertById.delete(old.id);
    }
    const c = this.counters;
    c.alerts += 1;
    c.bySeverity[alert.severity] = (c.bySeverity[alert.severity] || 0) + 1;
    if (alert.category) c.byCategory[alert.category] = (c.byCategory[alert.category] || 0) + 1;
    if (alert.rule) c.byRule[alert.rule] = (c.byRule[alert.rule] || 0) + 1;
    if (alert.src) c.threatSrc[alert.src] = (c.threatSrc[alert.src] || 0) + (alert.source === 'network' ? 1 : alert.count || 1);
    if (alert.severity === 'critical') {
      this.toast(`Critical: ${alert.title} (${alert.src || alert.dst})`, 'critical', alert.id);
      this.autoIncident(alert);
    }
    this.autoRespond(alert);
  }

  // ---------------------------------------------------------------- defense
  autoRespond(alert) {
    const s = this.settings;
    const opts = { auto: true, alert, ts: alert.ts };
    const external = alert.src && !isInternal(alert.src);
    if (s.autoBlock && alert.verdict === 'malicious' && alert.confidence >= s.blockThreshold && external && !this.isBlocked(alert.src, alert.ts)) {
      this.execute('block_ip', alert.src, { ...opts, why: `Auto-defense: ${alert.title} (${Math.round(alert.confidence * 100)}% confidence)` });
    }
    if (s.autoIsolate && alert.severity === 'critical' && alert.dst && !this.isolated.has(alert.dst)) {
      this.execute('isolate_host', alert.dst, { ...opts, why: `Auto-defense: critical alert ${alert.id}` });
    }
    if (s.autoNotify && alert.severity === 'critical') {
      this.execute('notify_admin', `${alert.title} — ${alert.src || ''} → ${alert.dst || ''}`, { ...opts, why: `Critical alert ${alert.id}` });
    }
    if (s.autoWatch && alert.verdict === 'suspicious' && external && !this.watchlist.has(alert.src) && !this.isBlocked(alert.src, alert.ts)) {
      this.execute('watchlist', alert.src, { ...opts, why: `Suspicious activity: ${alert.title}` });
    }
  }

  execute(type, target, { auto = false, alert = null, why = '', ts } = {}) {
    const now = ts ?? Date.now();
    target = String(target || '').trim();
    if (!ACTIONS[type] || (!target && type !== 'no_action')) return null;
    const act = { id: `ACT-${String(++this.seq.act).padStart(5, '0')}`, ts: now, type, target, auto,
      alertId: alert?.id || null, why, cmd: ACTIONS[type].cmd(target), mode: 'simulated' };
    const entry = { ts: now, reason: why, alertId: act.alertId, auto };
    if (type === 'block_ip') {
      const mins = Number(this.settings.blockMinutes) || 0;
      this.blocklist.set(target, { ip: target, ...entry, expires: mins > 0 ? now + mins * 60000 : null, hits: 0 });
      this.watchlist.delete(target);
    } else if (type === 'isolate_host') this.isolated.set(target, { host: target, ...entry });
    else if (type === 'watchlist') this.watchlist.set(target, { ip: target, ...entry, hits: 0 });
    else if (type === 'lock_account') this.locked.set(target, { user: target, ...entry });
    else if (type === 'rate_limit') this.rateLimited.set(target, { target, ...entry });
    else if (type === 'notify_admin') {
      this.notifications.unshift({ id: act.id, ts: now, text: target, alertId: act.alertId });
      if (this.notifications.length > 60) this.notifications.length = 60;
    }
    this.actions.unshift(act);
    if (this.actions.length > CAP.actions) this.actions.length = CAP.actions;
    if (alert) {
      alert.actions = [...(alert.actions || []), act.id];
      if (!auto && alert.status === 'new') alert.status = 'investigating';
      const inc = alert.incidentId && this.incidents.find((i) => i.id === alert.incidentId);
      if (inc) { inc.timeline.push({ ts: now, kind: 'action', text: `${ACTIONS[type].label}: ${target}${auto ? ' (auto)' : ''}` }); inc.updated = now; }
    }
    if (!auto) this.toast(`${ACTIONS[type].label}: ${target}`, 'ok');
    return act;
  }

  undo(kind, key) {
    const map = { block_ip: this.blocklist, isolate_host: this.isolated, watchlist: this.watchlist, lock_account: this.locked, rate_limit: this.rateLimited }[kind];
    if (!map?.has(key)) return;
    map.delete(key);
    const label = { block_ip: 'Unblock IP', isolate_host: 'Release endpoint', watchlist: 'Remove from watchlist', lock_account: 'Unlock account', rate_limit: 'Remove rate limit' }[kind];
    this.actions.unshift({ id: `ACT-${String(++this.seq.act).padStart(5, '0')}`, ts: Date.now(), type: `undo_${kind}`, label, target: key, auto: false, why: 'Manual', cmd: kind === 'block_ip' ? `iptables -D INPUT -s ${key} -j DROP` : '', mode: 'simulated' });
    this.toast(`${label}: ${key}`, 'ok');
    this.emit();
  }

  expire(now) {
    for (const [ip, b] of this.blocklist) {
      if (b.expires && b.expires <= now) {
        this.blocklist.delete(ip);
        this.actions.unshift({ id: `ACT-${String(++this.seq.act).padStart(5, '0')}`, ts: b.expires, type: 'undo_block_ip', label: 'Block expired', target: ip, auto: true, why: `Temporary block ended after ${this.settings.blockMinutes} min`, cmd: `iptables -D INPUT -s ${ip} -j DROP`, mode: 'simulated' });
      }
    }
    if (this.actions.length > CAP.actions) this.actions.length = CAP.actions;
  }

  // ---------------------------------------------------------------- incidents
  autoIncident(alert) {
    const open = this.incidents.find((i) => i.status !== 'resolved' && i.src === alert.src && alert.ts - i.updated < 30 * 60000);
    if (open) return this.linkAlert(open, alert, 'Alert added automatically');
    return this.createIncident(alert, true);
  }

  createIncident(alert, auto = false) {
    if (alert.incidentId) return this.incidents.find((i) => i.id === alert.incidentId);
    const ts = auto ? alert.ts : Date.now();
    const inc = {
      id: `INC-${String(++this.seq.inc).padStart(4, '0')}`, title: `${alert.title} — ${alert.src || alert.dst}`,
      severity: alert.severity, status: 'open', created: ts, updated: ts, src: alert.src, hosts: [alert.dst].filter(Boolean),
      alertIds: [alert.id], assignee: '', auto,
      timeline: [{ ts, kind: 'created', text: `${auto ? 'Auto-created' : 'Created'} from ${alert.id}: ${alert.title}` }],
    };
    alert.incidentId = inc.id;
    this.incidents.unshift(inc);
    if (!auto) { this.toast(`Incident ${inc.id} created`, 'ok'); this.emit(); }
    return inc;
  }

  linkAlert(inc, alert, text) {
    if (!inc.alertIds.includes(alert.id)) inc.alertIds.push(alert.id);
    if (alert.dst && !inc.hosts.includes(alert.dst)) inc.hosts.push(alert.dst);
    const sr = { low: 1, medium: 2, high: 3, critical: 4 };
    if ((sr[alert.severity] || 0) > (sr[inc.severity] || 0)) inc.severity = alert.severity;
    alert.incidentId = inc.id;
    inc.updated = alert.ts;
    inc.timeline.push({ ts: alert.ts, kind: 'alert', text: `${text}: ${alert.id} ${alert.title}` });
    return inc;
  }

  updateIncident(id, patch, note) {
    const inc = this.incidents.find((i) => i.id === id);
    if (!inc) return;
    const now = Date.now();
    if (patch.status && patch.status !== inc.status) inc.timeline.push({ ts: now, kind: 'status', text: `Status: ${inc.status} → ${patch.status}` });
    if (patch.assignee !== undefined && patch.assignee !== inc.assignee) inc.timeline.push({ ts: now, kind: 'assign', text: patch.assignee ? `Assigned to ${patch.assignee}` : 'Unassigned' });
    Object.assign(inc, patch, { updated: now });
    if (note) inc.timeline.push({ ts: now, kind: 'note', text: note });
    if (patch.status === 'resolved') inc.alertIds.forEach((aid) => { const a = this.alertById.get(aid); if (a) a.status = 'resolved'; });
    this.emit();
  }

  setAlertStatus(id, status) {
    const a = this.alertById.get(id);
    if (!a) return;
    a.status = status;
    const inc = a.incidentId && this.incidents.find((i) => i.id === a.incidentId);
    if (inc) inc.timeline.push({ ts: Date.now(), kind: 'status', text: `${a.id} marked ${status.replace('_', ' ')}` });
    this.emit();
  }

  // ---------------------------------------------------------------- investigation
  investigation(alertId) {
    const a = this.alertById.get(alertId);
    if (!a) return null;
    if (!this.investigations.has(alertId)) this.investigations.set(alertId, { offline: offlineInvestigation(a, this.meta) });
    return this.investigations.get(alertId);
  }

  async runLLM(alertId) {
    const a = this.alertById.get(alertId);
    const inv = this.investigation(alertId);
    if (!a || !inv) return;
    inv.loading = true; inv.error = null; this.emit();
    try {
      inv.llm = await llmInvestigate(a, inv.offline, this.meta, this.settings);
      inv.llmTs = Date.now();
      if (a.status === 'new') a.status = 'investigating';
    } catch (e) {
      inv.error = e.message || String(e);
    } finally {
      inv.loading = false; this.emit();
    }
  }

  // ---------------------------------------------------------------- uploads
  analyzeText(text) {
    return analyzeLines(String(text).split(/\r?\n/));
  }

  importAlerts(result, name = 'upload') {
    const rawOf = (i) => result.events.find((e) => e.idx === i)?.raw;
    const now = Date.now();
    let n = 0;
    for (const a of result.alerts) {
      const host = result.events.find((e) => e.src === a.src)?.host || DEFAULT_HOST.upload;
      const alert = this.logAlert(a, 'upload', now + n, host, rawOf);
      alert.fileName = name;
      this.addAlert(alert);
      n += 1;
    }
    this.toast(`${n} alert(s) imported from ${name}`, 'ok');
    this.emit();
    return n;
  }

  // ---------------------------------------------------------------- settings & ui
  updateSettings(patch) {
    this.settings = { ...this.settings, ...patch };
    const save = { ...this.settings };
    if (!save.rememberKey) save.apiKey = '';
    storage.set(SETTINGS_KEY, save);
    this.emit();
  }

  resetSettings() {
    storage.remove(SETTINGS_KEY);
    this.settings = { ...DEFAULT_SETTINGS, llmModel: { ...DEFAULT_MODELS } };
    this.emit();
  }

  resetSession() {
    this.resetState();
    this.backfill(15);
    this.toast('Session reset', 'ok');
  }

  toast(text, kind = 'info', alertId = null) {
    if (this.quiet) return;
    this.toasts.push({ id: ++this.seq.toast, ts: Date.now(), text, kind, alertId });
    if (this.toasts.length > 4) this.toasts.shift();
  }

  trendSeries(now = Date.now()) {
    const last = Math.floor(now / BUCKET_MS) - 1; // last *completed* 30 s bucket
    const out = [];
    for (let b = last - TREND_BUCKETS + 1; b <= last; b++) {
      out.push(this.trend.get(b) || { t: b * BUCKET_MS, benign: 0, suspicious: 0, malicious: 0, blocked: 0 });
    }
    for (const k of this.trend.keys()) if (k < last - 120) this.trend.delete(k);
    return out;
  }

  windowTotals(now = Date.now(), buckets = 10) {
    const last = Math.floor(now / BUCKET_MS);
    const sum = (from, to) => {
      const s = { total: 0, benign: 0, suspicious: 0, malicious: 0, blocked: 0 };
      for (let b = from; b <= to; b++) {
        const t = this.trend.get(b);
        if (t) for (const k of ['benign', 'suspicious', 'malicious', 'blocked']) { s[k] += t[k]; s.total += t[k]; }
      }
      return s;
    };
    return { cur: sum(last - buckets + 1, last), prev: sum(last - 2 * buckets + 1, last - buckets) };
  }
}

export const engine = new Engine();

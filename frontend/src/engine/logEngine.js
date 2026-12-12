// JavaScript port of core/log_engine.py — log parsing + SIEM correlation rules.
// Keep the two files in sync; scripts/parity_check.mjs compares them on the Loghub logs.

const MONTHS = { Jan: 1, Feb: 2, Mar: 3, Apr: 4, May: 5, Jun: 6, Jul: 7, Aug: 8, Sep: 9, Oct: 10, Nov: 11, Dec: 12 };
const IPV4 = String.raw`\d{1,3}(?:\.\d{1,3}){3}`;

const SYSLOG_RE = /^(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+([^\[:]+?)(?:\[(\d+)\])?:\s?(.*)$/;
const APACHE_RE = /^\[\w{3} (\w{3})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\d{4})\]\s+\[(\w+)\]\s+(.*)$/;
const REPEAT_RE = /^message repeated (\d+) times: \[\s*(.*?)\s*\]$/;

const MESSAGE_RULES = [
  ['failed_login', String.raw`Failed (?:password|none|publickey|keyboard-interactive/pam) for (?<invalid>invalid user )?(?<user>.*?) from (?<ip>IPV4) port \d+`],
  ['invalid_user', String.raw`Invalid user (?<user>.*?) from (?<ip>IPV4)`],
  ['auth_failure', String.raw`PAM (?<n>\d+) more authentication failures?;.*?rhost=(?<rhost>\S+)(?:\s+user=(?<user>\S+))?`],
  ['auth_failure', String.raw`authentication failure;.*?rhost=(?<rhost>\S+)(?:\s+user=(?<user>\S+))?`],
  ['auth_failure', String.raw`Authentication failed from (?<ip>IPV4)`],
  ['auth_failure', String.raw`[Aa]uthentication failed`],
  ['unknown_user', String.raw`check pass; user unknown`],
  ['invalid_user', String.raw`input_userauth_request: invalid user (?<user>.*?) \[preauth\]`],
  ['too_many_failures', String.raw`Too many authentication failures for (?:invalid user )?(?<user>\S+)`],
  ['reverse_dns_mismatch', String.raw`\[(?<ip>IPV4)\] failed - POSSIBLE BREAK-IN ATTEMPT`],
  ['reverse_dns_mismatch', String.raw`Address (?<ip>IPV4) maps to .*POSSIBLE BREAK-IN ATTEMPT`],
  ['login_success', String.raw`Accepted (?:password|publickey|keyboard-interactive/pam) for (?<user>\S+) from (?<ip>IPV4)`],
  ['scan_probe', String.raw`Did not receive identification string from (?<ip>IPV4)`],
  ['scan_probe', String.raw`Bad protocol version identification .* from (?<ip>IPV4)`],
  ['disconnect', String.raw`(?:Received disconnect from|Connection closed by|Disconnected from) (?<ip>IPV4)`],
  ['session_open', String.raw`session opened for user (?<user>\S+)`],
  ['session_close', String.raw`session closed for user (?<user>\S+)`],
  ['service_connect', String.raw`connection from (?<ip>IPV4)`],
  ['web_forbidden', String.raw`\[client (?<ip>IPV4)\] Directory index forbidden`],
  ['web_not_found', String.raw`\[client (?<ip>IPV4)\] File does not exist`],
  ['web_client_error', String.raw`\[client (?<ip>IPV4)\]`],
  ['service_error', String.raw`error state|exited abnormally|Can't find child|child init|\bfailed\b`],
].map(([t, p]) => [t, new RegExp(p.split('IPV4').join(IPV4))]);

export const EVENT_LABEL = {
  failed_login: 'suspicious', invalid_user: 'suspicious', auth_failure: 'suspicious',
  unknown_user: 'suspicious', too_many_failures: 'suspicious', reverse_dns_mismatch: 'suspicious',
  scan_probe: 'suspicious', web_forbidden: 'suspicious', web_not_found: 'suspicious',
  login_success: 'benign', disconnect: 'benign', session_open: 'benign', session_close: 'benign',
  service_connect: 'benign', web_client_error: 'benign', service_error: 'benign', info: 'benign',
};
export const EVENT_TEXT = {
  failed_login: 'Failed login', invalid_user: 'Invalid user', auth_failure: 'Authentication failure',
  unknown_user: 'Unknown user', too_many_failures: 'Too many auth failures', reverse_dns_mismatch: 'Reverse-DNS mismatch',
  scan_probe: 'Scanner probe', web_forbidden: 'Forbidden directory request', web_not_found: 'Missing file request',
  login_success: 'Successful login', disconnect: 'Disconnect', session_open: 'Session opened', session_close: 'Session closed',
  service_connect: 'Service connection', web_client_error: 'Web client error', service_error: 'Service error', info: 'Info',
};
const VERDICT_RANK = { benign: 0, suspicious: 1, malicious: 2 };

export const RULES = {
  SSH_BRUTE_FORCE: { title: 'Brute-force login attempt', verdict: 'malicious', severity: 'high', cooldown: 600, mitre: ['T1110.001 Brute Force: Password Guessing'] },
  PASSWORD_SPRAY: { title: 'Username enumeration / password spraying', verdict: 'malicious', severity: 'high', cooldown: 900, mitre: ['T1110.003 Brute Force: Password Spraying'] },
  ACCOUNT_COMPROMISE: { title: 'Successful login after repeated failures', verdict: 'malicious', severity: 'critical', cooldown: 3600, mitre: ['T1078 Valid Accounts', 'T1110 Brute Force'] },
  REVERSE_DNS_MISMATCH: { title: 'Reverse-DNS mismatch (possible break-in attempt)', verdict: 'suspicious', severity: 'medium', cooldown: 3600, mitre: ['T1595 Active Scanning'] },
  SSH_SCAN: { title: 'SSH service probe / banner scan', verdict: 'suspicious', severity: 'medium', cooldown: 3600, mitre: ['T1046 Network Service Discovery'] },
  WEB_SCAN: { title: 'Web content discovery scan', verdict: 'suspicious', severity: 'medium', cooldown: 900, mitre: ['T1595.003 Active Scanning: Wordlist Scanning'] },
  CONNECTION_BURST: { title: 'Connection burst (possible service scan)', verdict: 'suspicious', severity: 'medium', cooldown: 600, mitre: ['T1046 Network Service Discovery'] },
};
export const THRESHOLDS = {
  brute_60s: 10, brute_600s: 30, spray_users_300s: 5,
  compromise_prior_failures: 5, web_scan_300s: 5, conn_burst_10s: 10,
};

export function detectFormat(line) {
  if (line.startsWith('[')) return 'apache';
  if (line.includes('sshd(pam_unix)') || line.includes('(pam_unix)')) return 'linux';
  if (line.includes(' sshd[')) return 'openssh';
  return 'syslog';
}

export class LogParser {
  constructor(assumeYear = 2000) {
    this.year = assumeYear;
    this.lastMonth = null;
    this.pidSrc = new Map();
    this.idx = 0;
  }

  syslogTs(mon, day, hh, mm, ss) {
    const month = MONTHS[mon] || 1;
    if (this.lastMonth !== null && month < this.lastMonth) this.year += 1;
    this.lastMonth = month;
    return Date.UTC(this.year, month - 1, +day, +hh, +mm, +ss) / 1000;
  }

  parse(rawLine) {
    const line = rawLine.replace(/[\r\n]+$/, '');
    if (!line.trim()) return null;
    const idx = this.idx++;
    const ev = { idx, raw: line, fmt: detectFormat(line), ts: null, host: null, proc: null, pid: null,
      level: null, msg: line, type: 'info', src: null, user: null, n: 1, label: 'benign' };
    let m = APACHE_RE.exec(line);
    if (m) {
      const [, mon, day, hh, mi, ss, yr, level, msg] = m;
      ev.ts = Date.UTC(+yr, (MONTHS[mon] || 1) - 1, +day, +hh, +mi, +ss) / 1000;
      ev.level = level; ev.msg = msg; ev.proc = 'httpd';
    } else {
      m = SYSLOG_RE.exec(line);
      if (m) {
        const [, mon, day, hh, mi, ss, host, proc, pid, msg] = m;
        ev.ts = this.syslogTs(mon, day, hh, mi, ss);
        ev.host = host; ev.proc = proc.trim(); ev.pid = pid ?? null; ev.msg = msg;
      }
    }
    let msg = ev.msg;
    const r = REPEAT_RE.exec(msg);
    if (r) { ev.n = parseInt(r[1], 10); msg = r[2]; }
    for (const [etype, rx] of MESSAGE_RULES) {
      const mm = rx.exec(msg);
      if (!mm) continue;
      ev.type = etype;
      const g = mm.groups || {};
      const src = g.ip || g.rhost;
      if (src) ev.src = src;
      if (g.user) ev.user = g.user.trim() || null;
      if (g.n) ev.n = parseInt(g.n, 10);
      break;
    }
    const key = ev.pid ? `${ev.host}|${ev.proc}|${ev.pid}` : null;
    if (key) {
      if (ev.src) this.pidSrc.set(key, ev.src);
      else if (this.pidSrc.has(key)) ev.src = this.pidSrc.get(key);
    }
    ev.label = EVENT_LABEL[ev.type] || 'benign';
    return ev;
  }
}

const windowSum = (arr, now, w) => arr.reduce((s, [t, n]) => (now - t <= w ? s + n : s), 0);
const PRUNE = [['failA', 3600], ['failB', 3600], ['users', 300], ['web', 300], ['conn', 10], ['recent', 600]];

export class Correlator {
  constructor(thresholds = {}) {
    this.th = { ...THRESHOLDS, ...thresholds };
    this.state = new Map();
    this.seq = 0;
  }

  st(src) {
    if (!this.state.has(src)) this.state.set(src, { failA: [], failB: [], users: [], web: [], conn: [], recent: [], fired: {} });
    return this.state.get(src);
  }

  fire(rule, src, s, now, window, details) {
    const spec = RULES[rule];
    const last = s.fired[rule];
    if (last !== undefined && now - last < spec.cooldown) return null;
    s.fired[rule] = now;
    this.seq += 1;
    const inWin = s.recent.filter(([t]) => now - t <= window);
    return {
      id: `LOG-${String(this.seq).padStart(5, '0')}`, rule, title: spec.title, verdict: spec.verdict,
      severity: spec.severity, src, ts: now,
      start_ts: inWin.length ? Math.min(...inWin.map(([t]) => t)) : now,
      end_ts: now + spec.cooldown, mitre: spec.mitre,
      evidence: inWin.map(([, i]) => i).slice(-40), ...details,
    };
  }

  process(ev) {
    const src = ev.src; const now = ev.ts;
    if (!src || now == null) return [];
    const s = this.st(src);
    for (const [k, w] of PRUNE) { const a = s[k]; while (a.length && now - a[0][0] > w) a.shift(); }
    s.recent.push([now, ev.idx]);
    const t = ev.type; const n = ev.n || 1; const out = []; const th = this.th;
    const push = (a) => { if (a) out.push(a); };
    if (t === 'failed_login') s.failA.push([now, n]);
    else if (t === 'auth_failure' || t === 'too_many_failures') s.failB.push([now, n]);
    if ((t === 'failed_login' || t === 'invalid_user' || t === 'auth_failure') && ev.user) s.users.push([now, ev.user]);

    if (t === 'failed_login' || t === 'auth_failure' || t === 'too_many_failures') {
      const f60 = Math.max(windowSum(s.failA, now, 60), windowSum(s.failB, now, 60));
      const f600 = Math.max(windowSum(s.failA, now, 600), windowSum(s.failB, now, 600));
      if (f60 >= th.brute_60s || f600 >= th.brute_600s) {
        const fast = f60 >= th.brute_60s;
        const users = [...new Set(s.users.map(([, u]) => u))].sort();
        push(this.fire('SSH_BRUTE_FORCE', src, s, now, fast ? 60 : 600, {
          count: fast ? f60 : f600, window: fast ? 60 : 600, failures_60s: f60, failures_600s: f600, users: users.slice(0, 12) }));
      }
    }
    if (t === 'failed_login' || t === 'invalid_user' || t === 'auth_failure') {
      const users = [...new Set(s.users.map(([, u]) => u))];
      if (users.length >= th.spray_users_300s) {
        push(this.fire('PASSWORD_SPRAY', src, s, now, 300, { count: users.length, window: 300, users: users.sort().slice(0, 12) }));
      }
    }
    if (t === 'login_success') {
      const prior = Math.max(windowSum(s.failA, now, 3600), windowSum(s.failB, now, 3600));
      if (prior >= th.compromise_prior_failures) {
        push(this.fire('ACCOUNT_COMPROMISE', src, s, now, 3600, { count: prior, window: 3600, users: ev.user ? [ev.user] : [] }));
      }
    }
    if (t === 'reverse_dns_mismatch') push(this.fire('REVERSE_DNS_MISMATCH', src, s, now, 60, { count: 1, window: 60, users: [] }));
    if (t === 'scan_probe') push(this.fire('SSH_SCAN', src, s, now, 60, { count: 1, window: 60, users: [] }));
    if (t === 'web_forbidden' || t === 'web_not_found') {
      s.web.push([now, 1]);
      const c = windowSum(s.web, now, 300);
      if (c >= th.web_scan_300s) push(this.fire('WEB_SCAN', src, s, now, 300, { count: c, window: 300, users: [] }));
    }
    if (t === 'service_connect') {
      s.conn.push([now, 1]);
      const c = windowSum(s.conn, now, 10);
      if (c >= th.conn_burst_10s) push(this.fire('CONNECTION_BURST', src, s, now, 10, { count: c, window: 10, users: [] }));
    }
    return out;
  }
}

export function labelEvents(events, alerts) {
  const bySrc = new Map();
  for (const a of alerts) { if (!bySrc.has(a.src)) bySrc.set(a.src, []); bySrc.get(a.src).push(a); }
  for (const ev of events) {
    let best = ev.label; ev.alert_rule = null;
    for (const a of bySrc.get(ev.src) || []) {
      if (ev.ts != null && a.start_ts <= ev.ts && ev.ts <= a.end_ts && VERDICT_RANK[a.verdict] > VERDICT_RANK[best]) {
        best = a.verdict; ev.alert_rule = a.rule;
      }
    }
    ev.final_label = best;
  }
}

export function analyzeLines(lines, assumeYear = 2000, thresholds) {
  const parser = new LogParser(assumeYear); const corr = new Correlator(thresholds);
  const events = []; const alerts = [];
  for (const line of lines) {
    const ev = parser.parse(line);
    if (!ev) continue;
    events.push(ev);
    alerts.push(...corr.process(ev));
  }
  labelEvents(events, alerts);
  const byLabel = { benign: 0, suspicious: 0, malicious: 0 };
  for (const e of events) byLabel[e.final_label] += 1;
  return { events, alerts, stats: { lines: events.length, alerts: alerts.length, by_label: byLabel } };
}

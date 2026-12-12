// Offline analyst: a deterministic, explainable investigation used when no LLM is configured
// (and as grounding facts that are sent to the LLM). Mirrors core/analyst.py.
import { isInternal } from './util.js';

export const ACTIONS = {
  block_ip: { label: 'Block IP', cmd: (t) => `iptables -I INPUT -s ${t} -j DROP` },
  isolate_host: { label: 'Isolate endpoint', cmd: (t) => `edr isolate --host ${t}   # via your EDR/NAC` },
  notify_admin: { label: 'Notify administrator', cmd: (t) => `notify --channel soc-oncall --msg "${t}"` },
  watchlist: { label: 'Add to watchlist', cmd: (t) => `siem watchlist add ${t}` },
  lock_account: { label: 'Lock account', cmd: (t) => `passwd -l ${t} && pkill -KILL -u ${t}` },
  rate_limit: { label: 'Rate-limit service', cmd: (t) => `iptables -A INPUT -d ${t} -p tcp --syn -m limit --limit 50/s --limit-burst 100 -j ACCEPT` },
  no_action: { label: 'No action needed', cmd: () => '' },
};

const VERDICT_BASE = { benign: 5, suspicious: 45, malicious: 70 };
const SEV_BONUS = { info: 0, low: 0, medium: 5, high: 15, critical: 25 };
export const riskScore = (verdict, severity, conf = 0.8) =>
  Math.min(100, Math.round((VERDICT_BASE[verdict] ?? 30) + (SEV_BONUS[severity] ?? 0) * (0.5 + conf / 2)));

const F = (meta, x, name) => {
  const i = meta.features.indexOf(name);
  const v = x[i];
  return typeof v === 'string' ? v : Number(v);
};
const r2 = (v) => (Number.isInteger(v) ? v : Number(v).toFixed(2));

/** Short title + one-line narrative for a network event, from its category and raw features. */
export function describeNetwork(meta, x, category) {
  const f = (n) => F(meta, x, n);
  const proto = f('protocol_type'); const service = f('service');
  if (category === 'DoS') {
    if (f('serror_rate') >= 0.8 || f('dst_host_serror_rate') >= 0.8)
      return { title: 'SYN flood (denial of service)', narrative: `Most connections are half-open (SYN error rate ${pct2(f('serror_rate'))}), with ${f('count')} connections to the same host in 2 seconds — a SYN-flood pattern that exhausts the target's connection table.` };
    if (f('wrong_fragment') > 0)
      return { title: 'Malformed-fragment attack', narrative: `${f('wrong_fragment')} malformed IP fragments were sent; overlapping/oversized fragments (teardrop / ping-of-death style) aim to crash the target's network stack.` };
    if (proto === 'icmp' && f('count') > 100)
      return { title: 'ICMP flood', narrative: `${f('count')} ICMP packets to the same host within 2 seconds — an ICMP (smurf-style) flood.` };
    if (f('src_bytes') > 20000)
      return { title: `Resource-exhaustion requests on ${service}`, narrative: `Oversized requests (${f('src_bytes')} bytes) against ${service} that tie up the service (back / apache2-style application DoS).` };
    return { title: 'Denial-of-service traffic', narrative: `Traffic volume and error pattern (${f('count')} connections in 2 s, ${pct2(f('rerror_rate'))} rejected) are consistent with a denial-of-service attempt.` };
  }
  if (category === 'Probe') {
    if (proto === 'icmp' || service === 'eco_i' || service === 'ecr_i')
      return { title: 'Host sweep (ping sweep)', narrative: 'ICMP echo traffic spread across many destination hosts — the attacker is mapping which machines are alive.' };
    if (f('rerror_rate') >= 0.5 || f('diff_srv_rate') >= 0.5 || f('dst_host_diff_srv_rate') >= 0.5 || f('dst_host_rerror_rate') >= 0.5)
      return { title: 'Port scan', narrative: `Connections are spread over many different services (${pct2(Math.max(f('diff_srv_rate'), f('dst_host_diff_srv_rate')))} different-service rate) and many are refused — a classic port scan.` };
    return { title: 'Network reconnaissance', narrative: 'Probing pattern across hosts and services consistent with reconnaissance before an attack.' };
  }
  if (category === 'R2L') {
    if (f('num_failed_logins') > 0)
      return { title: `Password guessing on ${service}`, narrative: `${f('num_failed_logins')} failed login attempt(s) in a single ${service} session — remote password guessing.` };
    if (f('is_guest_login') > 0)
      return { title: 'Anonymous FTP abuse', narrative: 'A guest/anonymous login was used to move files — typical of warez-style abuse of an FTP server.' };
    if (service === 'private' || service === 'snmp')
      return { title: 'SNMP community-string guessing', narrative: 'SNMP requests from an outside host — possible guessing of SNMP community strings to read or change device settings.' };
    if (f('hot') > 0)
      return { title: `Suspicious remote session on ${service}`, narrative: `${f('hot')} sensitive indicator(s) (system files / commands) were touched during a remote ${service} session.` };
    return { title: `Unauthorized remote access attempt (${service})`, narrative: `Remote ${service} activity from an external host that does not match normal usage.` };
  }
  if (category === 'U2R') {
    if (f('root_shell') > 0)
      return { title: 'Privilege escalation — root shell obtained', narrative: 'A root shell was obtained from a normal user session — the attacker has escalated to administrator rights.' };
    return { title: 'Privilege escalation attempt', narrative: `Privileged operations (root ops: ${f('num_root')}, files created: ${f('num_file_creations')}, shells: ${f('num_shells')}) from a user session suggest an exploit such as a buffer overflow or rootkit.` };
  }
  return { title: `Normal ${proto}/${service} traffic`, narrative: 'Connection features are within normal baselines.' };
}
const pct2 = (v) => `${Math.round(100 * Number(v))}%`;

const KEY_FLAGS = ['root_shell', 'su_attempted', 'num_failed_logins', 'wrong_fragment', 'land', 'urgent', 'num_file_creations', 'num_shells', 'is_guest_login', 'num_root', 'num_compromised'];
const RATE = /rate$/;

/** Features whose value is unusual compared with normal (benign) training traffic. */
export function indicators(meta, x, limit = 5) {
  const out = [];
  meta.features.forEach((name, i) => {
    const b = meta.baseline[name];
    if (!b) return;
    const v = Number(x[i]);
    let score = 0;
    if (KEY_FLAGS.includes(name)) { if (v > b.p99) score = 3 + v; }
    else if (RATE.test(name)) { score = v > b.p95 + 0.15 ? (v - b.mean) * 3 : 0; }
    else if (v > b.p99 && v > 0) score = 1 + Math.log10(1 + (v - b.p50) / Math.max(1, b.p95 - b.p50));
    if (score > 0) out.push({ feature: name, value: v, p95: b.p95, score, desc: meta.feature_descriptions[name] || name });
  });
  return out.sort((a, b) => b.score - a.score).slice(0, limit);
}

function networkActions(alert) {
  const { category, src, dst, dstIp, severity } = alert;
  const a = [];
  if (category === 'DoS') a.push(['block_ip', src, 'Drop the flood at the perimeter'], ['rate_limit', dstIp || dst, 'Protect the target service while the attack lasts']);
  if (category === 'Probe') a.push(['watchlist', src, 'Track follow-up activity from this scanner'], ['block_ip', src, 'Stop further reconnaissance']);
  if (category === 'R2L') a.push(['block_ip', src, 'Cut the remote attacker off'], ['notify_admin', `Remote intrusion attempt on ${dst} from ${src}`, 'Check the target for successful logins']);
  if (category === 'U2R') a.push(['isolate_host', dst, 'Contain a host that may already be compromised'], ['block_ip', src, 'Cut the attacker off'], ['notify_admin', `Privilege escalation on ${dst}`, 'Start incident response / forensics']);
  if (severity === 'critical' && !a.some(([t]) => t === 'notify_admin')) a.push(['notify_admin', `Critical alert on ${dst}`, 'Critical severity']);
  if (isInternal(src)) {
    // Never firewall an internal machine automatically: it may be a misclassified legitimate host.
    return [['watchlist', src, 'Internal source — verify the host before blocking'], ...a.filter(([t]) => t !== 'block_ip' && t !== 'watchlist')];
  }
  return a;
}

function logActions(alert) {
  const { rule, src, users = [], host } = alert;
  if (rule === 'SSH_BRUTE_FORCE') return [['block_ip', src, 'Stop the password-guessing campaign'], ['notify_admin', `SSH brute force from ${src}`, 'Verify no account was compromised']];
  if (rule === 'PASSWORD_SPRAY') return [['block_ip', src, 'Stop username enumeration'], ['watchlist', src, 'Watch for logins from this source']];
  if (rule === 'ACCOUNT_COMPROMISE') return [['isolate_host', host || 'server', 'Contain the possibly compromised server'], ...(users[0] ? [['lock_account', users[0], 'Password was likely guessed']] : []), ['block_ip', src, 'Cut the attacker off'], ['notify_admin', `Possible account compromise from ${src}`, 'Critical incident']];
  if (rule === 'WEB_SCAN' || rule === 'CONNECTION_BURST') return [['watchlist', src, 'Track the scanner'], ['block_ip', src, 'Block if scanning continues']];
  return [['watchlist', src, 'Weak signal on its own — watch for follow-up activity']];
}

const LOG_SUMMARY = {
  SSH_BRUTE_FORCE: (a) => `Source ${a.src} made ${a.count} failed login attempts within ${a.window} seconds${a.users?.length ? ` against ${a.users.slice(0, 4).join(', ')}${a.users.length > 4 ? '…' : ''}` : ''}. That rate is far above normal user behaviour and indicates an automated brute-force attack. Recommended response: block the IP and notify the administrator.`,
  PASSWORD_SPRAY: (a) => `Source ${a.src} tried ${a.count} different usernames in 5 minutes (${(a.users || []).slice(0, 5).join(', ')}…). Trying many accounts with few passwords is username enumeration / password spraying. Recommended response: block the IP and watch for any successful login.`,
  ACCOUNT_COMPROMISE: (a) => `A login${a.users?.[0] ? ` for "${a.users[0]}"` : ''} succeeded from ${a.src} after ${a.count} failed attempts in the previous hour. The attacker may have guessed the password — treat the account and server as compromised. Recommended response: isolate the server, lock the account, block the IP and notify the administrator.`,
  REVERSE_DNS_MISMATCH: (a) => `${a.src}'s reverse DNS name does not map back to its address, which sshd flags as a possible break-in attempt. On its own this is weak evidence; watch for follow-up failed logins from the same source.`,
  SSH_SCAN: (a) => `${a.src} opened an SSH connection without sending an identification string — typical of port scanners and banner grabbers mapping exposed services.`,
  WEB_SCAN: (a) => `${a.src} requested ${a.count} forbidden or missing paths within 5 minutes — automated content discovery looking for exposed files.`,
  CONNECTION_BURST: (a) => `${a.src} opened ${a.count} connections within ${a.window} seconds — a burst consistent with service scanning or a misbehaving client.`,
};

export function offlineInvestigation(alert, meta) {
  if (alert.source === 'network') {
    const d = describeNetwork(meta, alert.features, alert.category);
    const ind = indicators(meta, alert.features);
    const p = alert.probs;
    const cats = meta.categories;
    const top = (arr) => { const i = arr.indexOf(Math.max(...arr)); return `${cats[i]} ${Math.round(arr[i] * 100)}%`; };
    const reasoning = [d.narrative];
    ind.slice(0, 4).forEach((i) => reasoning.push(`${cap(i.desc)}: ${r2(i.value)} (normal traffic ≤ ${r2(i.p95)})`));
    reasoning.push(p.agree
      ? `Both models agree — Random Forest: ${top(p.rf)}, XGBoost: ${top(p.xgb)}.`
      : `Models disagree — Random Forest: ${top(p.rf)}, XGBoost: ${top(p.xgb)}. Treat as uncertain and review manually.`);
    const verdict = alert.verdict;
    const summary = verdict === 'benign'
      ? `This connection matches normal traffic baselines (${Math.round(alert.confidence * 100)}% confidence). No action is needed.`
      : `${d.narrative} The ML ensemble classifies it as ${meta.category_info[alert.category]?.label.toLowerCase() || alert.category} with ${Math.round(alert.confidence * 100)}% confidence. Recommended response: ${networkActions(alert).map(([t, target]) => `${ACTIONS[t].label.toLowerCase()} (${short(target)})`).join(', ')}.`;
    return {
      analyst: 'offline', verdict, confidence: alert.confidence, risk: riskScore(verdict, alert.severity, alert.confidence),
      headline: d.title, summary, reasoning, indicators: ind,
      mitre: meta.category_info[alert.category]?.mitre || [],
      actions: networkActions(alert).map(([type, target, why]) => ({ type, target, why })),
    };
  }
  const fn = LOG_SUMMARY[alert.rule];
  const reasoning = [
    `Correlation rule ${alert.rule} fired on ${alert.count} event(s) from ${alert.src} within ${alert.window}s.`,
    ...(alert.users?.length ? [`Accounts targeted: ${alert.users.join(', ')}.`] : []),
    ...(alert.rule === 'SSH_BRUTE_FORCE' && alert.users?.includes('root') ? ['The privileged "root" account was targeted, which raises the impact of a successful guess.'] : []),
    `Evidence: ${(alert.evidenceLines || alert.evidence || []).length} log line(s) from ${alert.source}.`,
  ];
  return {
    analyst: 'offline', verdict: alert.verdict, confidence: alert.confidence, risk: riskScore(alert.verdict, alert.severity, alert.confidence),
    headline: alert.title, summary: fn ? fn(alert) : alert.title, reasoning, indicators: [],
    mitre: alert.mitre || [], actions: logActions(alert).map(([type, target, why]) => ({ type, target, why })),
  };
}
const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
const short = (s) => (String(s).length > 40 ? `${String(s).slice(0, 37)}…` : s);

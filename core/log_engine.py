"""Log processing and SIEM-style correlation for raw system logs.

Supported formats (auto-detected per line):
  * syslog / OpenSSH  -> "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for ..."
  * Linux syslog      -> "Jun 14 15:16:01 combo sshd(pam_unix)[19939]: authentication failure; ..."
  * Apache error log  -> "[Sun Dec 04 04:47:44 2005] [error] [client 1.2.3.4] Directory index forbidden ..."

Each line becomes an *event* (type, source IP, user, line-level label). A
correlation engine then looks at events per source over sliding time windows
and raises *alerts* (brute force, password spraying, account compromise, ...).

The same logic is mirrored in frontend/src/engine/logEngine.js so the browser
and the Python backend give the same answers (checked by scripts/parity_check.py).
"""
from __future__ import annotations

import re
from collections import defaultdict, deque
from datetime import datetime, timezone

MONTHS = {m: i + 1 for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}
IPV4 = r"\d{1,3}(?:\.\d{1,3}){3}"
IP_ONLY = re.compile(rf"^{IPV4}$")

SYSLOG_RE = re.compile(
    r"^(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+([^\[:]+?)(?:\[(\d+)\])?:\s?(.*)$")
APACHE_RE = re.compile(
    r"^\[\w{3} (\w{3})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\d{4})\]\s+\[(\w+)\]\s+(.*)$")
REPEAT_RE = re.compile(r"^message repeated (\d+) times: \[\s*(.*?)\s*\]$")

# (event_type, pattern) - first match wins.
MESSAGE_RULES = [
    ("failed_login", r"Failed (?:password|none|publickey|keyboard-interactive/pam) for (?P<invalid>invalid user )?(?P<user>.*?) from (?P<ip>IPV4) port \d+"),
    ("invalid_user", r"Invalid user (?P<user>.*?) from (?P<ip>IPV4)"),
    ("auth_failure", r"PAM (?P<n>\d+) more authentication failures?;.*?rhost=(?P<rhost>\S+)(?:\s+user=(?P<user>\S+))?"),
    ("auth_failure", r"authentication failure;.*?rhost=(?P<rhost>\S+)(?:\s+user=(?P<user>\S+))?"),
    ("auth_failure", r"Authentication failed from (?P<ip>IPV4)"),
    ("auth_failure", r"[Aa]uthentication failed"),
    ("unknown_user", r"check pass; user unknown"),
    ("invalid_user", r"input_userauth_request: invalid user (?P<user>.*?) \[preauth\]"),
    ("too_many_failures", r"Too many authentication failures for (?:invalid user )?(?P<user>\S+)"),
    ("reverse_dns_mismatch", r"\[(?P<ip>IPV4)\] failed - POSSIBLE BREAK-IN ATTEMPT"),
    ("reverse_dns_mismatch", r"Address (?P<ip>IPV4) maps to .*POSSIBLE BREAK-IN ATTEMPT"),
    ("login_success", r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>IPV4)"),
    ("scan_probe", r"Did not receive identification string from (?P<ip>IPV4)"),
    ("scan_probe", r"Bad protocol version identification .* from (?P<ip>IPV4)"),
    ("disconnect", r"(?:Received disconnect from|Connection closed by|Disconnected from) (?P<ip>IPV4)"),
    ("session_open", r"session opened for user (?P<user>\S+)"),
    ("session_close", r"session closed for user (?P<user>\S+)"),
    ("service_connect", r"connection from (?P<ip>IPV4)"),
    ("web_forbidden", r"\[client (?P<ip>IPV4)\] Directory index forbidden"),
    ("web_not_found", r"\[client (?P<ip>IPV4)\] File does not exist"),
    ("web_client_error", r"\[client (?P<ip>IPV4)\]"),
    ("service_error", r"error state|exited abnormally|Can't find child|child init|\bfailed\b"),
]
COMPILED_RULES = [(t, re.compile(p.replace("IPV4", IPV4))) for t, p in MESSAGE_RULES]

EVENT_LABEL = {
    "failed_login": "suspicious", "invalid_user": "suspicious",
    "auth_failure": "suspicious", "unknown_user": "suspicious",
    "too_many_failures": "suspicious", "reverse_dns_mismatch": "suspicious",
    "scan_probe": "suspicious", "web_forbidden": "suspicious",
    "web_not_found": "suspicious",
    "login_success": "benign", "disconnect": "benign", "session_open": "benign",
    "session_close": "benign", "service_connect": "benign",
    "web_client_error": "benign", "service_error": "benign", "info": "benign",
}
VERDICT_RANK = {"benign": 0, "suspicious": 1, "malicious": 2}

RULES = {
    "SSH_BRUTE_FORCE": dict(title="Brute-force login attempt", verdict="malicious", severity="high",
                            cooldown=600, mitre=["T1110.001 Brute Force: Password Guessing"]),
    "PASSWORD_SPRAY": dict(title="Username enumeration / password spraying", verdict="malicious", severity="high",
                           cooldown=900, mitre=["T1110.003 Brute Force: Password Spraying"]),
    "ACCOUNT_COMPROMISE": dict(title="Successful login after repeated failures", verdict="malicious", severity="critical",
                               cooldown=3600, mitre=["T1078 Valid Accounts", "T1110 Brute Force"]),
    "REVERSE_DNS_MISMATCH": dict(title="Reverse-DNS mismatch (possible break-in attempt)", verdict="suspicious", severity="medium",
                                 cooldown=3600, mitre=["T1595 Active Scanning"]),
    "SSH_SCAN": dict(title="SSH service probe / banner scan", verdict="suspicious", severity="medium",
                     cooldown=3600, mitre=["T1046 Network Service Discovery"]),
    "WEB_SCAN": dict(title="Web content discovery scan", verdict="suspicious", severity="medium",
                     cooldown=900, mitre=["T1595.003 Active Scanning: Wordlist Scanning"]),
    "CONNECTION_BURST": dict(title="Connection burst (possible service scan)", verdict="suspicious", severity="medium",
                             cooldown=600, mitre=["T1046 Network Service Discovery"]),
}
THRESHOLDS = {
    "brute_60s": 10, "brute_600s": 30, "spray_users_300s": 5,
    "compromise_prior_failures": 5, "web_scan_300s": 5, "conn_burst_10s": 10,
}


def detect_format(line: str) -> str:
    if line.startswith("["):
        return "apache"
    if "sshd(pam_unix)" in line or "(pam_unix)" in line:
        return "linux"
    if " sshd[" in line:
        return "openssh"
    return "syslog"


class LogParser:
    """Stateful line parser (keeps year roll-over and pid -> source IP memory)."""

    def __init__(self, assume_year: int = 2000):
        self.year = assume_year
        self.last_month = None
        self.pid_src: dict[str, str] = {}
        self.idx = 0

    def _syslog_ts(self, mon: str, day: str, hh: str, mm: str, ss: str) -> float:
        month = MONTHS.get(mon, 1)
        if self.last_month is not None and month < self.last_month:
            self.year += 1  # Dec -> Jan roll-over
        self.last_month = month
        dt = datetime(self.year, month, int(day), int(hh), int(mm), int(ss), tzinfo=timezone.utc)
        return dt.timestamp()

    def parse(self, line: str) -> dict | None:
        line = line.rstrip("\r\n")
        if not line.strip():
            return None
        idx = self.idx
        self.idx += 1
        fmt = detect_format(line)
        ev = {"idx": idx, "raw": line, "fmt": fmt, "ts": None, "host": None, "proc": None,
              "pid": None, "level": None, "msg": line, "type": "info", "src": None,
              "user": None, "n": 1, "label": "benign"}
        m = APACHE_RE.match(line)
        if m:
            mon, day, hh, mi, ss, yr, level, msg = m.groups()
            dt = datetime(int(yr), MONTHS.get(mon, 1), int(day), int(hh), int(mi), int(ss), tzinfo=timezone.utc)
            ev.update(ts=dt.timestamp(), level=level, msg=msg, proc="httpd")
        else:
            m = SYSLOG_RE.match(line)
            if m:
                mon, day, hh, mi, ss, host, proc, pid, msg = m.groups()
                ev.update(ts=self._syslog_ts(mon, day, hh, mi, ss), host=host,
                          proc=proc.strip(), pid=pid, msg=msg)
        msg = ev["msg"]
        r = REPEAT_RE.match(msg)
        if r:
            ev["n"] = int(r.group(1))
            msg = r.group(2)
        for etype, rx in COMPILED_RULES:
            mm = rx.search(msg)
            if not mm:
                continue
            ev["type"] = etype
            g = mm.groupdict()
            src = g.get("ip") or g.get("rhost")
            if src:
                ev["src"] = src
            if g.get("user"):
                ev["user"] = g["user"].strip() or None
            if g.get("n"):
                ev["n"] = int(g["n"])
            break
        key = f"{ev['host']}|{ev['proc']}|{ev['pid']}" if ev["pid"] else None
        if key:
            if ev["src"]:
                self.pid_src[key] = ev["src"]
            elif key in self.pid_src:
                ev["src"] = self.pid_src[key]
        ev["label"] = EVENT_LABEL.get(ev["type"], "benign")
        return ev


def _window_sum(dq: deque, now: float, window: float) -> int:
    return sum(n for t, n in dq if now - t <= window)


class Correlator:
    """Sliding-window correlation rules per source."""

    def __init__(self, thresholds: dict | None = None):
        self.th = dict(THRESHOLDS, **(thresholds or {}))
        self.state: dict[str, dict] = defaultdict(lambda: {
            "fail_a": deque(), "fail_b": deque(), "users": deque(), "web": deque(),
            "conn": deque(), "recent": deque(), "fired": {}})
        self.alert_seq = 0

    def _prune(self, s: dict, now: float):
        for k, win in (("fail_a", 3600), ("fail_b", 3600), ("users", 300), ("web", 300),
                       ("conn", 10), ("recent", 600)):
            dq = s[k]
            while dq and now - dq[0][0] > win:
                dq.popleft()

    def _fire(self, rule: str, src: str, s: dict, now: float, window: float, details: dict) -> dict | None:
        spec = RULES[rule]
        last = s["fired"].get(rule)
        if last is not None and now - last < spec["cooldown"]:
            return None
        s["fired"][rule] = now
        self.alert_seq += 1
        evidence = [i for t, i in s["recent"] if now - t <= window][-40:]
        start = min((t for t, i in s["recent"] if now - t <= window), default=now)
        return {"id": f"LOG-{self.alert_seq:05d}", "rule": rule, "title": spec["title"],
                "verdict": spec["verdict"], "severity": spec["severity"], "src": src,
                "ts": now, "start_ts": start, "end_ts": now + spec["cooldown"],
                "mitre": spec["mitre"], "evidence": evidence, **details}

    def process(self, ev: dict) -> list[dict]:
        src, now = ev.get("src"), ev.get("ts")
        if not src or now is None:
            return []
        s = self.state[src]
        self._prune(s, now)
        s["recent"].append((now, ev["idx"]))
        t, n, out = ev["type"], ev.get("n", 1), []
        th = self.th
        if t == "failed_login":
            s["fail_a"].append((now, n))
        elif t in ("auth_failure", "too_many_failures"):
            s["fail_b"].append((now, n))
        if t in ("failed_login", "invalid_user", "auth_failure") and ev.get("user"):
            s["users"].append((now, ev["user"]))

        if t in ("failed_login", "auth_failure", "too_many_failures"):
            f60 = max(_window_sum(s["fail_a"], now, 60), _window_sum(s["fail_b"], now, 60))
            f600 = max(_window_sum(s["fail_a"], now, 600), _window_sum(s["fail_b"], now, 600))
            if f60 >= th["brute_60s"] or f600 >= th["brute_600s"]:
                users = sorted({u for _, u in s["users"]})
                a = self._fire("SSH_BRUTE_FORCE", src, s, now, 600 if f60 < th["brute_60s"] else 60,
                               {"count": f60 if f60 >= th["brute_60s"] else f600,
                                "window": 60 if f60 >= th["brute_60s"] else 600,
                                "failures_60s": f60, "failures_600s": f600, "users": users[:12]})
                if a:
                    out.append(a)
        if t in ("failed_login", "invalid_user", "auth_failure"):
            users = {u for _, u in s["users"]}
            if len(users) >= th["spray_users_300s"]:
                a = self._fire("PASSWORD_SPRAY", src, s, now, 300,
                               {"count": len(users), "window": 300, "users": sorted(users)[:12]})
                if a:
                    out.append(a)
        if t == "login_success":
            prior = max(_window_sum(s["fail_a"], now, 3600), _window_sum(s["fail_b"], now, 3600))
            if prior >= th["compromise_prior_failures"]:
                a = self._fire("ACCOUNT_COMPROMISE", src, s, now, 3600,
                               {"count": prior, "window": 3600, "users": [ev.get("user")] if ev.get("user") else []})
                if a:
                    out.append(a)
        if t == "reverse_dns_mismatch":
            a = self._fire("REVERSE_DNS_MISMATCH", src, s, now, 60, {"count": 1, "window": 60, "users": []})
            if a:
                out.append(a)
        if t == "scan_probe":
            a = self._fire("SSH_SCAN", src, s, now, 60, {"count": 1, "window": 60, "users": []})
            if a:
                out.append(a)
        if t in ("web_forbidden", "web_not_found"):
            s["web"].append((now, 1))
            c = _window_sum(s["web"], now, 300)
            if c >= th["web_scan_300s"]:
                a = self._fire("WEB_SCAN", src, s, now, 300, {"count": c, "window": 300, "users": []})
                if a:
                    out.append(a)
        if t == "service_connect":
            s["conn"].append((now, 1))
            c = _window_sum(s["conn"], now, 10)
            if c >= th["conn_burst_10s"]:
                a = self._fire("CONNECTION_BURST", src, s, now, 10, {"count": c, "window": 10, "users": []})
                if a:
                    out.append(a)
        return out


def analyze_lines(lines, assume_year: int = 2000, thresholds: dict | None = None) -> dict:
    """Batch-analyze log lines. Returns events (with correlated labels), alerts and stats."""
    parser, corr = LogParser(assume_year), Correlator(thresholds)
    events, alerts = [], []
    for line in lines:
        ev = parser.parse(line)
        if ev is None:
            continue
        events.append(ev)
        alerts.extend(corr.process(ev))
    label_events(events, alerts)
    stats = {"lines": len(events), "alerts": len(alerts),
             "by_label": {k: sum(1 for e in events if e["final_label"] == k) for k in VERDICT_RANK},
             "by_rule": {r: sum(1 for a in alerts if a["rule"] == r) for r in RULES}}
    return {"events": events, "alerts": alerts, "stats": stats}


def label_events(events: list[dict], alerts: list[dict]) -> None:
    """Final label = max(line label, verdict of any alert on the same source covering the line)."""
    by_src = defaultdict(list)
    for a in alerts:
        by_src[a["src"]].append(a)
    for ev in events:
        best = ev["label"]
        ev["alert_rule"] = None
        for a in by_src.get(ev.get("src"), []):
            if ev["ts"] is not None and a["start_ts"] <= ev["ts"] <= a["end_ts"]:
                if VERDICT_RANK[a["verdict"]] > VERDICT_RANK[best]:
                    best = a["verdict"]
                    ev["alert_rule"] = a["rule"]
        ev["final_label"] = best

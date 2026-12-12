"""Offline analyst (Python twin of frontend/src/engine/analyst.js).

Produces an explainable investigation without an LLM, and is used as grounding
context and as the fallback when the LLM is not configured or fails.
"""
from __future__ import annotations

import ipaddress
import math

from core.schema import CATEGORY_INFO, FEATURE_DESCRIPTIONS, FEATURES

ACTION_COMMANDS = {
    "block_ip": "iptables -I INPUT -s {t} -j DROP",
    "isolate_host": "edr isolate --host {t}",
    "notify_admin": 'notify --channel soc-oncall --msg "{t}"',
    "watchlist": "siem watchlist add {t}",
    "lock_account": "passwd -l {t}",
    "rate_limit": "iptables -A INPUT -d {t} -p tcp --syn -m limit --limit 50/s --limit-burst 100 -j ACCEPT",
    "no_action": "",
}
KEY_FLAGS = {"root_shell", "su_attempted", "num_failed_logins", "wrong_fragment", "land", "urgent",
             "num_file_creations", "num_shells", "is_guest_login", "num_root", "num_compromised"}
VERDICT_BASE = {"benign": 5, "suspicious": 45, "malicious": 70}
SEV_BONUS = {"info": 0, "low": 0, "medium": 5, "high": 15, "critical": 25}


def risk_score(verdict: str, severity: str, conf: float = 0.8) -> int:
    return min(100, round(VERDICT_BASE.get(verdict, 30) + SEV_BONUS.get(severity, 0) * (0.5 + conf / 2)))


INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "::1/128")]


def is_internal(ip: str | None) -> bool:
    """RFC 1918 / loopback / link-local. (ipaddress.is_private would also include documentation ranges.)"""
    try:
        addr = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return any(addr in n for n in INTERNAL_NETS if n.version == addr.version)


def describe_network(row: dict, category: str) -> tuple[str, str]:
    f = lambda k: row.get(k, 0)  # noqa: E731
    num = lambda k: float(f(k) or 0)  # noqa: E731
    proto, service = f("protocol_type"), f("service")
    if category == "DoS":
        if num("serror_rate") >= 0.8 or num("dst_host_serror_rate") >= 0.8:
            return "SYN flood (denial of service)", (f"Most connections are half-open (SYN error rate {num('serror_rate'):.0%}), "
                                                     f"with {num('count'):.0f} connections to the same host in 2 seconds.")
        if num("wrong_fragment") > 0:
            return "Malformed-fragment attack", f"{num('wrong_fragment'):.0f} malformed IP fragments aimed at crashing the network stack."
        if proto == "icmp" and num("count") > 100:
            return "ICMP flood", f"{num('count'):.0f} ICMP packets to the same host within 2 seconds."
        if num("src_bytes") > 20000:
            return f"Resource-exhaustion requests on {service}", f"Oversized requests ({num('src_bytes'):.0f} bytes) that tie up {service}."
        return "Denial-of-service traffic", "Traffic volume and error pattern consistent with a denial-of-service attempt."
    if category == "Probe":
        if proto == "icmp" or service in ("eco_i", "ecr_i"):
            return "Host sweep (ping sweep)", "ICMP echo traffic spread across many hosts to map live machines."
        if max(num("rerror_rate"), num("diff_srv_rate"), num("dst_host_diff_srv_rate"), num("dst_host_rerror_rate")) >= 0.5:
            return "Port scan", "Connections spread over many different services, many of them refused — a port scan."
        return "Network reconnaissance", "Probing pattern consistent with reconnaissance."
    if category == "R2L":
        if num("num_failed_logins") > 0:
            return f"Password guessing on {service}", f"{num('num_failed_logins'):.0f} failed login(s) in one {service} session."
        if num("is_guest_login") > 0:
            return "Anonymous FTP abuse", "A guest/anonymous login was used to move files."
        if service in ("private", "snmp"):
            return "SNMP community-string guessing", "SNMP requests from an outside host."
        return f"Unauthorized remote access attempt ({service})", f"Remote {service} activity that does not match normal usage."
    if category == "U2R":
        if num("root_shell") > 0:
            return "Privilege escalation — root shell obtained", "A root shell was obtained from a user session."
        return "Privilege escalation attempt", "Privileged operations from a user session suggest an exploit."
    return f"Normal {proto}/{service} traffic", "Connection features are within normal baselines."


def indicators(row: dict, baseline: dict, limit: int = 5) -> list[dict]:
    out = []
    for name in FEATURES:
        b = baseline.get(name)
        if not b:
            continue
        v = float(row.get(name, 0) or 0)
        score = 0.0
        if name in KEY_FLAGS:
            score = 3 + v if v > b["p99"] else 0
        elif name.endswith("rate"):
            score = (v - b["mean"]) * 3 if v > b["p95"] + 0.15 else 0
        elif v > b["p99"] and v > 0:
            score = 1 + math.log10(1 + (v - b["p50"]) / max(1.0, b["p95"] - b["p50"]))
        if score > 0:
            out.append({"feature": name, "value": v, "p95": b["p95"], "score": score,
                        "desc": FEATURE_DESCRIPTIONS.get(name, name)})
    return sorted(out, key=lambda d: -d["score"])[:limit]


def network_actions(category: str, src: str, dst: str, severity: str) -> list[dict]:
    a = []
    if category == "DoS":
        a += [("block_ip", src, "Drop the flood at the perimeter"), ("rate_limit", dst, "Protect the target service")]
    elif category == "Probe":
        a += [("watchlist", src, "Track follow-up activity"), ("block_ip", src, "Stop further reconnaissance")]
    elif category == "R2L":
        a += [("block_ip", src, "Cut the remote attacker off"), ("notify_admin", f"Remote intrusion attempt on {dst}", "Check for successful logins")]
    elif category == "U2R":
        a += [("isolate_host", dst, "Contain a possibly compromised host"), ("block_ip", src, "Cut the attacker off"),
              ("notify_admin", f"Privilege escalation on {dst}", "Start incident response")]
    if is_internal(src):
        a = [("watchlist", src, "Internal source — verify before blocking")] + [x for x in a if x[0] not in ("block_ip", "watchlist")]
    return [{"type": t, "target": tg, "why": w, "command": ACTION_COMMANDS[t].format(t=tg)} for t, tg, w in a]


def investigate_network(row: dict, prediction: dict, baseline: dict, src: str = "unknown", dst: str = "target") -> dict:
    cat, verdict = prediction["category"], prediction["verdict"]
    title, narrative = describe_network(row, cat)
    ind = indicators(row, baseline)
    reasoning = [narrative] + [f"{i['desc']}: {i['value']:g} (normal traffic ≤ {i['p95']:g})" for i in ind[:4]]
    actions = network_actions(cat, src, dst, prediction["severity"]) if verdict != "benign" else []
    summary = ("This connection matches normal traffic baselines; no action is needed." if verdict == "benign" else
               f"{narrative} The ML ensemble classifies it as {CATEGORY_INFO[cat]['label'].lower()} "
               f"with {prediction['confidence']:.0%} confidence.")
    return {"analyst": "offline", "verdict": verdict, "confidence": prediction["confidence"],
            "risk": risk_score(verdict, prediction["severity"], prediction["confidence"]), "headline": title,
            "summary": summary, "reasoning": reasoning, "mitre": CATEGORY_INFO[cat]["mitre"],
            "indicators": ind, "actions": actions}


LOG_SUMMARY = {
    "SSH_BRUTE_FORCE": "Source {src} made {count} failed login attempts within {window} seconds. That rate indicates an automated brute-force attack. Recommended response: block the IP and notify the administrator.",
    "PASSWORD_SPRAY": "Source {src} tried {count} different usernames in 5 minutes — username enumeration / password spraying.",
    "ACCOUNT_COMPROMISE": "A login succeeded from {src} after {count} failed attempts in the previous hour. Treat the account and server as compromised.",
    "REVERSE_DNS_MISMATCH": "{src}'s reverse DNS does not map back to its address (possible break-in attempt). Weak evidence on its own.",
    "SSH_SCAN": "{src} connected to SSH without an identification string — typical of scanners.",
    "WEB_SCAN": "{src} requested {count} forbidden or missing paths in 5 minutes — content discovery.",
    "CONNECTION_BURST": "{src} opened {count} connections within {window} seconds — possible service scan.",
}
LOG_ACTIONS = {
    "SSH_BRUTE_FORCE": [("block_ip", "{src}", "Stop the password-guessing campaign"), ("notify_admin", "SSH brute force from {src}", "Verify no account was compromised")],
    "PASSWORD_SPRAY": [("block_ip", "{src}", "Stop username enumeration"), ("watchlist", "{src}", "Watch for successful logins")],
    "ACCOUNT_COMPROMISE": [("isolate_host", "{host}", "Contain the server"), ("block_ip", "{src}", "Cut the attacker off"), ("notify_admin", "Possible account compromise from {src}", "Critical incident")],
}


def investigate_log_alert(alert: dict) -> dict:
    fmt = {"src": alert.get("src"), "count": alert.get("count"), "window": alert.get("window"), "host": alert.get("host") or "server"}
    acts = LOG_ACTIONS.get(alert["rule"], [("watchlist", "{src}", "Watch for follow-up activity")])
    actions = [{"type": t, "target": tg.format(**fmt), "why": w, "command": ACTION_COMMANDS[t].format(t=tg.format(**fmt))} for t, tg, w in acts]
    return {"analyst": "offline", "verdict": alert["verdict"], "confidence": 0.9, "risk": risk_score(alert["verdict"], alert["severity"]),
            "headline": alert["title"], "summary": LOG_SUMMARY.get(alert["rule"], alert["title"]).format(**fmt),
            "reasoning": [f"Rule {alert['rule']} fired on {alert.get('count')} event(s) from {alert.get('src')} within {alert.get('window')}s."]
            + ([f"Accounts targeted: {', '.join(alert['users'])}."] if alert.get("users") else []),
            "mitre": alert.get("mitre", []), "actions": actions}

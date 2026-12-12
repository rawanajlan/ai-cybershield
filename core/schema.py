"""Shared schema for AI CyberShield.

Network events use the 41 connection features of the NSL-KDD intrusion
detection dataset (Tavallaee et al., 2009, Canadian Institute for Cybersecurity).
Every attack name is mapped to one of four attack categories and then to the
three verdicts shown in the SOC dashboard:

    normal            -> benign
    Probe (recon)     -> suspicious
    DoS / R2L / U2R   -> malicious
"""
from __future__ import annotations

FEATURES = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root",
    "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count", "srv_count", "serror_rate",
    "srv_serror_rate", "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate", "dst_host_count",
    "dst_host_srv_count", "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]
CATEGORICAL = ["protocol_type", "service", "flag"]
RAW_COLUMNS = FEATURES + ["attack", "difficulty"]

CATEGORIES = ["normal", "DoS", "Probe", "R2L", "U2R"]
VERDICTS = ["benign", "suspicious", "malicious"]

_ATTACKS = {
    "DoS": ["apache2", "back", "land", "neptune", "mailbomb", "pod",
            "processtable", "smurf", "teardrop", "udpstorm", "worm"],
    "Probe": ["ipsweep", "mscan", "nmap", "portsweep", "saint", "satan"],
    "R2L": ["ftp_write", "guess_passwd", "httptunnel", "imap", "multihop",
            "named", "phf", "sendmail", "snmpgetattack", "snmpguess", "spy",
            "warezclient", "warezmaster", "xclock", "xsnoop", "xlock"],
    "U2R": ["buffer_overflow", "loadmodule", "perl", "ps", "rootkit",
            "sqlattack", "xterm"],
}
ATTACK_CATEGORY = {"normal": "normal"}
for _cat, _names in _ATTACKS.items():
    for _n in _names:
        ATTACK_CATEGORY[_n] = _cat

VERDICT_OF_CATEGORY = {
    "normal": "benign", "Probe": "suspicious",
    "DoS": "malicious", "R2L": "malicious", "U2R": "malicious",
}

CATEGORY_INFO = {
    "normal": {"label": "Normal traffic", "mitre": []},
    "Probe": {"label": "Reconnaissance / scanning",
              "mitre": ["T1046 Network Service Discovery", "T1595 Active Scanning"]},
    "DoS": {"label": "Denial of service",
            "mitre": ["T1498 Network Denial of Service", "T1499 Endpoint Denial of Service"]},
    "R2L": {"label": "Remote-to-local intrusion (unauthorized remote access)",
            "mitre": ["T1110 Brute Force", "T1190 Exploit Public-Facing Application"]},
    "U2R": {"label": "User-to-root privilege escalation",
            "mitre": ["T1068 Exploitation for Privilege Escalation"]},
}


def attack_category(name: str) -> str:
    return ATTACK_CATEGORY.get(str(name).strip(), "R2L" if name != "normal" else "normal")


def severity_for(category: str, confidence: float) -> str:
    """Severity used for alerts created from network events."""
    if category == "normal":
        return "info"
    if category == "Probe":
        return "medium"
    if category == "U2R":
        return "critical"
    if category == "R2L":
        return "critical" if confidence >= 0.9 else "high"
    return "high"  # DoS


# Short human descriptions used by the offline analyst and the UI.
FEATURE_DESCRIPTIONS = {
    "duration": "connection length (s)",
    "src_bytes": "bytes sent by the source",
    "dst_bytes": "bytes sent back by the destination",
    "wrong_fragment": "malformed IP fragments",
    "urgent": "urgent (URG) packets",
    "hot": "'hot' indicators (sensitive commands / dirs)",
    "num_failed_logins": "failed login attempts",
    "logged_in": "successful login (1 = yes)",
    "num_compromised": "compromised conditions",
    "root_shell": "root shell obtained",
    "su_attempted": "'su root' attempted",
    "num_root": "operations performed as root",
    "num_file_creations": "files created",
    "num_shells": "shell prompts opened",
    "num_access_files": "access-control files touched",
    "is_guest_login": "guest / anonymous login",
    "count": "connections to the same host in the last 2 s",
    "srv_count": "connections to the same service in the last 2 s",
    "serror_rate": "share of SYN errors (half-open connections)",
    "srv_serror_rate": "share of SYN errors on the same service",
    "rerror_rate": "share of REJ (rejected) connections",
    "srv_rerror_rate": "share of rejected connections on the same service",
    "same_srv_rate": "share of connections to the same service",
    "diff_srv_rate": "share of connections to different services",
    "srv_diff_host_rate": "share of connections to different hosts",
    "dst_host_count": "connections to this destination host (last 100)",
    "dst_host_srv_count": "connections to this destination service (last 100)",
    "dst_host_same_srv_rate": "destination: share on the same service",
    "dst_host_diff_srv_rate": "destination: share on different services",
    "dst_host_same_src_port_rate": "destination: share from the same source port",
    "dst_host_srv_diff_host_rate": "destination: share of service hits from different hosts",
    "dst_host_serror_rate": "destination: SYN error share",
    "dst_host_srv_serror_rate": "destination service: SYN error share",
    "dst_host_rerror_rate": "destination: rejected share",
    "dst_host_srv_rerror_rate": "destination service: rejected share",
}


def encode_row(row: dict, vocab: dict) -> list[float]:
    """Turn one raw record (dict of feature -> value) into the model's numeric vector."""
    out = []
    for f in FEATURES:
        v = row.get(f, 0)
        if f in CATEGORICAL:
            out.append(float(vocab[f].get(str(v), -1)))
        else:
            try:
                out.append(float(v))
            except (TypeError, ValueError):
                out.append(0.0)
    return out

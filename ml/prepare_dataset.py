"""Build the processed datasets used for training and for the website.

Outputs (data/processed/):
  network_events_train.csv.gz  NSL-KDD KDDTrain+ with category / verdict / severity labels
  network_events_test.csv.gz   NSL-KDD KDDTest+  (contains 17 attack types never seen in training)
  log_events_labeled.csv.gz    Loghub OpenSSH + Linux + Apache lines parsed into structured,
                               labelled SIEM events (labels come from the documented rule engine)
  log_alerts.csv               Correlated alerts raised on those logs

Run from the repository root:  python -m ml.prepare_dataset
"""
from __future__ import annotations

import csv
from pathlib import Path

import pandas as pd

from core.log_engine import analyze_lines
from core.schema import RAW_COLUMNS, VERDICT_OF_CATEGORY, attack_category

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"
OUT = ROOT / "data" / "processed"
TRUTH_SEVERITY = {"normal": "info", "Probe": "medium", "DoS": "high", "R2L": "high", "U2R": "critical"}
LOG_FILES = {"openssh": "OpenSSH_2k.log", "linux": "Linux_2k.log", "apache": "Apache_2k.log"}


def load_nsl_kdd(path: Path) -> pd.DataFrame:
    df = pd.read_csv(path, header=None, names=RAW_COLUMNS)
    df["attack"] = df["attack"].astype(str).str.strip()
    df["category"] = df["attack"].map(attack_category)
    df["verdict"] = df["category"].map(VERDICT_OF_CATEGORY)
    df["severity"] = df["category"].map(TRUTH_SEVERITY)
    return df


def time_text(ev: dict) -> str:
    raw = ev["raw"]
    if raw.startswith("["):
        return raw[1:raw.index("]")] if "]" in raw else ""
    return raw[:15]


def build_logs() -> tuple[int, int]:
    rows, alert_rows = [], []
    for source, fname in LOG_FILES.items():
        lines = (RAW / "loghub" / fname).read_text(encoding="utf-8", errors="replace").splitlines()
        res = analyze_lines(lines)
        for ev in res["events"]:
            rows.append({
                "source": source, "line_no": ev["idx"] + 1, "time_text": time_text(ev),
                "host": ev["host"] or "", "process": ev["proc"] or "", "pid": ev["pid"] or "",
                "level": ev["level"] or "", "event_type": ev["type"], "src": ev["src"] or "",
                "user": ev["user"] or "", "count": ev["n"], "line_label": ev["label"],
                "label": ev["final_label"], "alert_rule": ev["alert_rule"] or "",
                "message": ev["msg"],
            })
        for a in res["alerts"]:
            alert_rows.append({
                "source": source, "alert_id": a["id"], "rule": a["rule"], "title": a["title"],
                "verdict": a["verdict"], "severity": a["severity"], "src": a["src"],
                "count": a["count"], "window_s": a["window"], "users": ";".join(a.get("users") or []),
                "first_line": a["evidence"][0] + 1 if a["evidence"] else "",
                "fire_line": a["evidence"][-1] + 1 if a["evidence"] else "",
                "mitre": ";".join(a["mitre"]),
            })
    pd.DataFrame(rows).to_csv(OUT / "log_events_labeled.csv.gz", index=False, compression="gzip")
    with open(OUT / "log_alerts.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(alert_rows[0].keys()))
        w.writeheader()
        w.writerows(alert_rows)
    return len(rows), len(alert_rows)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    train = load_nsl_kdd(RAW / "nsl-kdd" / "KDDTrain+.txt")
    test = load_nsl_kdd(RAW / "nsl-kdd" / "KDDTest+.txt")
    assert len(train) == 125_973 and len(test) == 22_544, "NSL-KDD row counts differ from the official release"
    train.to_csv(OUT / "network_events_train.csv.gz", index=False, compression="gzip")
    test.to_csv(OUT / "network_events_test.csv.gz", index=False, compression="gzip")
    for name, df in (("train", train), ("test", test)):
        print(f"network {name}: {len(df):,} rows | verdicts {df['verdict'].value_counts().to_dict()}")
        print(f"   categories {df['category'].value_counts().to_dict()}")
    unseen = sorted(set(test["attack"]) - set(train["attack"]))
    print(f"attack types only in test ({len(unseen)}): {', '.join(unseen)}")
    n_lines, n_alerts = build_logs()
    print(f"logs: {n_lines:,} labelled events, {n_alerts} correlated alerts")


if __name__ == "__main__":
    main()

"""Export the trained models and demo data for the browser (GitHub Pages) app.

Writes into frontend/public/:
  models/rf.json        compact Random Forest (evaluated by src/engine/models.js)
  models/xgb.json       compact XGBoost booster
  models/meta.json      features, vocab, benign baseline, metrics, feature importance
  data/network_stream.json   sample of KDDTest+ events with display metadata (synthetic IPs/hosts)
  data/logs/*.txt            Loghub raw logs replayed by the live monitor
And parity fixtures into tests/fixtures/ (checked by scripts/parity_check.mjs).

Run from the repository root:  python -m ml.export_web
"""
from __future__ import annotations

import json
import random
import shutil
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import xgboost as xgb

from core.log_engine import analyze_lines
from core.schema import CATEGORY_INFO, FEATURE_DESCRIPTIONS, FEATURES
from ml.train import encode

ROOT = Path(__file__).resolve().parents[1]
MODELS = ROOT / "models"
PUB = ROOT / "frontend" / "public"
FIX = ROOT / "tests" / "fixtures"
SEED = 7


def export_rf(rf) -> dict:
    trees = []
    for est in rf.estimators_:
        t = est.tree_
        f, th, l, r, v = [], [], [], [], []
        for i in range(t.node_count):
            if t.children_left[i] == -1:
                vals = t.value[i][0]
                vals = vals / max(vals.sum(), 1e-12)
                f.append(-1); th.append(len(v) // len(vals)); l.append(-1); r.append(-1)
                v.extend(round(float(x), 4) for x in vals)
            else:
                f.append(int(t.feature[i])); th.append(float(t.threshold[i]))
                l.append(int(t.children_left[i])); r.append(int(t.children_right[i]))
        trees.append({"f": f, "t": th, "l": l, "r": r, "v": v})
    return {"type": "random_forest", "n_classes": int(rf.n_classes_), "trees": trees}


def _f32(x: float):
    val = float(str(np.float32(x)))  # shortest repr that round-trips to the same float32
    return int(val) if val.is_integer() and abs(val) < 1e15 else val


def export_xgb(booster: xgb.Booster, n_classes: int, X: np.ndarray) -> dict:
    trees = []
    for js in booster.get_dump(dump_format="json"):
        root = json.loads(js)
        nodes = {}
        stack = [root]
        while stack:
            n = stack.pop()
            nodes[n["nodeid"]] = n
            stack.extend(n.get("children", []))
        size = max(nodes) + 1
        f, t, y, no, m = [-1] * size, [0.0] * size, [-1] * size, [-1] * size, [-1] * size
        for nid, n in nodes.items():
            if "leaf" in n:
                t[nid] = _f32(n["leaf"])
            else:
                f[nid] = int(n["split"][1:])
                t[nid] = _f32(n["split_condition"])
                y[nid], no[nid], m[nid] = n["yes"], n["no"], n["missing"]
        trees.append({"f": f, "t": t, "y": y, "n": no, "m": m})
    model = {"type": "xgboost", "n_classes": n_classes, "trees": trees, "base_margin": [0.0] * n_classes}
    # Base margin (intercept) measured empirically so the export matches xgboost exactly.
    sample = X[:2000]
    mine = xgb_margins_py(model, sample)
    ref = booster.predict(xgb.DMatrix(sample), output_margin=True)
    off = (ref - mine)
    assert off.std(axis=0).max() < 1e-4, f"tree/class layout mismatch: {off.std(axis=0)}"
    model["base_margin"] = [round(float(x), 7) for x in off.mean(axis=0)]
    return model


def xgb_margins_py(model: dict, X: np.ndarray) -> np.ndarray:
    k = model["n_classes"]
    out = np.zeros((len(X), k))
    X32 = X.astype(np.float32)
    for ti, tr in enumerate(model["trees"]):
        f, t, yy, nn = tr["f"], tr["t"], tr["y"], tr["n"]
        tf = np.array(t, dtype=np.float32)
        for r in range(len(X)):
            i = 0
            while f[i] != -1:
                i = yy[i] if X32[r, f[i]] < tf[i] else nn[i]
            out[r, ti % k] += float(np.float32(t[i]))
    return out + np.array(model["base_margin"])


HOSTS = {
    "web": ("web-01", "10.0.1.10"), "mail": ("mail-01", "10.0.1.25"), "ftp": ("ftp-01", "10.0.1.21"),
    "shell": ("srv-01", "10.0.1.22"), "dns": ("dns-01", "10.0.1.53"), "db": ("db-01", "10.0.1.15"),
    "mgmt": ("mgmt-01", "10.0.1.161"), "gw": ("gw-01", "10.0.1.1"),
}
SERVICE_HOST = {
    **{s: "web" for s in ("http", "http_443", "http_8001", "http_2784", "gopher", "whois")},
    **{s: "mail" for s in ("smtp", "pop_2", "pop_3", "imap4", "nntp")},
    **{s: "ftp" for s in ("ftp", "ftp_data", "tftp_u")},
    **{s: "shell" for s in ("telnet", "ssh", "login", "shell", "exec", "klogin", "kshell", "remote_job")},
    **{s: "dns" for s in ("domain", "domain_u")},
    "sql_net": "db", "private": "mgmt", "ntp_u": "gw",
}


def build_stream(test: pd.DataFrame) -> list[dict]:
    rng = random.Random(SEED)
    quota = {"normal": 1500, "DoS": 420, "Probe": 260, "R2L": 280, "U2R": 40}
    parts = [test[test["category"] == c].sample(n=min(q, (test["category"] == c).sum()), random_state=SEED)
             for c, q in quota.items()]
    sample = pd.concat(parts)
    attack_pool = {}
    for name in sorted(sample["attack"].unique()):
        if name == "normal":
            continue
        n = 1 if name in ("buffer_overflow", "rootkit", "perl", "loadmodule", "ps", "sqlattack", "xterm") else 3
        attack_pool[name] = [f"{rng.choice(['203.0.113', '192.0.2'])}.{rng.randint(2, 254)}" for _ in range(n)]

    def dst_for(service: str) -> tuple[str, str]:
        role = SERVICE_HOST.get(service)
        if role:
            return HOSTS[role]
        k = rng.randint(1, 24)
        return (f"ws-{k:02d}", f"10.0.2.{k + 10}")

    def record(row) -> dict:
        host, ip = dst_for(row["service"])
        return {"x": [row[f] if f in ("protocol_type", "service", "flag") else
                      (int(row[f]) if float(row[f]).is_integer() else float(row[f])) for f in FEATURES],
                "attack": row["attack"], "category": row["category"], "dst_host": host, "dst_ip": ip}

    normals = [record(r) for _, r in sample[sample["category"] == "normal"].iterrows()]
    for ev in normals:
        ev["src_ip"] = (f"10.10.{rng.randint(1, 8)}.{rng.randint(2, 250)}" if rng.random() < 0.7
                        else f"198.51.100.{rng.randint(10, 120)}")
    bursts = []
    attacks = sample[sample["category"] != "normal"].sample(frac=1, random_state=SEED)
    for name, grp in attacks.groupby("attack"):
        rows = [record(r) for _, r in grp.iterrows()]
        i = 0
        while i < len(rows):
            size = rng.randint(2, 9)
            src = rng.choice(attack_pool[name])
            burst = rows[i:i + size]
            for ev in burst:
                ev["src_ip"] = src
            bursts.append(burst)
            i += size
    rng.shuffle(normals)
    rng.shuffle(bursts)
    stream, slots = list(normals), sorted(rng.sample(range(len(normals)), len(bursts)), reverse=True)
    for pos, burst in zip(slots, bursts):
        stream[pos:pos] = burst
    for i, ev in enumerate(stream):
        ev["id"] = i
    return stream


def main() -> None:
    (PUB / "models").mkdir(parents=True, exist_ok=True)
    (PUB / "data" / "logs").mkdir(parents=True, exist_ok=True)
    FIX.mkdir(parents=True, exist_ok=True)
    meta = json.loads((MODELS / "meta.json").read_text())
    metrics = json.loads((MODELS / "metrics.json").read_text())
    test = pd.read_csv(ROOT / "data" / "processed" / "network_events_test.csv.gz")
    Xt = encode(test, meta["vocab"])

    rf = joblib.load(MODELS / "rf_model.joblib")
    booster = xgb.Booster()
    booster.load_model(str(MODELS / "xgb_model.json"))
    rf_web = export_rf(rf)
    xgb_web = export_xgb(booster, len(meta["categories"]), Xt)
    for name, obj in (("rf.json", rf_web), ("xgb.json", xgb_web)):
        (PUB / "models" / name).write_text(json.dumps(obj, separators=(",", ":")))

    web_meta = {**meta, "feature_descriptions": FEATURE_DESCRIPTIONS, "category_info": CATEGORY_INFO,
                "metrics": metrics}
    (PUB / "models" / "meta.json").write_text(json.dumps(web_meta, separators=(",", ":")))

    stream = build_stream(test)
    (PUB / "data" / "network_stream.json").write_text(json.dumps(
        {"source": "NSL-KDD KDDTest+ (sampled). src_ip/dst_host are synthetic display metadata.",
         "features": FEATURES, "events": stream}, separators=(",", ":")))
    for f in ("OpenSSH_2k.log", "Linux_2k.log", "Apache_2k.log"):
        shutil.copy(ROOT / "data" / "raw" / "loghub" / f, PUB / "data" / "logs" / f.replace(".log", ".txt"))

    # Parity fixtures for the JavaScript engines
    idx = np.random.RandomState(0).choice(len(Xt), 1500, replace=False)
    Xs = Xt[idx]
    fx = {"X": Xs.tolist(), "rf": rf.predict_proba(Xs).round(6).tolist(),
          "xgb": booster.predict(xgb.DMatrix(Xs)).round(6).tolist()}
    (FIX / "model_parity.json").write_text(json.dumps(fx, separators=(",", ":")))
    logs_fx = {}
    for f in ("OpenSSH_2k.log", "Linux_2k.log", "Apache_2k.log"):
        res = analyze_lines((ROOT / "data" / "raw" / "loghub" / f).read_text().splitlines())
        logs_fx[f] = {"events": [[e["type"], e["src"], e["user"], e["n"], e["label"]] for e in res["events"]],
                      "alerts": [[a["rule"], a["src"], a["ts"], a["count"]] for a in res["alerts"]]}
    (FIX / "log_parity.json").write_text(json.dumps(logs_fx, separators=(",", ":")))

    for p in sorted((PUB / "models").glob("*.json")) + [PUB / "data" / "network_stream.json"]:
        print(f"{p.relative_to(ROOT)}: {p.stat().st_size / 1024:.0f} KB")
    print("xgb base margin:", xgb_web["base_margin"], "| stream events:", len(stream))


if __name__ == "__main__":
    main()

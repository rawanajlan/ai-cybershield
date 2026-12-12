"""Run from the repository root:  pytest -q"""
from pathlib import Path

import pandas as pd
from fastapi.testclient import TestClient

from backend.main import app
from core.log_engine import analyze_lines
from core.schema import FEATURES

ROOT = Path(__file__).resolve().parents[1]
client = TestClient(app)


def test_health():
    r = client.get("/api/health").json()
    assert r["status"] == "ok" and r["models_loaded"] is True


def test_predict_syn_flood_and_normal():
    test = pd.read_csv(ROOT / "data" / "processed" / "network_events_test.csv.gz")
    flood = test[(test.attack == "neptune") & (test.serror_rate >= 0.99)].iloc[0][FEATURES].to_dict()
    normal = test[(test.attack == "normal") & (test.service == "http")].iloc[0][FEATURES].to_dict()
    preds = client.post("/api/predict", json={"events": [flood, normal], "src": "203.0.113.9", "dst": "web-01"}).json()["predictions"]
    assert preds[0]["category"] == "DoS" and preds[0]["verdict"] == "malicious"
    assert preds[0]["investigation"]["actions"][0]["type"] == "block_ip"
    assert preds[1]["verdict"] == "benign"


def test_brute_force_detected_in_openssh_logs():
    text = (ROOT / "data" / "raw" / "loghub" / "OpenSSH_2k.log").read_text()
    r = client.post("/api/logs/analyze", json={"text": text}).json()
    rules = {a["rule"] for a in r["alerts"]}
    assert "SSH_BRUTE_FORCE" in rules and "PASSWORD_SPRAY" in rules


def test_synthetic_brute_force_then_compromise():
    lines = [f"Dec 10 06:55:{i:02d} host sshd[{100 + i}]: Failed password for root from 192.0.2.45 port {40000 + i} ssh2" for i in range(35)]
    lines.append("Dec 10 06:56:10 host sshd[200]: Accepted password for root from 192.0.2.45 port 41000 ssh2")
    res = analyze_lines(lines)
    rules = [a["rule"] for a in res["alerts"]]
    assert rules[0] == "SSH_BRUTE_FORCE" and "ACCOUNT_COMPROMISE" in rules
    assert res["events"][-1]["final_label"] == "malicious"


def test_firewall_dry_run_and_validation():
    ok = client.post("/api/defense/block", json={"ip": "203.0.113.7", "reason": "test"}).json()
    assert ok["mode"] == "dryrun" and ok["command"].startswith("iptables -I INPUT -s 203.0.113.7")
    assert client.post("/api/defense/block", json={"ip": "1.2.3.4; rm -rf /"}).status_code == 422
    assert client.post("/api/defense/block", json={"ip": "127.0.0.1"}).status_code == 422
    assert client.post("/api/defense/block", json={"ip": "10.0.0.5"}).status_code == 422


def test_investigate_falls_back_offline_without_key(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    r = client.post("/api/investigate", json={"alert": {"title": "Port scan", "model_verdict": "suspicious",
                                                         "pre_analysis": {"headline": "Port scan", "summary": "s"}}}).json()
    assert r["model"] == "offline analyst" and r["result"]["verdict"] == "suspicious"

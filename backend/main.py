"""AI CyberShield backend (FastAPI).

Run from the repository root:
    pip install -r requirements.txt
    uvicorn backend.main:app --reload --port 8000
Docs: http://localhost:8000/docs

Environment variables:
    OPENAI_API_KEY        enables LLM investigation with OpenAI (default provider)
    OPENAI_MODEL          default gpt-5.4-mini
    ANTHROPIC_API_KEY     alternative provider (set LLM_PROVIDER=anthropic)
    ANTHROPIC_MODEL       default claude-haiku-5-5
    LLM_PROVIDER          openai | anthropic   (default: whichever key is set)
    CYBERSHIELD_FIREWALL  dryrun (default) | iptables   -> iptables really blocks IPs (needs root, Linux)
    CYBERSHIELD_API_TOKEN if set, defense endpoints require header  X-API-Token: <token>
    CYBERSHIELD_CORS      comma-separated allowed origins (default *)
"""
from __future__ import annotations

import ipaddress
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx
import joblib
import numpy as np
import pandas as pd
import xgboost as xgb
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from core.analyst import investigate_log_alert, investigate_network, is_internal
from core.log_engine import analyze_lines
from core.schema import CATEGORIES, FEATURES, VERDICT_OF_CATEGORY, encode_row, severity_for

ROOT = Path(__file__).resolve().parents[1]
MODELS = ROOT / "models"
SYSTEM_PROMPT = (
    "You are a senior SOC analyst inside the AI CyberShield SIEM. You receive one security alert produced by "
    "ML models (Random Forest + XGBoost) or log-correlation rules, plus an automated pre-analysis. Decide whether "
    "it is a real threat, explain why in plain language, map it to MITRE ATT&CK and recommend proportionate "
    "DEFENSIVE actions only. Respond with ONLY a JSON object with keys: verdict (benign|suspicious|malicious), "
    "confidence (0-1), headline, summary (2-4 sentences), reasoning (array of strings), mitre (array of strings), "
    "actions (array of {type: block_ip|isolate_host|notify_admin|watchlist|lock_account|rate_limit|no_action, target, why})."
)

app = FastAPI(title="AI CyberShield API", version="1.0.0",
              description="AI-powered SIEM: ML detection, log correlation, LLM investigation and automated defense.")
app.add_middleware(CORSMiddleware, allow_origins=[o.strip() for o in os.getenv("CYBERSHIELD_CORS", "*").split(",")],
                   allow_methods=["*"], allow_headers=["*"])


class ModelService:
    def __init__(self) -> None:
        self.loaded = False
        try:
            self.meta = json.loads((MODELS / "meta.json").read_text())
            self.metrics = json.loads((MODELS / "metrics.json").read_text())
            self.rf = joblib.load(MODELS / "rf_model.joblib")
            self.xgb = xgb.Booster()
            self.xgb.load_model(str(MODELS / "xgb_model.json"))
            self.loaded = True
        except FileNotFoundError:
            self.meta, self.metrics = {}, {}

    def predict(self, rows: list[dict]) -> list[dict]:
        X = np.array([encode_row(r, self.meta["vocab"]) for r in rows], dtype=np.float32)
        p_rf = self.rf.predict_proba(X)
        p_xgb = self.xgb.predict(xgb.DMatrix(X))
        out = []
        for i in range(len(rows)):
            ens = (p_rf[i] + p_xgb[i]) / 2
            k = int(ens.argmax())
            cat = CATEGORIES[k]
            verdict = VERDICT_OF_CATEGORY[cat]
            conf = float(sum(ens[j] for j, c in enumerate(CATEGORIES) if VERDICT_OF_CATEGORY[c] == verdict))
            out.append({"category": cat, "verdict": verdict, "confidence": round(conf, 4),
                        "severity": severity_for(cat, conf),
                        "probabilities": {name: dict(zip(CATEGORIES, map(lambda v: round(float(v), 4), p)))
                                          for name, p in (("rf", p_rf[i]), ("xgb", p_xgb[i]), ("ensemble", ens))},
                        "models_agree": int(p_rf[i].argmax()) == int(p_xgb[i].argmax())})
        return out


models = ModelService()


# --------------------------------------------------------------------------- defense
class Firewall:
    """Dry-run by default. With CYBERSHIELD_FIREWALL=iptables it really inserts DROP rules (Linux, root)."""

    def __init__(self) -> None:
        self.mode = os.getenv("CYBERSHIELD_FIREWALL", "dryrun").lower()
        self.blocked: dict[str, dict] = {}

    @staticmethod
    def validate(ip: str) -> str:
        try:
            addr = ipaddress.ip_address(ip.strip())
        except ValueError:
            raise HTTPException(422, "Not a valid IP address")
        if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
            raise HTTPException(422, "Refusing to block a loopback/unspecified/multicast address")
        if is_internal(str(addr)) and os.getenv("CYBERSHIELD_ALLOW_PRIVATE") != "1":
            raise HTTPException(422, "Refusing to block a private (internal) address; set CYBERSHIELD_ALLOW_PRIVATE=1 to allow")
        return str(addr)

    def block(self, ip: str, reason: str) -> dict:
        ip = self.validate(ip)
        cmd = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
        applied = False
        if self.mode == "iptables" and ip not in self.blocked:
            subprocess.run(cmd, check=True, timeout=10)  # list args: no shell, no injection
            applied = True
        self.blocked[ip] = {"ip": ip, "reason": reason, "ts": time.time(), "applied": applied or self.blocked.get(ip, {}).get("applied", False)}
        return {**self.blocked[ip], "mode": self.mode, "command": " ".join(cmd)}

    def unblock(self, ip: str) -> dict:
        ip = self.validate(ip)
        entry = self.blocked.pop(ip, None)
        cmd = ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]
        if self.mode == "iptables" and entry and entry.get("applied"):
            subprocess.run(cmd, check=False, timeout=10)
        return {"ip": ip, "removed": entry is not None, "mode": self.mode, "command": " ".join(cmd)}


firewall = Firewall()


def require_token(x_api_token: str | None = Header(default=None)) -> None:
    token = os.getenv("CYBERSHIELD_API_TOKEN")
    if token and x_api_token != token:
        raise HTTPException(401, "Missing or invalid X-API-Token")


# --------------------------------------------------------------------------- LLM
def llm_provider() -> str | None:
    p = os.getenv("LLM_PROVIDER")
    if p in ("openai", "anthropic"):
        return p
    if os.getenv("OPENAI_API_KEY"):
        return "openai"
    if os.getenv("ANTHROPIC_API_KEY"):
        return "anthropic"
    return None


def parse_llm_json(text: str) -> dict:
    t = text.strip().removeprefix("```json").removeprefix("```").removesuffix("```")
    return json.loads(t[t.index("{"): t.rindex("}") + 1])


async def call_llm(facts: dict) -> tuple[dict, str]:
    provider = llm_provider()
    user = "Investigate this alert:\n" + json.dumps(facts, indent=1, default=str)
    async with httpx.AsyncClient(timeout=60) as client:
        if provider == "openai":
            model = os.getenv("OPENAI_MODEL", "gpt-5.4-mini")
            r = await client.post("https://api.openai.com/v1/chat/completions",
                                  headers={"Authorization": f"Bearer {os.environ['OPENAI_API_KEY']}"},
                                  json={"model": model, "max_completion_tokens": 2500,
                                        "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user}]})
            r.raise_for_status()
            return parse_llm_json(r.json()["choices"][0]["message"]["content"]), f"OpenAI · {model}"
        if provider == "anthropic":
            model = os.getenv("ANTHROPIC_MODEL", "claude-haiku-5-5")
            r = await client.post("https://api.anthropic.com/v1/messages",
                                  headers={"x-api-key": os.environ["ANTHROPIC_API_KEY"], "anthropic-version": "2023-06-01"},
                                  json={"model": model, "max_tokens": 1200, "system": SYSTEM_PROMPT,
                                        "messages": [{"role": "user", "content": user}]})
            r.raise_for_status()
            text = "".join(b.get("text", "") for b in r.json()["content"] if b.get("type") == "text")
            return parse_llm_json(text), f"Claude · {model}"
    raise RuntimeError("No LLM configured")


# --------------------------------------------------------------------------- API models
class PredictRequest(BaseModel):
    events: list[dict[str, Any]] = Field(..., description="NSL-KDD style records: {feature_name: value}", max_length=1000)
    src: str | None = None
    dst: str | None = None
    explain: bool = True


class LogRequest(BaseModel):
    text: str = Field(..., max_length=5_000_000)
    max_events: int = 500


class InvestigateRequest(BaseModel):
    alert: dict[str, Any]


class BlockRequest(BaseModel):
    ip: str
    reason: str = "manual"


# --------------------------------------------------------------------------- routes
@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "models_loaded": models.loaded, "llm_configured": llm_provider() is not None,
            "llm_provider": llm_provider(), "firewall_mode": firewall.mode}


@app.get("/api/metrics")
def metrics() -> dict:
    if not models.loaded:
        raise HTTPException(503, "Models not trained yet: run python -m ml.train")
    return models.metrics


@app.post("/api/predict")
def predict(req: PredictRequest) -> dict:
    if not models.loaded:
        raise HTTPException(503, "Models not trained yet: run python -m ml.train")
    preds = models.predict(req.events)
    if req.explain:
        for row, p in zip(req.events, preds):
            p["investigation"] = investigate_network(row, p, models.meta["baseline"], req.src or "unknown", req.dst or "target")
    return {"predictions": preds}


@app.post("/api/logs/analyze")
def analyze_logs(req: LogRequest) -> dict:
    res = analyze_lines(req.text.splitlines())
    for a in res["alerts"]:
        a["investigation"] = investigate_log_alert(a)
    keep = ("idx", "raw", "fmt", "type", "src", "user", "n", "label", "final_label", "alert_rule")
    return {"stats": res["stats"], "alerts": res["alerts"],
            "events": [{k: e.get(k) for k in keep} for e in res["events"][: req.max_events]]}


@app.post("/api/investigate")
async def investigate(req: InvestigateRequest) -> dict:
    facts = req.alert
    if llm_provider():
        try:
            result, model = await call_llm(facts)
            return {"result": result, "model": model}
        except Exception as e:  # fall back to the offline analyst below
            err = str(e)
    else:
        err = "No LLM key configured on the server"
    pre = facts.get("pre_analysis") or {}
    return {"model": "offline analyst", "error": err, "result": {
        "verdict": facts.get("model_verdict", "suspicious"), "confidence": facts.get("confidence", 0.5),
        "headline": pre.get("headline") or facts.get("title", "Alert"), "summary": pre.get("summary") or facts.get("title", ""),
        "reasoning": [], "mitre": pre.get("mitre", []), "actions": []}}


@app.get("/api/stream/sample")
def stream_sample(n: int = 20, seed: int | None = None) -> dict:
    """Classify a random sample of KDDTest+ events — handy for testing a live integration."""
    if not models.loaded:
        raise HTTPException(503, "Models not trained yet")
    test = pd.read_csv(ROOT / "data" / "processed" / "network_events_test.csv.gz")
    rows = test.sample(n=min(max(n, 1), 200), random_state=seed)
    preds = models.predict(rows[FEATURES].to_dict("records"))
    return {"events": [{"attack": a, "true_category": c, **p} for a, c, p in zip(rows["attack"], rows["category"], preds)]}


@app.post("/api/defense/block", dependencies=[Depends(require_token)])
def block(req: BlockRequest) -> dict:
    try:
        return firewall.block(req.ip, req.reason)
    except subprocess.CalledProcessError as e:
        raise HTTPException(500, f"iptables failed: {e}")


@app.delete("/api/defense/block/{ip}", dependencies=[Depends(require_token)])
def unblock(ip: str) -> dict:
    return firewall.unblock(ip)


@app.get("/api/defense/blocklist")
def blocklist() -> dict:
    return {"mode": firewall.mode, "blocked": list(firewall.blocked.values())}

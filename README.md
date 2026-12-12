# 🛡️ AI CyberShield

**An AI-powered SIEM and intelligent SOC automation platform — Detect • Investigate • Respond • Protect**

AI CyberShield combines **machine learning** (Random Forest + XGBoost) and **large language models** to detect, investigate, classify and respond to cyber threats in real time. It replays real public security datasets as a live event stream, classifies every event as **benign / suspicious / malicious**, explains alerts in plain language, and applies **automated defensive responses** such as blocking an attacker's IP or isolating an endpoint.

The website is a mobile-friendly React app that runs **entirely in the browser** (the ML models execute client-side), so it can be hosted for free on **GitHub Pages** and opened on any phone. An optional **FastAPI** backend serves the same models over an API, keeps LLM keys on the server and can apply real firewall blocks.

---

## How it works

```mermaid
flowchart LR
  A[Logs<br/>firewall · endpoints · network] --> B[SIEM<br/>collection & correlation]
  B --> C[ML model<br/>Random Forest + XGBoost]
  C --> D{Verdict}
  D -- benign --> E[Log & monitor]
  D -- suspicious / malicious --> F[LLM investigation<br/>explain · MITRE ATT&CK · recommend]
  F --> G[Automated defense<br/>block IP · isolate · notify]
  B & C & F & G --> H[SOC dashboard]
```

1. **Collect security logs:** network connection records (NSL-KDD) and real server logs (Loghub OpenSSH, Linux syslog, Apache) stream in.
2. **AI detection (ML):** each network event is scored by a Random Forest and an XGBoost model (5 classes → 3 verdicts). Host logs are parsed and correlated with SIEM rules (brute force, password spraying, account compromise, scans…).
3. **LLM investigation:** for any alert, an LLM (OpenAI GPT or Claude) or the built-in offline analyst explains *why* it is or isn't a threat, maps it to MITRE ATT&CK and recommends actions.
4. **Automated defense:** policies block malicious sources above a confidence threshold, isolate hosts on critical alerts, notify the administrator and watchlist suspicious IPs. All responses are **defensive only** (the platform never "attacks back").

## Website pages

| Page | What you can do |
|---|---|
| **Dashboard** | KPIs (events, threats, harmless, critical incidents), live threat trend, recent alerts, AI spotlight, defense activity, live model accuracy |
| **Logs** | Live filterable feed of every event (network + SSH + Linux + Apache) with raw lines; **analyze your own logs** by paste/upload and export a labelled CSV |
| **Investigations** | Alert queue → alert details + **AI analysis** (verdict, summary, reasoning, MITRE, one-click response actions); model probabilities and "why it looks unusual" features; **model playground** to edit features and watch both models react |
| **Incidents** | Auto-created from critical alerts or created manually; status workflow, assignee, notes, timeline, linked alerts |
| **Defense Actions** | Automated policies (threshold, block duration), manual block/isolate, firewall blocklist, isolated endpoints, watchlist, full action log with commands |
| **Reports** | Session analytics, attack types, rule hits, top sources, model benchmark (confusion matrix, recall per class, feature importance), export JSON/CSV |
| **Settings** | LLM provider (offline / OpenAI / Claude / backend), API key, classifier & sensitivity, stream speed and sources |

---

## 🚀 Put it on GitHub and open it on your phone

### 1. Create the repository
**Option A: website (no tools needed)**
1. On GitHub click **New repository** → name it e.g. `ai-cybershield` → **Public** → *Create repository*.
2. Click **uploading an existing file**, drag in **all files and folders** from this project (including the hidden `.github` folder — on macOS press `Cmd+Shift+.` to show it) → **Commit changes**.

**Option B: git command line**
```bash
cd ai-cybershield
git init && git add . && git commit -m "AI CyberShield"
git branch -M main
git remote add origin https://github.com/<your-username>/ai-cybershield.git
git push -u origin main
```

### 2. Turn on GitHub Pages
Repository **Settings → Pages → Build and deployment → Source: GitHub Actions**.
The workflow in `.github/workflows/deploy.yml` builds the site on every push to `main`. After 1–2 minutes the **Actions** tab shows a green tick and your site is live at:

```
https://<your-username>.github.io/ai-cybershield/
```

### 3. Open it on your phone
Open that link in Safari/Chrome on your phone. To use it like an app: **Share → Add to Home Screen** (iPhone) or **⋮ → Install app / Add to Home screen** (Android).

---

## Run locally

```bash
# website
cd frontend
npm install
npm run dev          # http://localhost:5173 (add --host to open it from your phone on the same Wi-Fi)

# backend (optional), from the repository root
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn backend.main:app --reload --port 8000          # API docs: http://localhost:8000/docs
```

## Machine-learning pipeline

Everything is reproducible from the repository root:

```bash
python -m ml.download_data     # optional: re-download raw datasets (already in data/raw), verified by row count
python -m ml.prepare_dataset   # labels + processed datasets in data/processed/
python -m ml.train             # trains RF + XGBoost (~10 s), writes models/ and metrics
python -m ml.export_web        # exports models + demo stream to frontend/public/
node scripts/parity_check.mjs  # proves the browser models give the same answers as Python
pytest -q                      # backend + log engine tests
```

**Models.** Random Forest (40 trees, depth 14, balanced class weights) and XGBoost (120 rounds × 5 classes, depth 6, √-balanced sample weights) predict the attack category (normal, DoS, Probe, R2L, U2R). The ensemble averages their probabilities; the verdict is derived from the category (normal → benign, Probe → suspicious, others → malicious). Both are exported to compact JSON and evaluated in JavaScript with float32 comparisons, matching scikit-learn/XGBoost to within 10⁻⁵ on 1,500 test rows.

### Results

| Model | Hold-out (seen attacks) accuracy | KDDTest+ accuracy | KDDTest+ attacks detected | KDDTest+ false alarms |
|---|---|---|---|---|
| Random Forest | 99.84 % | 74.5 % | 59.4 % | 2.9 % |
| XGBoost | 99.93 % | 78.3 % | 66.3 % | 2.9 % |
| **Ensemble** | **99.93 %** | **77.6 %** | **64.9 %** | **2.9 %** |

Read these numbers honestly: the hold-out split contains the same attack types as training, so it is near-perfect. **KDDTest+ is the realistic benchmark**: it adds 17 attack types the models never saw, and only 35 % of those novel-attack rows are flagged. Per-class recall on KDDTest+: normal 97 %, DoS 83 %, Probe 70 %, R2L 5 %, U2R 15 %. Many novel R2L attacks (e.g. `snmpgetattack`) are almost indistinguishable from normal traffic in these features, which is a well-known limitation of NSL-KDD. This is exactly why the platform adds log correlation and LLM review on top of the ML layer. The "High" sensitivity setting trades more alerts for fewer misses.

---

## LLM investigation

| Mode | Where the key lives | Works in |
|---|---|---|
| **Offline analyst** (default) | no key | everywhere — rule-based explanation from model evidence, baselines and MITRE mapping |
| **OpenAI GPT** (`gpt-5.4-mini` by default) | your browser (Settings) | GitHub Pages / local |
| **Anthropic Claude** (`claude-haiku-5-5` by default) | your browser (Settings) | GitHub Pages / local |
| **FastAPI backend** | server environment variable | anywhere you deploy the backend |

The LLM receives the alert facts, model probabilities, unusual features and log evidence, and must answer with structured JSON (verdict, confidence, summary, reasoning, MITRE techniques, defensive actions only). Browser keys are stored only if you tick *Remember key*. Use a key with a spending limit. For anything shared with other people, use the backend so the key never reaches the browser.

## Backend API (FastAPI)

| Method & path | Purpose |
|---|---|
| `GET /api/health` | status, models loaded, LLM configured, firewall mode |
| `POST /api/predict` | classify NSL-KDD-style records with RF + XGBoost + explanation |
| `POST /api/logs/analyze` | parse + correlate raw log text, returns events, alerts and investigations |
| `POST /api/investigate` | LLM investigation of an alert (falls back to the offline analyst) |
| `GET /api/stream/sample?n=20` | classified random test events (for integrations) |
| `POST /api/defense/block` · `DELETE /api/defense/block/{ip}` · `GET /api/defense/blocklist` | firewall actions |
| `GET /api/metrics` | training/evaluation metrics |

Environment variables: `OPENAI_API_KEY`, `OPENAI_MODEL`, `ANTHROPIC_API_KEY`, `ANTHROPIC_MODEL`, `LLM_PROVIDER`, `CYBERSHIELD_CORS`, `CYBERSHIELD_API_TOKEN`, `CYBERSHIELD_FIREWALL`.

**Real firewall blocking (opt-in).** By default `/api/defense/block` is a dry run that returns the `iptables` command. With `CYBERSHIELD_FIREWALL=iptables` on a Linux host (running as root), it inserts real `DROP` rules. Safeguards: strict IP validation (no shell, list arguments), it refuses loopback and internal RFC 1918 addresses unless `CYBERSHIELD_ALLOW_PRIVATE=1`, and `CYBERSHIELD_API_TOKEN` requires an `X-API-Token` header. Test on a disposable VM first, and keep console access so you can't lock yourself out.

To connect the website to a deployed backend: Settings → *FastAPI backend* → paste its HTTPS URL. The page is served over HTTPS, so the backend must be HTTPS too, and its CORS setting must allow your Pages origin.

---

## Project structure

```
ai-cybershield/
├── frontend/                 React + Vite website (GitHub Pages)
│   ├── src/engine/           in-browser engine: models.js (RF/XGB inference), logEngine.js,
│   │                         analyst.js (offline analyst), llm.js, engine.js (stream, alerts, defense, incidents)
│   ├── src/pages/            Dashboard, Logs, Investigations, Incidents, Defense, Reports, Setup (Settings)
│   └── public/               exported models (models/*.json), demo stream & logs (data/)
├── core/                     shared Python: schema.py, log_engine.py, analyst.py
├── ml/                       download_data.py, prepare_dataset.py, train.py, export_web.py
├── backend/main.py           FastAPI service
├── models/                   trained rf_model.joblib, xgb_model.json, meta.json, metrics.json
├── data/                     raw + processed datasets and the data card (data/README.md)
├── tests/                    pytest suite + JS/Python parity fixtures
├── scripts/parity_check.mjs  browser vs Python equivalence check
└── .github/workflows/        deploy.yml (GitHub Pages), tests.yml (CI)
```

## Datasets

* **NSL-KDD** — Canadian Institute for Cybersecurity, University of New Brunswick. Tavallaee et al., *A Detailed Analysis of the KDD CUP 99 Data Set*, IEEE CISDA 2009. https://www.unb.ca/cic/datasets/nsl.html
* **Loghub** — LogPAI. Zhu et al., *Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics*, IEEE ISSRE 2023. https://github.com/logpai/loghub

Full details, label mapping and caveats: [`data/README.md`](data/README.md).

## Limitations & next steps

* NSL-KDD (derived from 1998 DARPA traffic) is the standard teaching benchmark but old. For modern traffic, retrain on **CIC-IDS2017 / CSE-CIC-IDS2018** or **UNSW-NB15**. Only `core/schema.py` (feature list and label mapping) and the training script need to change.
* Log labels come from rules (weak labels), not human annotation.
* In the browser, defense actions are simulated. Real enforcement needs the backend (or your firewall/EDR API) and proper change control.
* Source IPs/hosts on network events are synthetic display labels.

## License

MIT for the code (see `LICENSE`). Datasets keep their own terms (see `data/README.md`).

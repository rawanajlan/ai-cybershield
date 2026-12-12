import { useState } from 'react';
import { Bot, Cpu, Radio, Database, KeyRound, Server, RotateCcw, Eye, EyeOff, PlugZap, Info } from 'lucide-react';
import { engine } from '../engine/engine.js';
import { DEFAULT_MODELS } from '../engine/llm.js';
import { Card, Seg, Switch, go } from '../components/ui.jsx';

export default function Setup() {
  const s = engine.settings;
  const set = (patch) => engine.updateSettings(patch);
  const [show, setShow] = useState(false);
  const [health, setHealth] = useState('');
  const [testId, setTestId] = useState(null);
  const prov = s.llmProvider;
  const testInv = testId && engine.investigations.get(testId);

  const checkBackend = async () => {
    const base = String(s.backendUrl || '').replace(/\/+$/, '');
    if (!base) { setHealth('Enter a URL first'); return; }
    setHealth('Checking…');
    try {
      const r = await fetch(`${base}/api/health`);
      const j = await r.json();
      setHealth(r.ok ? `Connected: ${j.status} · models ${j.models_loaded ? 'loaded' : 'missing'} · LLM ${j.llm_configured ? 'configured' : 'not configured'}` : `HTTP ${r.status}`);
    } catch (e) { setHealth(`Could not reach the backend (${e.message}). Check the URL, CORS and that it is served over HTTPS.`); }
  };
  const test = () => {
    const a = engine.alerts.find((x) => x.verdict === 'malicious') || engine.alerts[0];
    if (!a) return;
    setTestId(a.id); engine.runLLM(a.id);
  };

  return (
    <>
      <Card title="AI investigation (LLM)" sub="Which model explains alerts and recommends responses" icon={Bot}>
        <Seg label="LLM provider" value={prov} onChange={(v) => set({ llmProvider: v })} options={[['offline', 'Offline analyst'], ['openai', 'OpenAI GPT'], ['anthropic', 'Anthropic Claude'], ['backend', 'FastAPI backend']]} />
        {prov === 'offline' && <div className="notice"><Info size={16} /> <span>The offline analyst explains alerts with rules and the models' evidence. It needs no key and works everywhere, including this preview.</span></div>}
        {(prov === 'openai' || prov === 'anthropic') && (
          <div className="stack">
            <label className="field"><span><KeyRound size={13} /> {prov === 'openai' ? 'OpenAI' : 'Anthropic'} API key</span>
              <div className="row" style={{ flexWrap: 'nowrap' }}>
                <input className="input" type={show ? 'text' : 'password'} autoComplete="off" value={s.apiKey} onChange={(e) => set({ apiKey: e.target.value.trim() })} placeholder={prov === 'openai' ? 'sk-…' : 'sk-ant-…'} />
                <button className="btn sm" type="button" onClick={() => setShow(!show)} aria-label={show ? 'Hide key' : 'Show key'}>{show ? <EyeOff size={15} /> : <Eye size={15} />}</button>
              </div>
              <small>Sent only to {prov === 'openai' ? 'api.openai.com' : 'api.anthropic.com'} from your browser. Use a key with a spending limit; for shared deployments use the backend instead.</small>
            </label>
            <label className="field"><span>Model</span>
              <input className="input" value={s.llmModel[prov]} onChange={(e) => set({ llmModel: { ...s.llmModel, [prov]: e.target.value.trim() || DEFAULT_MODELS[prov] } })} />
              <small>Default: {DEFAULT_MODELS[prov]}</small>
            </label>
            <Switch id="rk" checked={s.rememberKey} onChange={(v) => set({ rememberKey: v })} title="Remember key on this device" desc="Off = the key is forgotten when you close the page" />
          </div>
        )}
        {prov === 'backend' && (
          <div className="stack">
            <label className="field"><span><Server size={13} /> Backend URL</span>
              <div className="row" style={{ flexWrap: 'nowrap' }}><input className="input" value={s.backendUrl} onChange={(e) => set({ backendUrl: e.target.value.trim() })} placeholder="https://your-backend.example.com" /><button className="btn sm" onClick={checkBackend}><PlugZap size={14} /> Check</button></div>
              <small>Run <code>uvicorn backend.main:app</code> (see README). The backend keeps the OpenAI key on the server.</small>
            </label>
            {health && <div className="notice">{health}</div>}
          </div>
        )}
        {prov !== 'offline' && (
          <div className="row">
            <button className="btn pri" onClick={test} disabled={!engine.alerts.length || testInv?.loading}>{testInv?.loading ? 'Testing…' : 'Test on the latest alert'}</button>
            {testInv && !testInv.loading && (testInv.error
              ? <span className="small" style={{ color: 'var(--mal)' }}>Failed: {testInv.error}</span>
              : testInv.llm && <span className="small" style={{ color: 'var(--benign)' }}>Works ✓ <button className="btn ghost sm" onClick={() => go('investigations', { alertId: testId })}>View result</button></span>)}
          </div>
        )}
      </Card>

      <div className="grid g2">
        <Card title="Detection" icon={Cpu}>
          <label className="field"><span>Classifier</span>
            <Seg label="Classifier" value={s.model} onChange={(v) => set({ model: v })} options={[['ensemble', 'Ensemble'], ['rf', 'Random Forest'], ['xgb', 'XGBoost']]} /></label>
          <label className="field"><span>Alert sensitivity</span>
            <Seg label="Sensitivity" value={s.sensitivity} onChange={(v) => set({ sensitivity: v })} options={[['standard', 'Standard'], ['high', 'High']]} />
            <small>High also flags "normal" predictions with ≥ 30% attack probability as suspicious — more alerts, fewer misses.</small></label>
        </Card>
        <Card title="Live stream" icon={Radio}>
          <label className="field"><span>Speed: {s.speed} events / second</span>
            <input type="range" min={0.5} max={10} step={0.5} value={s.speed} onChange={(e) => set({ speed: Number(e.target.value) })} /></label>
          <div>
            {[['network', 'Network sensors (NSL-KDD)'], ['openssh', 'SSH server log (Loghub OpenSSH)'], ['linux', 'Linux syslog (Loghub Linux)'], ['apache', 'Apache error log (Loghub Apache)']].map(([k, l]) => (
              <Switch key={k} id={`src-${k}`} checked={s.sources[k]} onChange={(v) => set({ sources: { ...s.sources, [k]: v } })} title={l} />
            ))}
          </div>
        </Card>
      </div>

      <Card title="Data" icon={Database}>
        <div className="row">
          <button className="btn" onClick={() => engine.resetSession()}><RotateCcw size={15} /> Reset session</button>
          <button className="btn" onClick={() => engine.resetSettings()}><RotateCcw size={15} /> Restore default settings</button>
        </div>
        <div className="small faint">Everything runs locally in this browser. Settings are saved on this device only; alerts and incidents reset when the page reloads.</div>
      </Card>
    </>
  );
}

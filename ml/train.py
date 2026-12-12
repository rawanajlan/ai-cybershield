"""Train the AI CyberShield detection models (Random Forest + XGBoost).

Both models predict the attack category (normal / DoS / Probe / R2L / U2R);
the dashboard verdict is derived from it (benign / suspicious / malicious).
The ensemble averages the two models' probabilities.

Evaluation is reported two ways:
  * "seen attacks"  - 20 % stratified hold-out of KDDTrain+ (same attack types as training)
  * "official test" - KDDTest+, which adds 17 attack types never seen in training
                      (the realistic, harder benchmark)

Run from the repository root:  python -m ml.train
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

from core.schema import CATEGORICAL, CATEGORIES, FEATURES, VERDICT_OF_CATEGORY, VERDICTS

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data" / "processed"
MODELS = ROOT / "models"
SEED = 42

RF_PARAMS = dict(n_estimators=40, max_depth=14, min_samples_leaf=2,
                 class_weight="balanced_subsample", n_jobs=-1, random_state=SEED)
XGB_PARAMS = dict(n_estimators=120, max_depth=6, learning_rate=0.15, subsample=0.9,
                  colsample_bytree=0.8, objective="multi:softprob", tree_method="hist",
                  n_jobs=2, random_state=SEED)


def build_vocab(df: pd.DataFrame) -> dict:
    return {c: {v: i for i, v in enumerate(sorted(df[c].astype(str).unique()))} for c in CATEGORICAL}


def encode(df: pd.DataFrame, vocab: dict) -> np.ndarray:
    X = df[FEATURES].copy()
    for c in CATEGORICAL:
        X[c] = X[c].astype(str).map(vocab[c]).fillna(-1)
    return X.to_numpy(dtype=np.float32)


def sample_weights(y: np.ndarray) -> np.ndarray:
    counts = np.bincount(y, minlength=len(CATEGORIES)).astype(float)
    w = (counts.sum() / (len(CATEGORIES) * np.maximum(counts, 1))) ** 0.5
    return w[y]


def to_verdict(cat_idx: np.ndarray) -> np.ndarray:
    lut = np.array([VERDICTS.index(VERDICT_OF_CATEGORY[c]) for c in CATEGORIES])
    return lut[cat_idx]


def evaluate(y_true: np.ndarray, proba: np.ndarray) -> dict:
    pred = proba.argmax(1)
    vt, vp = to_verdict(y_true), to_verdict(pred)
    p, r, f, s = precision_recall_fscore_support(y_true, pred, labels=range(len(CATEGORIES)), zero_division=0)
    vp_, vr_, vf_, vs_ = precision_recall_fscore_support(vt, vp, labels=range(3), zero_division=0)
    attack = vt > 0
    return {
        "accuracy_category": round(float(accuracy_score(y_true, pred)), 4),
        "macro_f1_category": round(float(f1_score(y_true, pred, average="macro")), 4),
        "accuracy_verdict": round(float(accuracy_score(vt, vp)), 4),
        "macro_f1_verdict": round(float(f1_score(vt, vp, average="macro")), 4),
        "detection_rate": round(float((vp[attack] > 0).mean()), 4),
        "false_positive_rate": round(float((vp[~attack] > 0).mean()), 4),
        "per_category": {c: {"precision": round(float(p[i]), 4), "recall": round(float(r[i]), 4),
                             "f1": round(float(f[i]), 4), "support": int(s[i])} for i, c in enumerate(CATEGORIES)},
        "per_verdict": {v: {"precision": round(float(vp_[i]), 4), "recall": round(float(vr_[i]), 4),
                            "f1": round(float(vf_[i]), 4), "support": int(vs_[i])} for i, v in enumerate(VERDICTS)},
        "confusion_category": confusion_matrix(y_true, pred, labels=range(len(CATEGORIES))).tolist(),
        "confusion_verdict": confusion_matrix(vt, vp, labels=range(3)).tolist(),
    }


def fit_models(X: np.ndarray, y: np.ndarray):
    rf = RandomForestClassifier(**RF_PARAMS).fit(X, y)
    xgb = XGBClassifier(**XGB_PARAMS, num_class=len(CATEGORIES))
    xgb.fit(X, y, sample_weight=sample_weights(y))
    return rf, xgb


def main() -> None:
    MODELS.mkdir(exist_ok=True)
    train = pd.read_csv(DATA / "network_events_train.csv.gz")
    test = pd.read_csv(DATA / "network_events_test.csv.gz")
    vocab = build_vocab(train)
    cat_idx = {c: i for i, c in enumerate(CATEGORIES)}
    X, y = encode(train, vocab), train["category"].map(cat_idx).to_numpy()
    Xt, yt = encode(test, vocab), test["category"].map(cat_idx).to_numpy()

    metrics: dict = {"dataset": "NSL-KDD (KDDTrain+ / KDDTest+)", "classes": CATEGORIES, "verdicts": VERDICTS,
                     "train_rows": int(len(train)), "test_rows": int(len(test)),
                     "rf_params": {k: v for k, v in RF_PARAMS.items() if k != "n_jobs"},
                     "xgb_params": {k: v for k, v in XGB_PARAMS.items() if k != "n_jobs"}}

    # 1) Seen-attack hold-out
    Xa, Xb, ya, yb = train_test_split(X, y, test_size=0.2, stratify=y, random_state=SEED)
    rf_h, xgb_h = fit_models(Xa, ya)
    pr, px = rf_h.predict_proba(Xb), xgb_h.predict_proba(Xb)
    metrics["holdout"] = {"rf": evaluate(yb, pr), "xgb": evaluate(yb, px), "ensemble": evaluate(yb, (pr + px) / 2)}

    # 2) Final models on all of KDDTrain+, evaluated on KDDTest+
    t0 = time.time()
    rf, xgb = fit_models(X, y)
    metrics["train_seconds"] = round(time.time() - t0, 1)
    pr, px = rf.predict_proba(Xt), xgb.predict_proba(Xt)
    metrics["test"] = {"rf": evaluate(yt, pr), "xgb": evaluate(yt, px), "ensemble": evaluate(yt, (pr + px) / 2)}
    seen = set(train["attack"])
    novel = ~test["attack"].isin(seen).to_numpy()
    ens_pred = to_verdict(((pr + px) / 2).argmax(1))
    metrics["test_novel_attacks"] = {"rows": int(novel.sum()),
                                     "detected_as_threat": round(float((ens_pred[novel] > 0).mean()), 4)}

    # Feature importance
    rf_imp = dict(zip(FEATURES, rf.feature_importances_.round(5).tolist()))
    gain = xgb.get_booster().get_score(importance_type="gain")
    gain = {FEATURES[int(k[1:])] if k.startswith("f") and k[1:].isdigit() else k: v for k, v in gain.items()}
    tot = sum(gain.values()) or 1.0
    xgb_imp = {f: round(gain.get(f, 0.0) / tot, 5) for f in FEATURES}
    metrics["feature_importance"] = {"rf": rf_imp, "xgb": xgb_imp}

    # Benign baseline (used by the analyst to explain *why* an event is unusual)
    normal = train[train["category"] == "normal"]
    baseline = {f: {"p50": float(normal[f].quantile(0.5)), "p95": float(normal[f].quantile(0.95)),
                    "p99": float(normal[f].quantile(0.99)), "mean": float(normal[f].mean())}
                for f in FEATURES if f not in CATEGORICAL}

    joblib.dump(rf, MODELS / "rf_model.joblib", compress=3)
    xgb.get_booster().save_model(str(MODELS / "xgb_model.json"))
    meta = {"features": FEATURES, "categorical": CATEGORICAL, "vocab": vocab, "categories": CATEGORIES,
            "verdicts": VERDICTS, "verdict_of_category": VERDICT_OF_CATEGORY, "baseline": baseline}
    (MODELS / "meta.json").write_text(json.dumps(meta, indent=1))
    (MODELS / "metrics.json").write_text(json.dumps(metrics, indent=1))

    for split in ("holdout", "test"):
        print(f"== {split} ==")
        for m in ("rf", "xgb", "ensemble"):
            e = metrics[split][m]
            print(f"  {m:8s} verdict acc {e['accuracy_verdict']:.4f}  macroF1 {e['macro_f1_verdict']:.4f} | "
                  f"category acc {e['accuracy_category']:.4f}  macroF1 {e['macro_f1_category']:.4f} | "
                  f"detection {e['detection_rate']:.4f}  FPR {e['false_positive_rate']:.4f}")
    print("novel attacks:", metrics["test_novel_attacks"], "| train s:", metrics["train_seconds"])


if __name__ == "__main__":
    main()

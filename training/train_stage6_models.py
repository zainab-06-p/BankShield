"""Train candidate ensembles with group isolation and an untouched final test.

Synthetic: python training/train_stage6_models.py --synthetic-smoke
Real:      python training/train_stage6_models.py --data golden.jsonl --zero-day-after YYYY-MM-DD

Artifacts go to a new training run directory, never automatically to production.
"""
import argparse
import datetime
import hashlib
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.frozen import FrozenEstimator
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

from pipeline.stage5_features.extractor import FeatureExtractor
from pipeline.stage5_features.schema import CLASSES, FEATURE_NAMES, SCHEMA_HASH, SCHEMA_VERSION, schema_metadata
from pipeline.stage6_ml.decision import apply_policy
from training.evaluation import error_analysis, evaluation_report, metrics, partition, select_policy
from training.golden_set import HARD_NEGATIVE_CATEGORIES, load_golden_set


def train_stack(X_train, y_train, groups, n_estimators=200):
    """Fit OOF meta inputs with the same connected-family groups as holdouts."""
    if set(y_train) != set(range(4)):
        raise ValueError("Training requires all four classes")
    cv = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42).split(X_train, y_train, groups))
    for fit, held in cv:
        if set(groups[fit]) & set(groups[held]):
            raise ValueError("OOF group leakage")
        if set(y_train[fit]) != set(range(4)):
            raise ValueError("Each OOF training fold requires all classes; collect more independent families")

    def models():
        return (RandomForestClassifier(n_estimators=n_estimators, max_depth=24, min_samples_leaf=2,
                                       class_weight="balanced_subsample", n_jobs=1, random_state=42),
                XGBClassifier(n_estimators=n_estimators, max_depth=6, learning_rate=.08,
                              subsample=.9, colsample_bytree=.8, objective="multi:softprob",
                              num_class=4, tree_method="hist", n_jobs=1, random_state=42))

    oof = np.zeros((len(y_train), 8))
    for fit, held in cv:
        rf, xgb = models()
        rf.fit(X_train[fit], y_train[fit])
        xgb.fit(X_train[fit], y_train[fit], sample_weight=compute_sample_weight("balanced", y_train[fit]))
        oof[held] = np.hstack([rf.predict_proba(X_train[held]), xgb.predict_proba(X_train[held])])
    meta = LogisticRegression(max_iter=2000, C=1.)
    meta.fit(oof, y_train)
    rf, xgb = models()
    rf.fit(X_train, y_train)
    xgb.fit(X_train, y_train, sample_weight=compute_sample_weight("balanced", y_train))
    return rf, xgb, meta


def _base(rf, xgb, X):
    return np.hstack([rf.predict_proba(X), xgb.predict_proba(X)])


def _stack_predict(rf, xgb, meta, X):
    return meta.predict_proba(_base(rf, xgb, X))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--data", help="Analyst Golden Set JSONL, never an unversioned NPZ")
    source.add_argument("--synthetic-smoke", action="store_true")
    parser.add_argument("--zero-day-after", help="Predeclared first-seen cutoff, YYYY-MM-DD; required for real data")
    parser.add_argument("--version", default="v2.0")
    parser.add_argument("--out", default=None, help="New candidate directory (must not already exist)")
    parser.add_argument("--max-fpr", type=float, default=.01)
    parser.add_argument("--min-recall", type=float, default=.90)
    parser.add_argument("--trees", type=int, default=200, help="Predeclared tree count; do not select using test results")
    args = parser.parse_args(argv)
    if args.trees < 1 or not 0 <= args.max_fpr <= 1 or not 0 <= args.min_recall <= 1:
        parser.error("Invalid model size or risk targets")
    if not args.synthetic_smoke and not args.zero_day_after:
        parser.error("Real evaluation requires --zero-day-after chosen before examining outcomes")
    if args.synthetic_smoke and args.zero_day_after:
        parser.error("Synthetic fixtures cannot establish a zero-day evaluation")
    if args.synthetic_smoke:
        from training.stage6_dataset import fixture_records
        records = fixture_records()
        X = np.asarray([FeatureExtractor().extract(r["static"], r["twin"], r["dynamic"]) for r in records])
        y = np.asarray([CLASSES.index(r["label"]) for r in records])
        dataset_hash = hashlib.sha256(json.dumps(records, sort_keys=True).encode()).hexdigest()
    else:
        X, y, records = load_golden_set(args.data)
        dataset_hash = hashlib.sha256(Path(args.data).read_bytes()).hexdigest()
    splits, groups, excluded = partition(records, args.zero_day_after)
    train, cal, val, test = (splits[k] for k in ("train", "calibration", "validation", "test"))
    if set(y[cal]) != set(range(4)):
        raise ValueError("Calibration requires all four classes in independent groups")
    timestamp = datetime.datetime.now(datetime.timezone.utc)
    out = Path(args.out) if args.out else PROJECT_ROOT / "training" / "runs" / timestamp.strftime("%Y%m%dT%H%M%S%fZ")
    production = PROJECT_ROOT / "pipeline" / "stage6_ml" / "models"
    if out.resolve() == production.resolve() or production.resolve() in out.resolve().parents:
        raise ValueError("Training writes candidates only; production promotion requires reviewed real-data evidence")
    if out.exists():
        raise ValueError("Use a new run directory to preserve previous evidence")
    print(f"Training {len(train)} rows; calibration={len(cal)}, validation={len(val)}, test={len(test)}", flush=True)
    rf, xgb, raw_meta = train_stack(X[train], y[train], groups[train], args.trees)
    # Freeze the fitted meta learner; calibrate ONLY on a separate group holdout.
    meta = CalibratedClassifierCV(FrozenEstimator(raw_meta), method="sigmoid")
    meta.fit(_base(rf, xgb, X[cal]), y[cal])
    val_probs = _stack_predict(rf, xgb, meta, X[val])
    policy = select_policy([records[i]["is_malicious"] for i in val], val_probs, args.max_fpr, args.min_recall)
    validation = evaluation_report(X[val], y[val], val_probs, apply_policy(val_probs, policy), [records[i] for i in val])
    calibration_comparison = {}
    for name, probs in (("rf_raw", rf.predict_proba(X[val])), ("xgb_raw", xgb.predict_proba(X[val])),
                        ("stack_raw", _stack_predict(rf, xgb, raw_meta, X[val])), ("stack_sigmoid", val_probs)):
        calibration_comparison[name] = metrics(y[val], probs, probs.argmax(axis=1))
    # Policy, architecture and hyperparameters are now frozen before test access.
    probs = _stack_predict(rf, xgb, meta, X[test])
    pred = apply_policy(probs, policy)
    test_records = [records[i] for i in test]
    report = evaluation_report(X[test], y[test], probs, pred, test_records, bool(args.zero_day_after))
    diagnostics = error_analysis(X[test], y[test], probs, pred, test_records, rf)
    test_metrics = report["overall"]
    coverage = {}
    for split, ids in splits.items():
        coverage[split] = {cat: sum(not records[i]["is_malicious"] and records[i]["app_category"] == cat for i in ids)
                           for cat in HARD_NEGATIVE_CATEGORIES}
    # These are candidate review checks, never an automatic deployment gate.
    candidate_checks = {
        "independent_labels": not args.synthetic_smoke,
        "validation_constraints_met": policy["constraints_met"],
        "test_fpr_target": test_metrics["false_positive_rate"] is not None and test_metrics["false_positive_rate"] <= args.max_fpr,
        "test_recall_target": test_metrics["malicious_recall"] is not None and test_metrics["malicious_recall"] >= args.min_recall,
        "hard_negative_coverage": all(n > 0 for split in coverage.values() for n in split.values()),
    }
    metadata = {
        "model_version": args.version, "model_name": "stacked-rf-xgb-logreg-sigmoid",
        "classes": CLASSES, "feature_names": FEATURE_NAMES, "n_features": len(FEATURE_NAMES),
        "schema_version": SCHEMA_VERSION, "schema_hash": SCHEMA_HASH, "feature_schema": schema_metadata(),
        "dataset_kind": "synthetic_fixture" if args.synthetic_smoke else "analyst_golden_set",
        "dataset_sha256": dataset_hash, "n_samples": len(y), "trained_at": timestamp.isoformat(),
        "deployment_eligible": False, "deployment_status": "candidate_requires_review",
        "candidate_checks": candidate_checks, "decision_policy": policy,
        "calibration": {"method": "sigmoid", "fit_partition": "calibration", "evaluated_partition": "validation"},
        "metrics_scope": "synthetic_integration_only" if args.synthetic_smoke else "temporal_unseen_connected_groups",
        "metrics": report, "validation": validation, "calibration_comparison": calibration_comparison,
        "hard_negative_coverage": coverage,
        "split_manifest": {name: [records[i]["sample_id"] for i in ids] for name, ids in splits.items()},
        "excluded_bridge_samples": [records[i]["sample_id"] for i in excluded],
        "zero_day_after": args.zero_day_after,
        "rf_global_importance": dict(zip(FEATURE_NAMES, map(float, rf.feature_importances_))),
    }
    out.mkdir(parents=True)
    version = args.version.lstrip("v")
    for name, model in (("rf", rf), ("xgb", xgb), ("meta_learner", meta)):
        joblib.dump(model, out / f"{name}_v{version}.joblib", compress=3)
    (out / "model_metadata.json").write_text(json.dumps(metadata, indent=2, allow_nan=False), encoding="utf-8")
    (out / "error_analysis.json").write_text(json.dumps(diagnostics, indent=2, allow_nan=False), encoding="utf-8")
    print(f"Candidate artifacts: {out}. Deployment disabled pending real-data review.", flush=True)
    print(json.dumps({"scope": metadata["metrics_scope"], "checks": candidate_checks}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

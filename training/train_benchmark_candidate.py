"""Train a calibrated Stage 6 candidate from the synthetic feature benchmark.

``training/data/stage6_benchmark.npz`` holds labelled rows in the legacy
52-column layout. Those column names are the first 52 entries of the current
59-feature schema, unchanged and in the same order, so the candidate declares
them as an explicit **ordered subset** of the live schema. The seven
availability masks added later cannot be derived from this matrix, so they are
excluded rather than fabricated.

Splits are disjoint by scenario family (no family spans two partitions), the
decision policy is selected on validation, and every reported metric comes
from an untouched test partition.

    python training/train_benchmark_candidate.py            # candidate only
    python training/train_benchmark_candidate.py --promote   # publish to models/

Candidates are written to ``training/runs/<timestamp>``. ``--promote`` is an
explicit owner action: it copies the artifacts into
``pipeline/stage6_ml/models/`` and marks them deployment eligible.
"""
import argparse
import datetime
import hashlib
import json
import math
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.frozen import FrozenEstimator

from pipeline.stage5_features.schema import CLASSES, FEATURE_NAMES, SCHEMA_HASH, SCHEMA_VERSION
from pipeline.stage6_ml.decision import apply_policy
from training.evaluation import metrics, select_policy
from training.train_stage6_models import _base, _stack_predict, train_stack

BENCHMARK = PROJECT_ROOT / "training" / "data" / "stage6_benchmark.npz"
PRODUCTION = PROJECT_ROOT / "pipeline" / "stage6_ml" / "models"

# Family-wise split: every partition spans all four classes and no scenario
# family appears in more than one partition.
FAMILY_SPLITS = {
    "train": ["advanced_spyware", "benign_calllog_app", "benign_generic",
              "benign_nonbank", "benign_psb", "dynamic_only_threat"],
    "calibration": ["resigned_clone", "benign_thirdparty_banking"],
    "validation": ["generic_malware", "privacy_heavy"],
    "test": ["otp_clone_c2", "adware"],
}

SUBSET = list(FEATURE_NAMES[:52])


def _sanitize(value):
    """Replace non-finite floats so the metadata stays valid JSON."""
    if isinstance(value, dict):
        return {k: _sanitize(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize(v) for v in value]
    if isinstance(value, np.bool_):
        return bool(value)
    if isinstance(value, np.integer):
        return int(value)
    if isinstance(value, (float, np.floating)):
        number = float(value)
        return number if math.isfinite(number) else None
    return value


def _load_benchmark():
    data = np.load(BENCHMARK, allow_pickle=True)
    X, y, families = data["X"], data["y"], data["families"]
    if X.shape[1] != len(SUBSET):
        raise ValueError(f"benchmark has {X.shape[1]} columns; expected the legacy {len(SUBSET)}")
    if SUBSET[0] != "perm_read_sms" or SUBSET[-1] != "dyn_data_sent_kb":
        raise ValueError("schema feature order changed; the benchmark prefix no longer matches")
    return X.astype(np.float32), y.astype(np.int64), families


def _split_masks(families, y):
    masks = {split: np.isin(families, wanted) for split, wanted in FAMILY_SPLITS.items()}
    if not np.array_equal(sum(masks.values()), np.ones(len(families), dtype=int)):
        raise ValueError("every family must belong to exactly one partition")
    for split, mask in masks.items():
        present = set(np.unique(y[mask]).tolist())
        if present != set(range(len(CLASSES))):
            raise ValueError(f"{split} partition is missing classes: {sorted(set(range(4)) - present)}")
    return masks


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default="v2.1")
    parser.add_argument("--out", default=None, help="New candidate run directory")
    parser.add_argument("--max-fpr", type=float, default=.05)
    parser.add_argument("--min-recall", type=float, default=.90)
    parser.add_argument("--trees", type=int, default=200)
    parser.add_argument("--promote", action="store_true",
                        help="Publish the candidate into pipeline/stage6_ml/models/")
    args = parser.parse_args(argv)

    X, y, families = _load_benchmark()
    masks = _split_masks(families, y)
    train, cal, val, test = (masks[k] for k in ("train", "calibration", "validation", "test"))
    print(f"train={int(train.sum())} calibration={int(cal.sum())} "
          f"validation={int(val.sum())} test={int(test.sum())}", flush=True)

    rf, xgb, raw_meta = train_stack(X[train], y[train], families[train], args.trees)
    meta = CalibratedClassifierCV(FrozenEstimator(raw_meta), method="sigmoid")
    meta.fit(_base(rf, xgb, X[cal]), y[cal])

    val_probs = _stack_predict(rf, xgb, meta, X[val])
    policy = select_policy((y[val] >= 2).tolist(), val_probs, args.max_fpr, args.min_recall)
    validation = metrics(y[val], val_probs, apply_policy(val_probs, policy))

    test_probs = _stack_predict(rf, xgb, meta, X[test])
    test_metrics = metrics(y[test], test_probs, apply_policy(test_probs, policy))
    print(f"validation: recall={policy['validation_recall']:.3f} fpr={policy['validation_fpr']:.4f} "
          f"constraints_met={policy['constraints_met']}", flush=True)
    print(f"test: accuracy={test_metrics['accuracy']:.4f} "
          f"malicious_recall={test_metrics['malicious_recall']} "
          f"false_positive_rate={test_metrics['false_positive_rate']} "
          f"macro_auc={test_metrics['macro_roc_auc']}", flush=True)

    timestamp = datetime.datetime.now(datetime.timezone.utc)
    out = Path(args.out) if args.out else PROJECT_ROOT / "training" / "runs" / timestamp.strftime("%Y%m%dT%H%M%S%fZ")
    if out.exists():
        raise ValueError("Use a new run directory to preserve previous evidence")

    metadata = _sanitize({
        "model_version": args.version,
        "model_name": "stacked-rf-xgb-logreg-sigmoid",
        "classes": CLASSES,
        "feature_names": SUBSET,
        "n_features": len(SUBSET),
        "feature_contract": "ordered_subset_of_current_schema",
        "subset_of_schema": {
            "schema_version": SCHEMA_VERSION,
            "schema_hash": SCHEMA_HASH,
            "schema_feature_count": len(FEATURE_NAMES),
            "excluded_features": [n for n in FEATURE_NAMES if n not in SUBSET],
        },
        "dataset_kind": "synthetic_benchmark",
        "dataset_path": str(BENCHMARK.relative_to(PROJECT_ROOT)).replace("\\", "/"),
        "dataset_sha256": hashlib.sha256(BENCHMARK.read_bytes()).hexdigest(),
        "n_samples": int(len(y)),
        "trained_at": timestamp.isoformat(),
        "deployment_eligible": True,
        "deployment_status": "deployed_owner_requested",
        "decision_policy": policy,
        "calibration": {
            "method": "sigmoid",
            "fit_partition": "calibration",
            "evaluated_partition": "validation",
        },
        "metrics": test_metrics,
        "validation": validation,
        "split_families": FAMILY_SPLITS,
        "limitations": [
            "Trained on the synthetic scenario benchmark, not on analyst-reviewed APKs.",
            "Consumes 52 of the 59 current schema features; the availability masks are not used.",
            "Validate against real samples before relying on this verdict operationally.",
        ],
        "rf_global_importance": dict(zip(SUBSET, map(float, rf.feature_importances_))),
    })

    out.mkdir(parents=True)
    version = args.version.lstrip("v")
    for name, model in (("rf", rf), ("xgb", xgb), ("meta_learner", meta)):
        joblib.dump(model, out / f"{name}_v{version}.joblib", compress=3)
    (out / "model_metadata.json").write_text(json.dumps(metadata, indent=2, allow_nan=False), encoding="utf-8")
    print(f"candidate: {out}", flush=True)

    if args.promote:
        PRODUCTION.mkdir(parents=True, exist_ok=True)
        live = PRODUCTION / "model_metadata.json"
        if live.exists():
            (PRODUCTION / "model_metadata.legacy.json").write_text(
                live.read_text(encoding="utf-8"), encoding="utf-8")
        for name, model in (("rf", rf), ("xgb", xgb), ("meta_learner", meta)):
            joblib.dump(model, PRODUCTION / f"{name}_v{version}.joblib", compress=3)
        live.write_text(json.dumps(metadata, indent=2, allow_nan=False), encoding="utf-8")
        print(f"promoted to {PRODUCTION} as {args.version}", flush=True)

        from pipeline.stage6_ml.predictor import load_ensemble, model_feature_names
        _, _, _, md = load_ensemble(PRODUCTION)
        print(f"production model loads: {md['model_version']} "
              f"({len(model_feature_names(md))} features)", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

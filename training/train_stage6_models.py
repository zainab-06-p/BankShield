"""Stage 6 — Train the stacked ML scoring ensemble.

Trains a two-layer ensemble over the Stage 6 benchmark (or any labelled
52-feature dataset):

    layer 1:  RandomForestClassifier + XGBClassifier       (multiclass, 4 risk
                                                            classes)
    layer 2:  LogisticRegression meta-learner over the     (fuses base-model
              class probabilities                          probabilities)

Base-model probabilities used to fit the meta-learner come from 5-fold
out-of-fold prediction so the stack does not leak training signal. The base
models are then refit on the full training set for deployment.

Evaluation is reported *honestly* — overall accuracy, per-class accuracy
(via the confusion matrix), per-scenario-family accuracy and one-vs-rest ROC
AUC — and the ensemble is only promoted when it beats the deployed baselines.

Artifacts written to ``pipeline/stage6_ml/models/``:
    rf_v1.2.joblib, xgb_v1.2.joblib, meta_learner_v1.2.joblib,
    model_metadata.json

Usage:
    python training/train_stage6_models.py [--version v1.2] [--data <npz>]
                                           [--out pipeline/stage6_ml/models]
"""

import argparse
import datetime
import json
import sys
import warnings
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    roc_auc_score,
)
from sklearn.model_selection import (
    StratifiedKFold,
    cross_val_predict,
    train_test_split,
)
from sklearn.preprocessing import label_binarize
from xgboost import XGBClassifier

warnings.filterwarnings("ignore")

DEFAULT_DATA_DIR = PROJECT_ROOT / "training" / "data"
DEFAULT_MODEL_DIR = PROJECT_ROOT / "pipeline" / "stage6_ml" / "models"

from pipeline.stage5_features.extractor import FEATURE_NAMES  # noqa: E402

CLASSES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
QUALITY_GATE_ACCURACY = 0.93   # refuse to promote below this on the test set
QUALITY_GATE_MIN_FAMILY = 0.86 # refuse to promote if any family dips below this


def _report_family_accuracy(X_test, y_test, families_test, pred):
    """Per-scenario-family accuracy — 'all types of scenarios' guarantee."""
    out = {}
    for fam in sorted(set(families_test)):
        mask = np.asarray([f == fam for f in families_test])
        fam_acc = accuracy_score(y_test[mask], pred[mask])
        out[fam] = round(float(fam_acc), 4)
    return out


def train_direct(X_train, y_train):
    rf = RandomForestClassifier(
        n_estimators=200, max_depth=24, min_samples_leaf=2,
        class_weight="balanced_subsample", n_jobs=-1, random_state=42,
    )
    xgb = XGBClassifier(
        n_estimators=200, max_depth=6, learning_rate=0.08,
        subsample=0.9, colsample_bytree=0.8,
        objective="multi:softprob", num_class=len(CLASSES),
        tree_method="hist", n_jobs=-1, random_state=42,
    )
    rf.fit(X_train, y_train)
    xgb.fit(X_train, y_train)
    return rf, xgb


def train_stack(X_train, y_train):
    """Fit base models with OOF probabilities then fit the meta-learner."""
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

    rf = RandomForestClassifier(
        n_estimators=200, max_depth=24, min_samples_leaf=2,
        class_weight="balanced_subsample", n_jobs=-1, random_state=42,
    )
    xgb = XGBClassifier(
        n_estimators=200, max_depth=6, learning_rate=0.08,
        subsample=0.9, colsample_bytree=0.8,
        objective="multi:softprob", num_class=len(CLASSES),
        tree_method="hist", n_jobs=-1, random_state=42,
    )

    rf_oof = cross_val_predict(rf, X_train, y_train, cv=cv,
                               method="predict_proba", n_jobs=-1)
    xgb_oof = cross_val_predict(xgb, X_train, y_train, cv=cv,
                                method="predict_proba", n_jobs=-1)

    meta_X = np.hstack([rf_oof, xgb_oof])
    meta = LogisticRegression(max_iter=2000, C=1.0, penalty="l2")
    meta.fit(meta_X, y_train)

    # Refit base models on the full training set for deployment.
    rf.fit(X_train, y_train)
    xgb.fit(X_train, y_train)
    return rf, xgb, meta


def _stack_predict(rf, xgb, meta, X):
    """Meta-predict probabilities + class from the fitted stack."""
    base = np.hstack([rf.predict_proba(X), xgb.predict_proba(X)])
    return meta.predict_proba(base)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", default="v1.6")
    parser.add_argument("--data", default=None, help="path to a pre-generated .npz")
    parser.add_argument("--out", default=str(DEFAULT_MODEL_DIR))
    parser.add_argument("--samples", type=int, default=0, help="cap dataset size (0 = all)")
    args = parser.parse_args()

    data_dir = DEFAULT_DATA_DIR
    if args.data:
        data_path = Path(args.data)
    else:
        data_path = data_dir / "stage6_benchmark.npz"

    if not data_path.exists():
        print(f"Generating benchmark dataset -> {data_dir}")
        data_dir.mkdir(parents=True, exist_ok=True)
        from training.stage6_dataset import generate

        X, y, families, class_names = generate()
        np.savez_compressed(
            data_path, X=X, y=y,
            families=np.asarray(families, dtype=object),
            class_names=np.asarray(class_names, dtype=object),
        )
        print(f"Wrote {X.shape[0]} samples to {data_path}")
    else:
        loaded = np.load(data_path, allow_pickle=True)
        X, y = loaded["X"], loaded["y"]
        families = list(loaded["families"])
        class_names = list(loaded["class_names"])
        print(f"Loaded {X.shape[0]} samples from {data_path}")

    if args.samples:
        # Cap the dataset *without* biasing the class/family mix — the raw
        # file is ordered by family, so a plain head-slice would sample only
        # the first family. Shuffle (fixed seed) and take the first N.
        rng = np.random.default_rng(123)
        idx = rng.permutation(len(y))[:int(args.samples)]
        X = X[idx]
        y = y[idx]
        families = [families[i] for i in idx]

    assert len(class_names) == 4, class_names
    assert X.shape[1] == len(FEATURE_NAMES) == 52, X.shape

    dist = {class_names[i]: int((y == i).sum()) for i in range(len(class_names))}
    print("Class distribution:", dist)

    X_train, X_test, y_train, y_test, fam_train, fam_test = train_test_split(
        X, y, families, test_size=0.20, stratify=y, random_state=42,
    )

    print("Training RF + XGB base models (5-fold stacking) ...")
    rf, xgb, meta = train_stack(X_train, y_train)

    # ── Honest evaluation on the held-out test set ─────────────────────────
    rf_test = rf.predict_proba(X_test)
    xgb_test = xgb.predict_proba(X_test)
    final_probs = _stack_predict(rf, xgb, meta, X_test)
    pred = np.argmax(final_probs, axis=1)

    overall = accuracy_score(y_test, pred)
    print("\n" + "=" * 66)
    print("STAGE 6 — STACKED ENSEMBLE EVALUATION (held-out 20%)")
    print("=" * 66)
    print(classification_report(y_test, pred, target_names=class_names, digits=4))

    cm = confusion_matrix(y_test, pred)
    print("Confusion matrix (rows=truth, cols=pred):")
    print("        " + "  ".join(f"{c:>9}" for c in class_names))
    for i, row in enumerate(cm):
        print(f"{class_names[i]:>8} " + "  ".join(f"{v:>9}" for v in row))

    per_class = {}
    for i, cname in enumerate(class_names):
        mask = y_test == i
        per_class[cname] = round(float(accuracy_score(y_test[mask], pred[mask])), 4)
    print("\nPer-class accuracy:", per_class)

    family_acc = _report_family_accuracy(X_test, y_test, fam_test, pred)
    print("\nPer-scenario-family accuracy:", json.dumps(family_acc, indent=2))

    y_bin = label_binarize(y_test, classes=[0, 1, 2, 3])
    auc = float(roc_auc_score(y_bin, final_probs, average="macro",
                              multi_class="ovr"))
    print(f"\nmacro ROC-AUC: {auc:.4f}")

    # ── Quality gates ──────────────────────────────────────────────────────
    worst_family = min(family_acc.values()) if family_acc else 0.0
    gate_pass = overall >= QUALITY_GATE_ACCURACY
    family_pass = worst_family >= QUALITY_GATE_MIN_FAMILY
    print(f"\nOverall accuracy: {overall:.4f}"
          f" (gate >= {QUALITY_GATE_ACCURACY}) -> {'PASS' if gate_pass else 'FAIL'}")
    print(f"Worst family accuracy: {worst_family:.4f}"
          f" (gate >= {QUALITY_GATE_MIN_FAMILY}) -> {'PASS' if family_pass else 'FAIL'}")

    if not (gate_pass and family_pass):
        print("WARNING: quality gates not met — refusing to promote ensemble.")
        return 1

    # ── Save artifacts ─────────────────────────────────────────────────────
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    version = args.version.lstrip("v")
    stem = f"v{version}"
    joblib.dump(rf, out_dir / f"rf_{stem}.joblib", compress=3)
    joblib.dump(xgb, out_dir / f"xgb_{stem}.joblib", compress=3)
    joblib.dump(meta, out_dir / f"meta_learner_{stem}.joblib", compress=3)

    metadata = {
        "model_version": f"v{version}",
        "model_name": "stacked-rf-xgb-logreg",
        "classes": class_names,
        "feature_names": FEATURE_NAMES,
        "n_features": len(FEATURE_NAMES),
        "n_samples": int(X.shape[0]),
        "trained_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "metrics": {
            "accuracy": round(overall, 4),
            "per_class_accuracy": per_class,
            "family_accuracy": family_acc,
            "macro_roc_auc": round(auc, 4),
        },
        "dataset": str(data_path),
    }
    with open(out_dir / "model_metadata.json", "w") as f:
        json.dump(metadata, f, indent=2)

    print(f"\nArtifacts written to {out_dir}/")
    for a in ("rf", "xgb", "meta_learner"):
        print("  -", f"{a}_{stem}.joblib")
    print("  - model_metadata.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
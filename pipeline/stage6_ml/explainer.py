"""Stage 6 — SHAP-based explanation of an ML risk score.

Produces a per-app attribution: which of the 52 features pushed the app
toward (or away from) its predicted risk class, using TreeExplainer on the
stacked ensemble's RandomForest base model.

SHAP is an optional dependency here — if it is not installed or inference
fails, :func:`explain` returns ``None`` so the pipeline can still complete.
"""

from __future__ import annotations

import numpy as np

from pipeline.stage5_features.extractor import FEATURE_NAMES, validate_feature_vector
from pipeline.stage6_ml.predictor import CLASSES, load_ensemble, model_feature_names
from pipeline.stage6_ml.decision import apply_policy


def explain(feature_vector, models_dir, top_k: int = 8) -> dict | None:
    """Explain a prediction.

    Returns a dict with ``base_value``, ``expected_class_index`` and
    ``top_features`` (a list of ``{feature, contribution}`` dicts, positive =
    pushes toward the predicted class). Returns ``None`` when SHAP is not
    available or the model cannot be loaded.
    """
    try:
        import shap  # noqa: F401
    except Exception:  # pragma: no cover - environment-dependent
        return None

    try:
        rf, xgb, meta, metadata = load_ensemble(models_dir)
        arr = np.asarray(feature_vector, dtype=np.float32).reshape(-1)
        validate_feature_vector(arr)
        # The base models may consume a subset of the current schema.
        names = model_feature_names(metadata)
        X = arr[[FEATURE_NAMES.index(name) for name in names]].reshape(1, -1)

        # The verdict comes from the fused stack (meta-learner over both base
        # models), so the attribution must explain *that* class, not just RF.
        stack_probs = meta.predict_proba(
            np.hstack([rf.predict_proba(X), xgb.predict_proba(X)])
        )[0]
        pred_idx = int(apply_policy(stack_probs.reshape(1, -1), metadata["decision_policy"])[0])

        explainer = shap.TreeExplainer(rf)
        raw = explainer.shap_values(X)

        # SHAP output layouts vary by version:
        #   list[np.ndarray]            -> per-class (n, n_features)   [< 0.45]
        #   (n, n_features, n_classes)  -> per-feature-per-class slice [>= 0.45]
        if isinstance(raw, list):
            class_values = np.asarray(raw[pred_idx])[0]
            base = float(explainer.expected_value[pred_idx])
        else:
            raw = np.asarray(raw)
            if raw.ndim == 3:
                class_values = raw[0, :, pred_idx]
            else:  # single-output tree (shouldn't happen for 4 classes)
                class_values = raw[0]
            base = float(np.asarray(explainer.expected_value)[pred_idx])

        contributions = [
            {"feature": name, "contribution": round(float(class_values[i]), 6)}
            for i, name in enumerate(names)
        ]
        contributions.sort(key=lambda c: abs(c["contribution"]), reverse=True)

        return {
            "method": "shap_tree",
            "scope": "RF base model attribution for the policy-selected class; not an explanation of the fused decision",
            "model_version": metadata.get("model_version", "unknown"),
            "predicted_class": CLASSES[pred_idx],
            "base_value": round(base, 6),
            "top_features": contributions[:top_k],
        }
    except Exception:  # pragma: no cover - graceful degradation
        return None


__all__ = ["explain"]

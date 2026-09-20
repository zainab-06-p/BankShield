"""Group isolation, validation-only decision policy, and honest error reporting."""
from collections import Counter
from datetime import date

import numpy as np
from sklearn.metrics import (accuracy_score, average_precision_score,
                             classification_report, confusion_matrix, roc_auc_score)
from sklearn.model_selection import GroupShuffleSplit

from pipeline.stage5_features.schema import CLASSES, FEATURE_NAMES

GROUP_FIELDS = ("package_lineage", "developer", "malware_family", "clone_family", "campaign", "apk_family")


def connected_groups(records):
    """Union ALL shared identities, including transitive cross-field links.

    A composite key is insufficient: same developer with a different package
    must still be in the same partition. Unknown values must be empty.
    """
    parents = list(range(len(records)))

    def root(i):
        while parents[i] != i:
            parents[i] = parents[parents[i]]
            i = parents[i]
        return i

    owners = {}
    for i, row in enumerate(records):
        keys = [(field, str(row.get(field, "")).strip().casefold()) for field in GROUP_FIELDS]
        keys = [key for key in keys if key[1]]
        if not keys:
            raise ValueError(f"Sample {i} has no family identity")
        for key in keys:
            if key in owners:
                parents[root(i)] = root(owners[key])
            owners[key] = i
    return np.asarray([root(i) for i in range(len(records))])


def partition(records, zero_day_after=None, seed=42):
    groups = connected_groups(records)
    indices = np.arange(len(records))
    excluded = np.array([], dtype=int)
    if zero_day_after:
        cutoff = date.fromisoformat(zero_day_after)
        dates = [date.fromisoformat(r["first_seen"]) for r in records]
        old, new, bridge = [], [], []
        for group in np.unique(groups):
            rows = indices[groups == group]
            first, last = min(dates[i] for i in rows), max(dates[i] for i in rows)
            (new if first >= cutoff else old if last < cutoff else bridge).extend(rows)
        pool, test, excluded = np.array(old, dtype=int), np.array(new, dtype=int), np.array(bridge, dtype=int)
    else:
        a, b = next(GroupShuffleSplit(n_splits=1, test_size=.2, random_state=seed).split(indices, groups=groups))
        pool, test = indices[a], indices[b]
    if not len(test) or not len(pool):
        raise ValueError("Need disjoint pre-cutoff and genuinely new post-cutoff groups")
    a, b = next(GroupShuffleSplit(n_splits=1, test_size=.30, random_state=seed + 1).split(pool, groups=groups[pool]))
    train, hold = pool[a], pool[b]
    a, b = next(GroupShuffleSplit(n_splits=1, test_size=.5, random_state=seed + 2).split(hold, groups=groups[hold]))
    splits = {"train": train, "calibration": hold[a], "validation": hold[b], "test": test}
    for left, li in splits.items():
        for right, ri in splits.items():
            if left != right and set(groups[li]) & set(groups[ri]):
                raise ValueError(f"Group overlap: {left}/{right}")
    return splits, groups, excluded


from pipeline.stage6_ml.decision import apply_policy, validate_probabilities


def select_policy(y_malicious, probs, max_fpr=.01, min_recall=.90):
    p = validate_probabilities(probs)
    truth = np.asarray(y_malicious, dtype=bool)
    if not 0 <= max_fpr <= 1 or not 0 <= min_recall <= 1:
        raise ValueError("Targets must be in [0, 1]")
    if not truth.any() or truth.all():
        raise ValueError("Validation requires legitimate and malicious samples")
    scores = p[:, 2:].sum(axis=1)
    candidates = []
    for threshold in np.unique(np.r_[0., scores, np.nextafter(scores[scores < 1], 1.), 1.]):
        flagged = scores >= threshold
        fpr = float(flagged[~truth].mean())
        recall = float(flagged[truth].mean())
        precision = float(truth[flagged].mean()) if flagged.any() else 0.
        if fpr <= max_fpr:
            candidates.append((recall, precision, -fpr, float(threshold)))
    if not candidates:
        raise ValueError("No validation threshold meets the false-positive target")
    recall, precision, neg_fpr, threshold = max(candidates)
    return {"malicious_threshold": threshold, "max_fpr": max_fpr,
            "min_recall": min_recall, "validation_fpr": -neg_fpr,
            "validation_recall": recall, "validation_precision": precision,
            "constraints_met": recall >= min_recall, "selected_on": "validation"}


def metrics(y, probs, pred, malicious=None):
    y, pred = np.asarray(y), np.asarray(pred)
    p = validate_probabilities(probs)
    if not len(y):
        return {"n": 0, "status": "not_evaluated"}
    truth = y >= 2 if malicious is None else np.asarray(malicious, dtype=bool)
    flagged = pred >= 2
    tp, fp = int((truth & flagged).sum()), int((~truth & flagged).sum())
    tn, fn = int((~truth & ~flagged).sum()), int((truth & ~flagged).sum())
    ratio = lambda n, d: float(n / d) if d else None
    onehot = np.eye(4)[y]
    aucs, aps, calibration = {}, {}, {}
    for i, name in enumerate(CLASSES):
        target = onehot[:, i]
        aucs[name] = float(roc_auc_score(target, p[:, i])) if len(set(target)) == 2 else None
        aps[name] = float(average_precision_score(target, p[:, i])) if target.any() else None
        bins = []
        for low in np.linspace(0, .9, 10):
            mask = (p[:, i] >= low) & (p[:, i] < low + .1 if low < .9 else p[:, i] <= 1)
            if mask.any():
                bins.append({"n": int(mask.sum()), "mean_probability": float(p[mask, i].mean()),
                             "observed_frequency": float(target[mask].mean())})
        calibration[name] = bins
    return {
        "n": len(y), "accuracy": float(accuracy_score(y, pred)),
        "classification_report": classification_report(y, pred, labels=range(4), target_names=CLASSES,
                                                       output_dict=True, zero_division=0),
        "confusion_matrix": confusion_matrix(y, pred, labels=range(4)).tolist(),
        "binary_counts": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "false_positive_rate": ratio(fp, fp + tn), "false_negative_rate": ratio(fn, fn + tp),
        "specificity": ratio(tn, tn + fp), "malicious_recall": ratio(tp, tp + fn),
        "malicious_precision": ratio(tp, tp + fp),
        "macro_roc_auc": float(np.mean(list(aucs.values()))) if all(v is not None for v in aucs.values()) else None,
        "macro_pr_auc": float(np.mean(list(aps.values()))) if all(v is not None for v in aps.values()) else None,
        "per_class_roc_auc": aucs, "per_class_pr_auc": aps,
        "malicious_pr_auc": float(average_precision_score(truth, p[:, 2:].sum(axis=1))) if truth.any() else None,
        "multiclass_brier": float(np.mean(np.sum((p - onehot) ** 2, axis=1))),
        "calibration_bins": calibration,
    }


def evaluation_report(X, y, probs, pred, records, temporal=False):
    truth = np.array([r["is_malicious"] for r in records], dtype=bool)
    banking = np.array([r["is_banking"] for r in records], dtype=bool)
    twin = X[:, FEATURE_NAMES.index("twin_available")] == 1
    fake = truth & banking & np.array([
        bool(r.get("clone_family")) or r["scenario_family"] in ("resigned_clone", "otp_clone_c2", "fake_banking")
        for r in records
    ])
    masks = {
        "legitimate_banking": ~truth & banking,
        "legitimate_non_banking": ~truth & ~banking,
        "fake_banking": fake,
        "generic_malware": truth & ~fake,
        "no_reference_twin": ~twin, "reference_available_twin": twin,
        "unseen_malware_family": truth if temporal else np.zeros(len(y), dtype=bool),
        "unseen_banking_app": banking if temporal else np.zeros(len(y), dtype=bool),
    }
    masks.update({"scenario:" + f: np.array([r["scenario_family"] == f for r in records])
                  for f in sorted({r["scenario_family"] for r in records})})
    return {"overall": metrics(y, probs, pred, truth), "slices": {
        name: metrics(y[mask], probs[mask], pred[mask], truth[mask]) for name, mask in masks.items()
    }}


def error_analysis(X, y, probs, pred, records, rf):
    """Explain ALL FP/FN rows. RF SHAP is explicitly a base-model diagnostic."""
    errors, patterns, positive_features = [], Counter(), Counter()
    explainer, shap_error = None, None
    try:
        import shap
        explainer = shap.TreeExplainer(rf)
    except Exception as exc:
        shap_error = str(exc)
    for i, row in enumerate(records):
        is_fp = not row["is_malicious"] and pred[i] >= 2
        is_fn = row["is_malicious"] and pred[i] < 2
        if not (is_fp or is_fn):
            continue
        top = None
        try:
            if explainer is not None:
                raw = explainer.shap_values(X[i:i+1])
                values = np.asarray(raw[int(pred[i])])[0] if isinstance(raw, list) else np.asarray(raw)[0, :, pred[i]]
                top = [{"feature": FEATURE_NAMES[j], "value": float(X[i, j]), "contribution": float(values[j])}
                       for j in np.argsort(np.abs(values))[-8:][::-1]]
        except Exception as exc:
            shap_error = str(exc)
        kind = "FP" if is_fp else "FN"
        if is_fp and top:
            positive_features.update(e["feature"] for e in top if e["contribution"] > 0)
        patterns[(kind, row["app_category"], bool(X[i, FEATURE_NAMES.index("twin_available")]))] += 1
        errors.append({"sample_id": row["sample_id"], "kind": kind, "true_class": CLASSES[y[i]],
                       "predicted_class": CLASSES[pred[i]], "probabilities": probs[i].tolist(),
                       "twin_available": bool(X[i, FEATURE_NAMES.index("twin_available")]),
                       "app_category": row["app_category"], "features": dict(zip(FEATURE_NAMES, map(float, X[i]))),
                       "top_shap_features": top, "explanation_scope": "RF base model; not fused decision or causal proof",
                       "shap_unavailable_reason": shap_error if top is None else None})
    return {"errors": errors, "patterns": [{"kind": k[0], "category": k[1], "twin_available": k[2], "count": v}
                                             for k, v in patterns.items()],
            "recurring_positive_rf_features_in_fp": dict(positive_features.most_common()),
            "interpretation": "Recurring positive RF contributions suggest review targets; they do not prove why the fused policy erred."}

"""Shared validation and inference policy; no training dependencies."""
import numpy as np


def validate_probabilities(probs):
    p = np.asarray(probs, dtype=float)
    if p.ndim != 2 or p.shape[1] != 4 or not np.isfinite(p).all():
        raise ValueError("Expected finite four-class probabilities")
    if (p < 0).any() or (p > 1).any() or not np.allclose(p.sum(axis=1), 1, atol=1e-6):
        raise ValueError("Probabilities must sum to one")
    return p


def apply_policy(probs, policy):
    p = validate_probabilities(probs)
    threshold = float(policy["malicious_threshold"])
    if not 0 <= threshold <= 1:
        raise ValueError("Invalid malicious threshold")
    flagged = p[:, 2:].sum(axis=1) >= threshold
    return np.where(flagged, 2 + p[:, 2:].argmax(axis=1), p[:, :2].argmax(axis=1))

"""Synthetic integration fixtures ONLY; never evidence of detection accuracy.

The old generator labelled rows with a weighted sum of their input features
plus noise: circular synthetic label leakage. These fixtures instead use
explicit scenario labels, but template separability STILL makes their metrics
unsuitable for deployment or any claim about real APK performance.
All vectors now pass through the production extractor.
"""
import hashlib

import numpy as np

from pipeline.stage5_features.extractor import FeatureExtractor
from pipeline.stage5_features.schema import CLASSES, FEATURE_NAMES, SCHEMA_HASH
from training.golden_set import HARD_NEGATIVE_CATEGORIES

DEFAULT_COUNTS = {**{"benign_" + category: 100 for category in HARD_NEGATIVE_CATEGORIES},
                  "privacy_heavy": 100, "generic_malware": 100,
                  "resigned_clone": 100, "otp_clone_c2": 100, "dynamic_only_threat": 100}
RNG_SEED = 42


def fixture_records(counts=None, seed=RNG_SEED):
    rng = np.random.default_rng(seed)
    records = []
    for family, count in (DEFAULT_COUNTS if counts is None else counts).items():
        if family not in DEFAULT_COUNTS:
            raise ValueError(f"Unknown fixture scenario: {family}")
        if count < 0:
            raise ValueError("Counts must be non-negative")
        for i in range(count):
            malicious = family in ("generic_malware", "resigned_clone", "otp_clone_c2", "dynamic_only_threat")
            category = family.removeprefix("benign_")
            banking = category in ("banking", "upi_fintech", "thirdparty_banking", "resigned_clone", "otp_clone_c2")
            permissions = ["CAMERA"] if rng.random() < .6 else []
            if banking or category in ("sms", "many_permissions") or malicious:
                permissions += ["READ_SMS", "RECEIVE_SMS", "SEND_SMS"]
            if category in ("accessibility", "security", "many_permissions") or malicious:
                permissions += ["BIND_ACCESSIBILITY_SERVICE"]
            if category in ("overlay", "security", "many_permissions") or malicious:
                permissions += ["SYSTEM_ALERT_WINDOW"]
            if category in ("device_management", "security", "many_permissions"):
                permissions += ["BIND_DEVICE_ADMIN"]
            if category in ("call_log", "privacy_heavy", "many_permissions"):
                permissions += ["READ_CALL_LOG", "READ_CONTACTS", "RECORD_AUDIO"]
            permissions = ["android.permission." + p for p in permissions]
            if family == "dynamic_only_threat":
                permissions = []
            group = f"fixture-{family}-{i // 2}"
            static = {
                "permissions": {"HIGH": permissions},
                "manifest": {"package_name": group, "permissions": permissions,
                             "min_sdk": int(rng.integers(21, 30)), "target_sdk": int(rng.integers(30, 37)),
                             "intent_filters": ["android.provider.Telephony.SMS_RECEIVED"] if banking or malicious else []},
                "certificate": {"is_self_signed": bool(rng.integers(2)), "validity_days": int(rng.integers(365, 36501))},
                "strings": {"findings": {"url_http": ["https://api.example.test"] * int(rng.integers(1, 21)),
                                         "banking_keywords": ["payment"] if banking else [],
                                         "otp_regex": ["otp"] if banking or malicious else [],
                                         "base64_payload": ["payload"] if malicious or category == "obfuscation" else []},
                            "has_suspicious_urls": bool(rng.random() < .2)},
            }
            twin = None
            if family == "dynamic_only_threat":
                static["manifest"]["intent_filters"] = []
                static["strings"]["findings"]["otp_regex"] = []
                static["strings"]["findings"]["base64_payload"] = []
                static["strings"]["has_suspicious_urls"] = False
            # Sample availability for benign AND malicious scenarios.
            if rng.random() < .5:
                mismatch = family in ("resigned_clone", "otp_clone_c2")
                twin = {"status": "MATCHED", "levels": {
                    "L1": {"status": "MISMATCH" if mismatch else "MATCH", "match": not mismatch,
                           "score_contribution": 35 if mismatch else 0},
                    "L2": {"status": "COMPLETED", "critical_permissions_injected": permissions[:2] if mismatch else []},
                    "L3": {"status": "COMPLETED", "injected_classes_total": 5 if mismatch else 0},
                    "L4": {"status": "COMPLETED", "ui_similarity_score": 95 if banking else 5,
                           "classification": "CONFIRMED_VISUAL_CLONE" if banking else "UNRELATED"},
                    "L5": {"status": "COMPLETED", "injected_endpoints": [{"suspicious": True}] if mismatch else []},
                }}
            dynamic = None
            if rng.random() < .5:
                dynamic = {"status": "COMPLETED", "network_calls_count": int(rng.integers(0, 50)),
                           "dynamic_code_loading": category in ("dynamic_loading", "security") or malicious,
                           "c2_connections_count": int(rng.integers(1, 6)) if malicious else 0,
                           "data_exfiltrated": malicious, "imsi_theft_detected": malicious,
                           "shell_execution": malicious or category == "security"}
            label = "CRITICAL" if family in ("otp_clone_c2", "dynamic_only_threat") else "HIGH" if malicious else "MEDIUM" if family == "privacy_heavy" else "LOW"
            records.append({"sample_id": hashlib.sha256(f"{seed}:{family}:{i}".encode()).hexdigest(),
                            "label": label, "label_source": "synthetic", "scenario_family": family,
                            "app_category": category, "is_banking": banking, "is_malicious": malicious,
                            "package_lineage": group, "developer": group, "apk_family": group,
                            "malware_family": "", "clone_family": "", "campaign": "",
                            "first_seen": "2026-01-01", "schema_hash": SCHEMA_HASH, "feature_names": FEATURE_NAMES,
                            "static": static, "twin": twin, "dynamic": dynamic})
    return records


def generate(counts=None, seed=RNG_SEED):
    records = fixture_records(counts, seed)
    X = np.asarray([FeatureExtractor().extract(r["static"], r["twin"], r["dynamic"]) for r in records], dtype=np.float32).reshape(-1, len(FEATURE_NAMES))
    y = np.asarray([CLASSES.index(r["label"]) for r in records], dtype=np.int64)
    return X, y, [r["scenario_family"] for r in records], CLASSES

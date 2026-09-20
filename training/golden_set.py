"""Load analyst-labelled, provenance-bearing APK stage outputs (JSONL)."""
import json
import re
from datetime import date
from pathlib import Path

import numpy as np

from pipeline.stage5_features.extractor import FeatureExtractor
from pipeline.stage5_features.schema import CLASSES, FEATURE_NAMES, SCHEMA_HASH, validate_feature_vector
from training.evaluation import GROUP_FIELDS

HARD_NEGATIVE_CATEGORIES = (
    "banking", "upi_fintech", "thirdparty_banking", "sms", "call_log",
    "accessibility", "device_management", "security", "overlay",
    "many_permissions", "dynamic_loading", "obfuscation", "network_endpoints",
)


def load_golden_set(path):
    records, vectors, labels, seen = [], [], [], set()
    for line_number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        required = ("sample_id", "label", "label_source", "analyst", "evidence", "first_seen",
                    "scenario_family", "app_category", "is_banking", "is_malicious", "static", *GROUP_FIELDS)
        if any(k not in row for k in required):
            raise ValueError(f"Line {line_number}: missing provenance, stage data or grouping fields")
        if row.get("schema_hash") != SCHEMA_HASH or row.get("feature_names") != FEATURE_NAMES:
            raise ValueError(f"Line {line_number}: schema mismatch; re-extract stage outputs")
        if row["label_source"] != "analyst" or not row["analyst"] or not row["evidence"]:
            raise ValueError(f"Line {line_number}: independent analyst evidence required")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", row["sample_id"]):
            raise ValueError("sample_id must be the APK SHA-256")
        sample_id = row["sample_id"].lower()
        if sample_id in seen:
            raise ValueError(f"Duplicate APK SHA-256: {sample_id}")
        seen.add(sample_id)
        if row["label"] not in CLASSES or type(row["is_banking"]) is not bool or type(row["is_malicious"]) is not bool:
            raise ValueError("Invalid label or cohort booleans")
        if row["is_malicious"] != (row["label"] in ("HIGH", "CRITICAL")):
            raise ValueError("Label policy: HIGH/CRITICAL = analyst-confirmed malicious; LOW/MEDIUM = non-malicious")
        date.fromisoformat(row["first_seen"])
        if not row["package_lineage"] or not row["developer"] or not row["apk_family"]:
            raise ValueError("Resolve package lineage, developer and APK family before evaluation")
        if row["is_malicious"] and not row["malware_family"]:
            raise ValueError("Malicious rows require an analyst-reviewed malware family")
        if not row["static"] or not row["static"].get("manifest"):
            raise ValueError("Successful static extraction required; unavailable static analysis is not a clean APK")
        vector = FeatureExtractor().extract(row["static"], row.get("twin"), row.get("dynamic"))
        validate_feature_vector(vector)
        row["sample_id"] = sample_id
        records.append(row)
        vectors.append(vector)
        labels.append(CLASSES.index(row["label"]))
    if not records:
        raise ValueError("Golden Set is empty")
    return np.asarray(vectors, dtype=np.float32), np.asarray(labels, dtype=np.int64), records

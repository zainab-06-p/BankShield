"""BankShield — rule/ensemble score diagnostic (hand-authored expectations).

This is a *policy regression check*, not a measurement of real-world accuracy.
The expected class for each synthetic profile is authored by hand; agreement
only shows the fallback scorer follows the documented risk policy.

Run with:
    py scripts/diagnose_ml_scores.py
"""
import sys
from pathlib import Path

try:  # Windows consoles default to cp1252.
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:  # pragma: no cover
    pass

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pipeline.stage5_features.schema import FEATURE_NAMES, MASKS, NORMALIZERS
from pipeline.stage6_ml.predictor import predict

CLASSES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def vec(**kwargs):
    """Build a valid Stage 5 vector, auto-setting availability masks."""
    v = {name: 0.0 for name in FEATURE_NAMES}
    for key, value in kwargs.items():
        if key not in v:
            raise KeyError(f"Unknown feature: {key}")
        v[key] = min(1.0, max(0.0, float(value))) if key in NORMALIZERS else float(bool(value))

    # Availability masks must agree with their measurements.
    for mask, children in MASKS.items():
        if any(v[name] for name in children):
            v[mask] = 1.0
    twin_children = [n for mask, names in MASKS.items() if mask.startswith("twin_") and mask != "twin_available"
                     for n in names]
    v["twin_available"] = float(any(v[name] for name in twin_children))
    return [v[name] for name in FEATURE_NAMES]


PROFILES = [
    # (expected class, label, features)
    ("LOW", "all-zero vector", {}),
    ("LOW", "real bank: SMS auto-read + contacts + camera",
     dict(perm_read_sms=1, perm_receive_sms=1, perm_read_contacts=1, perm_camera=1)),
    ("LOW", "privacy-heavy app: contacts, call log, accounts, self-signed",
     dict(perm_read_contacts=1, perm_read_call_log=1, perm_get_accounts=1, cert_self_signed=1)),
    ("MEDIUM", "permission-heavy app with no corroborating evidence",
     dict(perm_read_sms=1, perm_receive_sms=1, perm_send_sms=1, perm_device_admin=1,
          perm_record_audio=1, perm_read_contacts=1, perm_read_call_log=1,
          perm_get_accounts=1, perm_camera=1, cert_self_signed=1)),
    ("MEDIUM", "permission-heavy app exposing accessibility + overlay",
     dict(perm_read_sms=1, perm_receive_sms=1, perm_send_sms=1, perm_accessibility=1,
          perm_system_alert=1, perm_device_admin=1, perm_record_audio=1,
          perm_read_contacts=1, perm_read_call_log=1, perm_get_accounts=1)),
    ("HIGH", "SMS filter + OTP regex + accessibility",
     dict(perm_read_sms=1, perm_receive_sms=1, manifest_sms_filter=1,
          str_otp_regex=1, perm_accessibility=1)),
    ("HIGH", "overlay + accessibility + debug-signed",
     dict(perm_system_alert=1, perm_accessibility=1, cert_self_signed=1, cert_is_debug=1,
          perm_read_sms=1, perm_receive_sms=1, perm_send_sms=1)),
    ("CRITICAL", "re-signed clone: cert mismatch, injected code, C2, UI clone",
     dict(perm_read_sms=1, perm_receive_sms=1, perm_send_sms=1, perm_accessibility=1,
          perm_system_alert=1, manifest_sms_filter=1, str_otp_regex=1,
          cert_self_signed=1, cert_not_psb=1, cert_is_debug=1,
          twin_matched=1, twin_ui_similarity=0.95, twin_cert_score=1,
          twin_perm_delta=0.8, twin_injected_classes=0.6, twin_c2_servers=0.6,
          twin_visual_clone=1)),
    ("CRITICAL", "dynamic exfiltration + C2 + overlay",
     dict(perm_read_sms=1, perm_accessibility=1, dyn_data_exfiltrated=1,
          dyn_c2_count=1, dyn_overlay=1, dyn_otp_apis=1)),
]


def main():
    width = 58
    print("=" * 100)
    print("  BankShield score diagnostic — hand-authored policy expectations")
    print("  This is NOT an accuracy measurement against real APKs.")
    print("=" * 100)
    print(f"  {'Profile':<{width}} {'Expected':<9} {'Got':<9} {'Score':>6}  Method")
    print("  " + "-" * 92)

    passed = 0
    for expected, label, features in PROFILES:
        result = predict(vec(**features))
        got = result["risk_class"]
        score = result.get("score")
        method = result["method"]
        ok = got == expected
        passed += ok
        flag = "" if ok else "  <-- MISMATCH"
        score_text = f"{score:.1f}" if score is not None else f"{result['confidence']:.2f}"
        print(f"  {label:<{width}} {expected:<9} {got:<9} {score_text:>6}  {method}{flag}")

    total = len(PROFILES)
    print("\n" + "=" * 100)
    print(f"  Policy agreement: {passed}/{total} ({100.0 * passed / total:.0f}%)")
    if passed != total:
        print("  Review the scorer or update the documented policy, not the expectation.")
    print("=" * 100)
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())

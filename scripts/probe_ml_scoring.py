"""
BankShield - ML Scoring Probe
Tests 15 named APK profiles across all 4 risk classes.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pipeline.stage5_features.extractor import FEATURE_NAMES
from pipeline.stage6_ml.predictor import predict, MODEL_DIR

CLASSES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def vec(**overrides):
    v = dict.fromkeys(FEATURE_NAMES, 0.0)
    for k, val in overrides.items():
        assert k in v, f"Unknown feature: {k}"
        v[k] = float(val)
    return [v[name] for name in FEATURE_NAMES]


PROFILES = [
    # (label, expected_class_or_None, feature_kwargs)

    # BENIGN profiles
    ("BENIGN-001  all-zero features",                    "LOW",
     {}),
    ("BENIGN-002  genuine PSB app (camera+contacts)",   "LOW",
     dict(perm_camera=1.0, perm_read_contacts=0.5, cert_not_psb=0.0, manifest_target_sdk=0.9)),
    ("BENIGN-003  official bank app certified",          "LOW",
     dict(cert_self_signed=0.1, cert_not_psb=0.0, manifest_target_sdk=0.8)),
    ("BENIGN-004  F-Droid/sideload  cert_not_psb=1 no twin", "LOW",
     dict(cert_not_psb=1.0, cert_self_signed=1.0, perm_camera=1.0, twin_matched=0.0)),

    # MEDIUM profiles
    ("MEDIUM-001  privacy-heavy adware",                "MEDIUM",
     dict(perm_read_contacts=1.0, perm_read_call_log=1.0, perm_get_accounts=1.0,
          cert_self_signed=0.5, cert_not_psb=1.0)),
    ("MEDIUM-002  adware with URL tracking + twin match", "MEDIUM",
     dict(str_ip_count=0.7, str_url_count=0.8, str_suspicious_urls=1.0,
          perm_read_contacts=1.0, perm_get_accounts=1.0, cert_self_signed=0.8,
          cert_not_psb=1.0, twin_matched=1.0, twin_cert_score=0.5,
          manifest_allow_backup=1.0)),
    ("MEDIUM-003  SMS interception + contacts + accounts",  "MEDIUM",
     dict(perm_read_sms=1.0, perm_read_contacts=1.0, perm_get_accounts=1.0,
          cert_self_signed=1.0, cert_not_psb=1.0, cert_is_debug=1.0,
          str_otp_regex=0.5, twin_matched=1.0, twin_cert_score=0.5,
          str_url_count=0.4, str_suspicious_urls=1.0)),

    # HIGH profiles
    ("HIGH-001  resigned clone no C2",                  "HIGH",
     dict(perm_read_sms=1.0, perm_receive_sms=1.0, cert_self_signed=1.0,
          cert_not_psb=1.0, cert_is_debug=1.0, twin_matched=1.0,
          twin_ui_similarity=0.88, twin_cert_score=1.0, twin_perm_delta=0.4,
          manifest_sms_filter=1.0)),
    ("HIGH-002  accessibility + overlay + twin match",  "HIGH",
     dict(perm_accessibility=1.0, perm_system_alert=1.0, perm_read_sms=1.0,
          cert_self_signed=1.0, cert_not_psb=1.0,
          twin_matched=1.0, twin_cert_score=1.0, twin_perm_delta=0.5,
          manifest_sms_filter=1.0, str_otp_regex=1.0, str_base64_payload=1.0)),
    ("HIGH-003  device admin + SMS + twin cert mismatch", "HIGH",
     dict(perm_device_admin=1.0, perm_read_sms=1.0, perm_receive_sms=1.0,
          perm_send_sms=1.0, cert_self_signed=1.0, cert_not_psb=1.0,
          twin_matched=1.0, twin_cert_score=1.0, twin_ui_similarity=0.8,
          twin_perm_delta=0.4, manifest_sms_filter=1.0)),

    # CRITICAL profiles
    ("CRIT-001  full OTP clone flagship threat",        "CRITICAL",
     dict(perm_read_sms=1.0, perm_receive_sms=1.0, perm_send_sms=1.0,
          perm_accessibility=1.0, perm_system_alert=1.0,
          cert_self_signed=1.0, cert_not_psb=1.0, cert_is_debug=1.0,
          manifest_sms_filter=1.0, manifest_boot_filter=1.0,
          twin_matched=1.0, twin_ui_similarity=1.0, twin_cert_score=1.0,
          twin_perm_delta=1.0, twin_injected_classes=1.0, twin_c2_servers=1.0,
          twin_visual_clone=1.0, str_otp_regex=1.0, str_base64_payload=1.0,
          str_suspicious_urls=1.0)),
    ("CRIT-002  OTP clone + C2 + dynamic exfil",        "CRITICAL",
     dict(perm_read_sms=1.0, perm_receive_sms=1.0, perm_send_sms=1.0,
          perm_accessibility=1.0, perm_system_alert=1.0,
          cert_self_signed=1.0, cert_not_psb=1.0,
          twin_matched=1.0, twin_ui_similarity=0.95, twin_cert_score=1.0,
          twin_c2_servers=1.0, twin_visual_clone=1.0, twin_perm_delta=0.8,
          dyn_c2_count=1.0, dyn_data_exfiltrated=1.0,
          dyn_overlay=1.0, dyn_otp_apis=1.0, str_otp_regex=1.0)),
    ("CRIT-003  banking trojan IMSI+shell exec",         "CRITICAL",
     dict(perm_read_sms=1.0, perm_receive_sms=1.0,
          perm_accessibility=1.0, perm_system_alert=1.0, perm_device_admin=1.0,
          cert_self_signed=1.0, cert_not_psb=1.0,
          twin_matched=1.0, twin_visual_clone=1.0, twin_c2_servers=1.0,
          dyn_imsi_theft=1.0, dyn_shell_exec=1.0, dyn_dex_load=1.0,
          dyn_data_exfiltrated=1.0, dyn_c2_count=1.0,
          str_suspicious_cmds=1.0, str_base64_payload=1.0)),
    ("CRIT-004  Cerberus-style resigned PSB clone",      "CRITICAL",
     dict(perm_read_sms=1.0, perm_receive_sms=1.0, perm_send_sms=1.0,
          perm_accessibility=1.0, cert_self_signed=1.0, cert_not_psb=1.0,
          cert_is_debug=1.0, twin_matched=1.0, twin_ui_similarity=0.97,
          twin_cert_score=1.0, twin_perm_delta=0.6,
          twin_injected_classes=0.5, twin_c2_servers=0.5,
          twin_visual_clone=1.0, manifest_sms_filter=1.0,
          str_otp_regex=1.0, str_suspicious_urls=1.0)),

    # EDGE CASES (no expected — just observe)
    ("EDGE-001  SMS perm only, no other signals",       None,
     dict(perm_read_sms=1.0)),
    ("EDGE-002  debug cert only, no perms",             None,
     dict(cert_is_debug=1.0, cert_self_signed=1.0)),
    ("EDGE-003  high UI sim but genuine PSB cert",      "LOW",
     dict(twin_matched=1.0, twin_ui_similarity=0.99, cert_not_psb=0.0)),
    ("EDGE-004  all dynamic signals, no static",        None,
     dict(dyn_c2_count=1.0, dyn_data_exfiltrated=1.0, dyn_overlay=1.0,
          dyn_otp_apis=1.0, dyn_network_calls=1.0, dyn_foreign_ips=0.8)),
]


def bar(p, width=12):
    f = int(p * width)
    return "#" * f + "." * (width - f)


def run():
    SEP = "=" * 95
    print(SEP)
    print(f"  BankShield ML Scoring Probe  |  Model: stacked-rf-xgb-logreg v1.6")
    print(f"  Artifacts: {MODEL_DIR}")
    print(SEP)

    passed = failed = 0
    results_table = []

    for label, expected, kwargs in PROFILES:
        fvec = vec(**kwargs)
        r = predict(fvec)
        cls = r["risk_class"]
        conf = r["confidence"]
        method = r["method"]
        probs = r["probabilities"]

        method_tag = "[FALLBACK]" if method == "rule_based" else "[ensemble]"

        prob_str = "  ".join(
            f"{c}:{bar(probs.get(c, 0))}{probs.get(c, 0):.3f}"
            for c in CLASSES
        )

        if expected is not None:
            ok = cls == expected
            if ok:
                passed += 1
                verdict = "PASS"
            else:
                failed += 1
                verdict = f"FAIL(got {cls}, exp {expected})"
        else:
            verdict = "OBSERVE"

        results_table.append((label, method_tag, cls, conf, prob_str, verdict))

    # Print results
    for label, method_tag, cls, conf, prob_str, verdict in results_table:
        print(f"\n  [{verdict:<24}] {label}")
        print(f"    Method: {method_tag}  |  Result: {cls}  (conf: {conf:.4f})")
        print(f"    Probs : {prob_str}")

    # Summary
    total = passed + failed
    pct = (100.0 * passed / total) if total else 0.0
    print(f"\n{SEP}")
    print(f"  RESULT: {passed}/{total} expectations PASSED ({pct:.1f}%)"
          + ("  *** FAILURES DETECTED ***" if failed else "  ALL CORRECT"))
    print(SEP)

    # Monotonicity check
    print("\n--- Monotonicity Check: Adding threat signals one-by-one ---")
    print(f"  (Confirms CRITICAL probability increases as evidence accumulates)\n")
    signals = [
        ("cert_self_signed",   1.0),
        ("cert_not_psb",       1.0),
        ("perm_read_sms",      1.0),
        ("perm_receive_sms",   1.0),
        ("perm_send_sms",      1.0),
        ("manifest_sms_filter", 1.0),
        ("twin_matched",       1.0),
        ("twin_ui_similarity", 0.95),
        ("twin_cert_score",    1.0),
        ("twin_c2_servers",    1.0),
        ("twin_visual_clone",  1.0),
        ("str_otp_regex",      1.0),
        ("dyn_c2_count",       1.0),
        ("dyn_data_exfiltrated", 1.0),
    ]
    accumulated = {}
    prev_crit = 0.0
    monotone = True
    for feat, val in signals:
        accumulated[feat] = val
        r = predict(vec(**accumulated))
        crit_p = r["probabilities"]["CRITICAL"]
        low_p  = r["probabilities"]["LOW"]
        trend = " ^" if crit_p > prev_crit else (" =" if crit_p == prev_crit else " v")
        if crit_p < prev_crit:
            monotone = False
            trend += " *** NON-MONOTONE ***"
        print(f"  + {feat:<35} -> {r['risk_class']:<10}  CRIT:{crit_p:.3f}{trend}  LOW:{low_p:.3f}")
        prev_crit = crit_p
    print(f"\n  Monotonicity: {'PASS - CRITICAL prob never decreases' if monotone else 'WARN - dips detected'}")
    print()


if __name__ == "__main__":
    run()

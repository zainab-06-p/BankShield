"""
BankShield - ML Score Accuracy Diagnostic
Compares model predictions vs. ground_truth_risk() for each profile.
This answers: is the model wrong, or were the test expectations wrong?
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pipeline.stage5_features.extractor import FEATURE_NAMES
from pipeline.stage6_ml.predictor import predict
from training.stage6_dataset import ground_truth_risk, risk_to_class, RISK_BUCKETS

CLASSES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

def vec(**kwargs):
    v = dict.fromkeys(FEATURE_NAMES, 0.0)
    for k, val in kwargs.items():
        assert k in v, f"Unknown feature: {k}"
        v[k] = float(val)
    return v  # return dict for ground_truth_risk too

PROFILES = [
    # (label, feature_kwargs)
    ("BENIGN-001  all-zero features",
     {}),
    ("BENIGN-002  genuine PSB app (camera+contacts)",
     dict(perm_camera=1.0, perm_read_contacts=0.5, cert_not_psb=0.0, manifest_target_sdk=0.9)),
    ("BENIGN-003  official bank app certified",
     dict(cert_self_signed=0.1, cert_not_psb=0.0, manifest_target_sdk=0.8)),

    ("MEDIUM-001  privacy-heavy adware",
     dict(perm_read_contacts=1.0, perm_read_call_log=1.0, perm_get_accounts=1.0,
          cert_self_signed=0.5, cert_not_psb=1.0)),
    ("MEDIUM-002  adware with URL tracking",
     dict(str_ip_count=0.5, str_url_count=0.6, str_suspicious_urls=1.0,
          perm_read_contacts=0.8, cert_self_signed=0.5, cert_not_psb=1.0)),
    ("MEDIUM-003  suspicious SMS but no twin",
     dict(perm_read_sms=1.0, cert_self_signed=1.0, cert_not_psb=1.0,
          cert_is_debug=1.0, str_otp_regex=0.5)),

    ("HIGH-001  resigned clone no C2",
     dict(perm_read_sms=1.0, perm_receive_sms=1.0, cert_self_signed=1.0,
          cert_not_psb=1.0, cert_is_debug=1.0, twin_matched=1.0,
          twin_ui_similarity=0.88, twin_cert_score=1.0, twin_perm_delta=0.4,
          manifest_sms_filter=1.0)),
    ("HIGH-002  accessibility + overlay spyware",
     dict(perm_accessibility=1.0, perm_system_alert=1.0, perm_read_sms=1.0,
          cert_self_signed=1.0, cert_not_psb=1.0, manifest_sms_filter=1.0,
          str_otp_regex=1.0, str_base64_payload=1.0)),
    ("HIGH-003  device admin + SMS trinity",
     dict(perm_device_admin=1.0, perm_read_sms=1.0, perm_receive_sms=1.0,
          perm_send_sms=1.0, cert_self_signed=1.0, cert_not_psb=1.0,
          manifest_sms_filter=1.0)),

    ("CRIT-001  full OTP clone flagship threat",
     dict(perm_read_sms=1.0, perm_receive_sms=1.0, perm_send_sms=1.0,
          perm_accessibility=1.0, perm_system_alert=1.0,
          cert_self_signed=1.0, cert_not_psb=1.0, cert_is_debug=1.0,
          manifest_sms_filter=1.0, manifest_boot_filter=1.0,
          twin_matched=1.0, twin_ui_similarity=1.0, twin_cert_score=1.0,
          twin_perm_delta=1.0, twin_injected_classes=1.0, twin_c2_servers=1.0,
          twin_visual_clone=1.0, str_otp_regex=1.0, str_base64_payload=1.0,
          str_suspicious_urls=1.0)),
    ("CRIT-002  OTP clone + C2 + dynamic exfil",
     dict(perm_read_sms=1.0, perm_receive_sms=1.0, perm_send_sms=1.0,
          perm_accessibility=1.0, perm_system_alert=1.0,
          cert_self_signed=1.0, cert_not_psb=1.0,
          twin_matched=1.0, twin_ui_similarity=0.95, twin_cert_score=1.0,
          twin_c2_servers=1.0, twin_visual_clone=1.0, twin_perm_delta=0.8,
          dyn_c2_count=1.0, dyn_data_exfiltrated=1.0,
          dyn_overlay=1.0, dyn_otp_apis=1.0, str_otp_regex=1.0)),
    ("CRIT-003  banking trojan IMSI+shell exec",
     dict(perm_read_sms=1.0, perm_receive_sms=1.0,
          perm_accessibility=1.0, perm_system_alert=1.0, perm_device_admin=1.0,
          cert_self_signed=1.0, cert_not_psb=1.0,
          twin_matched=1.0, twin_visual_clone=1.0, twin_c2_servers=1.0,
          dyn_imsi_theft=1.0, dyn_shell_exec=1.0, dyn_dex_load=1.0,
          dyn_data_exfiltrated=1.0, dyn_c2_count=1.0,
          str_suspicious_cmds=1.0, str_base64_payload=1.0)),
    ("CRIT-004  Cerberus-style resigned PSB clone",
     dict(perm_read_sms=1.0, perm_receive_sms=1.0, perm_send_sms=1.0,
          perm_accessibility=1.0, cert_self_signed=1.0, cert_not_psb=1.0,
          cert_is_debug=1.0, twin_matched=1.0, twin_ui_similarity=0.97,
          twin_cert_score=1.0, twin_perm_delta=0.6,
          twin_injected_classes=0.5, twin_c2_servers=0.5,
          twin_visual_clone=1.0, manifest_sms_filter=1.0,
          str_otp_regex=1.0, str_suspicious_urls=1.0)),

    ("EDGE-001  SMS perm only, no other signals",
     dict(perm_read_sms=1.0)),
    ("EDGE-002  debug cert only, no perms",
     dict(cert_is_debug=1.0, cert_self_signed=1.0)),
    ("EDGE-003  high UI sim but genuine PSB cert",
     dict(twin_matched=1.0, twin_ui_similarity=0.99, cert_not_psb=0.0)),
    ("EDGE-004  all dynamic signals, no static",
     dict(dyn_c2_count=1.0, dyn_data_exfiltrated=1.0, dyn_overlay=1.0,
          dyn_otp_apis=1.0, dyn_network_calls=1.0, dyn_foreign_ips=0.8)),
]

# Risk bucket thresholds for display
THRESHOLDS = {cls: thr for cls, thr in RISK_BUCKETS}


def thresh_bar(risk):
    """Show where the risk score falls relative to class boundaries."""
    # LOW: 0-8, MEDIUM: 8-16, HIGH: 16-30, CRITICAL: 30+
    buckets = [(0, 8, "LOW"), (8, 16, "MEDIUM"), (16, 30, "HIGH"), (30, 60, "CRITICAL")]
    for lo, hi, cls in buckets:
        if lo <= risk < hi:
            pos = int((risk - lo) / (hi - lo) * 10)
            return f"{cls}[{'|' * pos}{'.' * (10 - pos)}] risk={risk:.2f}"
    return f"CRITICAL[##########] risk={risk:.2f}"


def run():
    SEP = "=" * 100
    print(SEP)
    print("  BankShield ML Score Diagnostic")
    print("  Columns: [ground_truth_class | model_prediction | MATCH?]")
    print("  Ground truth = ground_truth_risk() from training/stage6_dataset.py")
    print(SEP)

    model_vs_gt_correct = 0
    model_vs_gt_total = 0
    discrepancies = []

    print(f"\n  {'Profile':<45} {'GT Risk':>8} {'GT Class':<10} {'Model':<10} {'Conf':>6}  {'Match?'}")
    print("  " + "-" * 90)

    for label, kwargs in PROFILES:
        fdict = vec(**kwargs)
        fvec = [fdict[n] for n in FEATURE_NAMES]

        # Ground truth
        risk = ground_truth_risk(fdict)
        gt_class = risk_to_class(risk)

        # Model prediction
        r = predict(fvec)
        model_class = r["risk_class"]
        conf = r["confidence"]
        method = r["method"]

        match = "YES" if model_class == gt_class else "NO "
        flag = "" if model_class == gt_class else " <-- DISCREPANCY"

        model_vs_gt_total += 1
        if model_class == gt_class:
            model_vs_gt_correct += 1
        else:
            discrepancies.append((label, risk, gt_class, model_class, conf, fdict))

        print(f"  {label:<45} {risk:>8.2f} {gt_class:<10} {model_class:<10} {conf:>6.3f}  [{match}]{flag}")

    # Summary
    pct = 100.0 * model_vs_gt_correct / model_vs_gt_total
    print(f"\n{SEP}")
    print(f"  Model vs Ground Truth: {model_vs_gt_correct}/{model_vs_gt_total} correct ({pct:.1f}%)")
    print(SEP)

    # Deep dive on discrepancies
    if discrepancies:
        print(f"\n  DISCREPANCIES (model disagrees with ground truth function):")
        print(f"  " + "-" * 90)
        for label, risk, gt_class, model_class, conf, fdict in discrepancies:
            print(f"\n  Profile: {label}")
            print(f"  Risk score: {risk:.2f}  -> GT class: {gt_class}")
            print(f"  Model said: {model_class} (conf {conf:.3f})")
            print(f"  Score position: {thresh_bar(risk)}")

            # Explain direction of error
            ci = CLASSES.index(gt_class)
            mi = CLASSES.index(model_class)
            if mi < ci:
                print(f"  Diagnosis: model UNDERESTIMATES (says {model_class}, should be {gt_class})")
                print(f"  Implication: real THREAT may be missed at this risk level")
            else:
                print(f"  Diagnosis: model OVERESTIMATES (says {model_class}, should be {gt_class})")
                print(f"  Implication: false positive possible at this risk level")

            # Show the active (non-zero) features
            active = [(k, v) for k, v in fdict.items() if v > 0]
            active.sort(key=lambda x: -x[1])
            print(f"  Active features ({len(active)}): " +
                  "  ".join(f"{k}={v:.2f}" for k, v in active[:8]))
            if len(active) > 8:
                print(f"    ... and {len(active)-8} more")

    # Class boundary analysis
    print(f"\n{SEP}")
    print("  Ground Truth Risk Thresholds:")
    for cls, thr in RISK_BUCKETS:
        print(f"    {cls:<10}: score >= {thr:.1f}")
    print()

    # Score breakdown for each profile
    print("  Score breakdown (ground_truth_risk components):")
    print("  (Helps see which signals are near a class boundary)")
    print(f"\n  {'Profile':<45} {'Score':>7}  {'Margin to next boundary':>30}")
    print("  " + "-" * 85)
    boundaries = [t for _, t in RISK_BUCKETS]
    for label, kwargs in PROFILES:
        fdict = vec(**kwargs)
        risk = ground_truth_risk(fdict)
        gt_class = risk_to_class(risk)
        # distance to nearest boundary above and below
        above = [b for b in boundaries if b > risk]
        below = [b for b in boundaries if b <= risk]
        dist_up = min(above) - risk if above else float('inf')
        dist_dn = risk - max(below) if below else float('inf')
        margin_note = f"  +{dist_up:.1f} to {risk_to_class(risk + dist_up + 0.01) if dist_up < 99 else 'top'}, -{dist_dn:.1f} from boundary"
        print(f"  {label:<45} {risk:>7.2f}  {margin_note}")


if __name__ == "__main__":
    run()

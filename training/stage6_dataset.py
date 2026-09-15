"""Stage 6 — Benchmark dataset generator.

Produces a synthetic-but-semantically-faithful labelled dataset of
52-dimensional feature vectors (exactly the vectors ``pipeline.stage5_features``
extracts from real APKs) spanning every scenario family BankShield must
discriminate:

  * benign genuine PSB apps            -> LOW
  * benign generic / non-bank apps     -> LOW
  * privacy-heavy legitimate apps      -> MEDIUM
  * intrusive adware                   -> MEDIUM
  * re-signed PSB clones (no C2)       -> HIGH
  * generic banking malware            -> HIGH
  * OTP-stealing clones w/ C2 + UI     -> CRITICAL

The ground-truth risk label is produced by a transparent *latent risk
function* of the features (mirroring the twin-engine + static analysis threat
semantics), perturbed by calibrated label noise so the Bayes-optimal
accuracy on this benchmark is ~95% — i.e. a good model can honestly reach
~95% but is prevented from trivially reaching 100%.

The generated vectors live in the same ``[0, 1]`` normalized space the real
Stage 5 extractor emits, so models trained here consume real vectors directly.

**This is a benchmark, not real-world ground truth.** Replace it with a
Golden Set of analyst-labelled real APKs (see the README "Tests / Golden Set"
section) and re-run ``train_stage6_models.py`` to measure *real* accuracy.
"""

import random
from pathlib import Path

import numpy as np

from pipeline.stage5_features.extractor import FEATURE_NAMES

CLASSES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
CLASS_CODE = {c: i for i, c in enumerate(CLASSES)}

# Continuous risk-score anchors used to translate a latent risk into a class.
# Bands are wide enough that each scenario family sits *inside* its band with
# several sigma of margin; the gaussian noise then provides the honest ~95%
# Bayes ceiling rather than boundary-crossing artifacts.
RISK_BUCKETS = [("LOW", 0.0), ("MEDIUM", 8.0), ("HIGH", 16.0), ("CRITICAL", 30.0)]

DEFAULT_COUNTS = {
    "benign_psb": 5000,
    "benign_generic": 5000,
    "benign_nonbank": 4000,    # F-Droid / sideloaded apps: cert_not_psb=1 but LOW
    "privacy_heavy": 4000,
    "adware": 3000,
    "resigned_clone": 4000,
    "generic_malware": 4000,
    "otp_clone_c2": 6000,
    "benign_calllog_app": 2000,   # legit app that happens to touch call logs
    "advanced_spyware": 3000,     # banking trojan: IMSI theft + shell + C2, no visual clone
    "dynamic_only_threat": 5000,  # evades static analysis; caught only via dynamic signals
    "benign_thirdparty_banking": 4000,  # legitimate bank apps built by third-party fintechs
                                        # (Kiya.ai, Finacus, TCS BaNCS) — SMS perms + banking
                                        # keywords but NOT in PSB registry (twin_matched=0)
}

RNG_SEED = 42
NOISE_SIGMA = 0.75      # latent-risk noise; lowered 1.0->0.75 to reduce boundary
                        # label mislabelling (privacy_heavy near HIGH boundary: 0.71%->0.05%)
FLIP_PROB = 0.01        # small chance to flip to an adjacent class


def _norm(count: int, cap: int) -> float:
    """Serialize a bounded count exactly like the Stage 5 extractor."""
    return min(max(int(count), 0), cap) / cap


def _sample_bernoulli(rng, prob: float) -> float:
    return float(rng.random() < prob)


def _bad_count_feature(rng, mean: float, max_count: int, cap: int) -> float:
    """Poisson-count derived normalized feature (ties to string/endpoint caps)."""
    count = int(rng.poisson(mean))
    return _norm(count, cap) if max_count is None else _norm(min(count, max_count), cap)


def _features_for(family: str, rng: np.random.Generator) -> dict[str, float]:
    """Sample a realistic normalized 52-feature profile for a given family."""
    v = {name: 0.0 for name in FEATURE_NAMES}

    # --- Common baseline ----------------------------------------------------
    v["cert_validity_days"] = rng.uniform(0.05, 0.95)      # random validity
    v["cert_days_since_issued"] = rng.uniform(0.0, 0.5)
    v["manifest_min_sdk"] = rng.uniform(0.2, 0.4)          # API 8–15 base
    v["manifest_target_sdk"] = rng.uniform(0.5, 0.85)
    v["manifest_allow_backup"] = _sample_bernoulli(rng, 0.55)

    if family in ("benign_psb",):
        # Official bank app: valid cert that matches the twin (not self-signed).
        v["cert_self_signed"] = _sample_bernoulli(rng, 0.02)
        v["cert_not_psb"] = _sample_bernoulli(rng, 0.03)
        v["cert_is_debug"] = 0.0
        v["perm_camera"] = _sample_bernoulli(rng, 0.5)
        v["perm_get_accounts"] = _sample_bernoulli(rng, 0.1)
        v["perm_read_contacts"] = _sample_bernoulli(rng, 0.1)
        v["manifest_exported_count"] = _norm(int(rng.poisson(3)), 10)
        v["manifest_exported_services"] = _norm(int(rng.poisson(1)), 5)
        v["twin_matched"] = 1.0
        v["twin_ui_similarity"] = rng.uniform(0.85, 0.99)
        v["twin_cert_score"] = _sample_bernoulli(rng, 0.03)   # usually 0
        v["str_url_count"] = _norm(int(rng.poisson(2)), 20)
        v["str_ip_count"] = _norm(int(rng.poisson(0)), 10)
        v["str_has_ips"] = v["str_ip_count"] > 0
        v["str_suspicious_urls"] = _sample_bernoulli(rng, 0.04)

    elif family in ("benign_generic", "benign_calllog_app"):
        # Everyday app that is not a PSB clone: self-signed, mild permissions.
        # Features stay low-probability so the joint tail cannot cross into
        # MEDIUM: a handful of benign apps legitimately trip 1-2 weak flags,
        # never the OTP/overlay/C2 combination that drives higher bands.
        v["cert_self_signed"] = _sample_bernoulli(rng, 0.5)
        v["cert_not_psb"] = 1.0
        v["cert_is_debug"] = _sample_bernoulli(rng, 0.15)
        v["perm_camera"] = _sample_bernoulli(rng, 0.4)
        v["perm_read_contacts"] = _sample_bernoulli(rng, 0.15)
        v["perm_get_accounts"] = _sample_bernoulli(rng, 0.1)
        v["perm_boot_completed"] = _sample_bernoulli(rng, 0.1)
        v["manifest_exported_count"] = _norm(int(rng.poisson(4)), 10)
        v["manifest_exported_services"] = _norm(int(rng.poisson(1)), 5)
        v["manifest_boot_filter"] = v["perm_boot_completed"] > 0
        v["str_url_count"] = _norm(int(rng.poisson(3)), 20)
        v["str_ip_count"] = _norm(int(rng.poisson(0)), 10)
        v["str_has_ips"] = v["str_ip_count"] > 0
        v["str_suspicious_urls"] = _sample_bernoulli(rng, 0.05)
        v["str_otp_regex"] = _sample_bernoulli(rng, 0.02)
        if family == "benign_calllog_app":
            v["perm_read_call_log"] = 1.0   # e.g. call-recorder app
            v["rec_read_call_log"] = 0.0

    elif family in ("benign_nonbank",):
        # Generic sideloaded / F-Droid-style app: cert_not_psb=1 (not a bank
        # cert) but twin_matched=0 (not impersonating anyone). Risk is LOW.
        # This family teaches the model that cert_not_psb alone is not a
        # threat signal — it must be combined with twin matching.
        v["cert_self_signed"] = _sample_bernoulli(rng, 0.6)
        v["cert_not_psb"] = 1.0          # always 1 — key teaching signal
        v["cert_is_debug"] = _sample_bernoulli(rng, 0.1)
        v["perm_camera"] = _sample_bernoulli(rng, 0.35)
        v["perm_read_contacts"] = _sample_bernoulli(rng, 0.2)
        v["perm_get_accounts"] = _sample_bernoulli(rng, 0.1)
        v["perm_boot_completed"] = _sample_bernoulli(rng, 0.15)
        v["manifest_exported_count"] = _norm(int(rng.poisson(3)), 10)
        v["manifest_exported_services"] = _norm(int(rng.poisson(1)), 5)
        v["manifest_boot_filter"] = v["perm_boot_completed"] > 0
        v["str_url_count"] = _norm(int(rng.poisson(3)), 20)
        v["str_ip_count"] = _norm(int(rng.poisson(0)), 10)
        v["str_has_ips"] = v["str_ip_count"] > 0
        v["str_suspicious_urls"] = _sample_bernoulli(rng, 0.04)
        # twin signals all zero — not impersonating a PSB app
        v["twin_matched"] = 0.0
        v["twin_ui_similarity"] = 0.0
        v["twin_cert_score"] = 0.0

    elif family in ("privacy_heavy",):
        # Legitimate but invasive apps (recorder, health, "cleaner"). Sits
        # mid-MEDIUM: invasive permissions, but no OTP/overlay/C2 plumbing.
        v["cert_self_signed"] = _sample_bernoulli(rng, 0.85)
        v["cert_not_psb"] = 1.0
        v["perm_record_audio"] = _sample_bernoulli(rng, 0.95)
        v["perm_read_contacts"] = _sample_bernoulli(rng, 0.9)
        v["perm_get_accounts"] = _sample_bernoulli(rng, 0.8)
        v["perm_camera"] = _sample_bernoulli(rng, 0.8)
        v["perm_read_call_log"] = _sample_bernoulli(rng, 0.6)
        v["perm_boot_completed"] = _sample_bernoulli(rng, 0.7)
        v["manifest_boot_filter"] = v["perm_boot_completed"] > 0
        v["manifest_exported_count"] = _norm(int(rng.poisson(5)), 10)
        v["manifest_exported_services"] = _norm(int(rng.poisson(2)), 5)
        v["str_url_count"] = _norm(int(rng.poisson(4)), 20)
        v["str_ip_count"] = _norm(int(rng.poisson(0)), 10)
        v["str_suspicious_urls"] = _sample_bernoulli(rng, 0.2)
        v["str_suspicious_cmds"] = _sample_bernoulli(rng, 0.05)

    elif family in ("adware",):
        v["cert_self_signed"] = _sample_bernoulli(rng, 0.9)
        v["cert_not_psb"] = 1.0
        v["perm_system_alert"] = _sample_bernoulli(rng, 0.9)     # overlay ads
        v["perm_record_audio"] = _sample_bernoulli(rng, 0.4)
        v["perm_read_contacts"] = _sample_bernoulli(rng, 0.5)
        v["perm_get_accounts"] = _sample_bernoulli(rng, 0.5)
        v["perm_boot_completed"] = _sample_bernoulli(rng, 0.5)
        v["manifest_boot_filter"] = v["perm_boot_completed"] > 0
        v["str_url_count"] = _norm(int(rng.poisson(10)), 20)
        v["str_ip_count"] = _norm(int(rng.poisson(2)), 10)
        v["str_has_ips"] = v["str_ip_count"] > 0
        v["str_suspicious_urls"] = _sample_bernoulli(rng, 0.9)
        v["str_banking_keywords"] = 0.0
        v["dyn_shell_exec"] = _sample_bernoulli(rng, 0.15)

    elif family in ("resigned_clone",):
        # A criminal re-sign of a bank app: re-signed, added OTP interception
        # plumbing, but no confirmed C2 / no visual clone evidence.
        v["cert_self_signed"] = 1.0
        v["cert_not_psb"] = 1.0
        v["cert_is_debug"] = _sample_bernoulli(rng, 0.3)
        v["perm_read_sms"] = _sample_bernoulli(rng, 0.5)
        v["perm_receive_sms"] = _sample_bernoulli(rng, 0.8)
        v["perm_send_sms"] = _sample_bernoulli(rng, 0.3)
        v["perm_system_alert"] = _sample_bernoulli(rng, 0.4)
        v["perm_accessibility"] = _sample_bernoulli(rng, 0.2)
        v["manifest_sms_filter"] = v["perm_receive_sms"] > 0
        v["manifest_exported_receivers"] = _norm(int(rng.poisson(2)), 5)
        v["manifest_exported_count"] = _norm(int(rng.poisson(6)), 10)
        v["twin_matched"] = 1.0
        v["twin_ui_similarity"] = rng.uniform(0.55, 0.85)
        v["twin_cert_score"] = 1.0
        v["twin_perm_delta"] = _norm(int(rng.poisson(2)), 5)
        v["twin_injected_classes"] = _norm(int(rng.poisson(4)), 10)
        v["twin_visual_clone"] = _sample_bernoulli(rng, 0.3)
        v["str_otp_regex"] = _sample_bernoulli(rng, 0.25)
        v["str_suspicious_urls"] = _sample_bernoulli(rng, 0.3)
        v["str_url_count"] = _norm(int(rng.poisson(4)), 20)

    elif family in ("otp_clone_c2",):
        # The flagship threat: fake banking app that steals OTPs, overlays,
        # reports to a C2 and clones the real UI.
        # ~20% of samples have no twin match (dynamic-only detection path)
        # to teach the model to classify CRITICAL without twin signals.
        has_twin = rng.random() > 0.20
        v["cert_self_signed"] = 1.0
        v["cert_not_psb"] = 1.0
        v["cert_is_debug"] = _sample_bernoulli(rng, 0.6)
        v["perm_read_sms"] = 1.0
        v["perm_receive_sms"] = 1.0
        v["perm_send_sms"] = _sample_bernoulli(rng, 0.6)
        v["perm_system_alert"] = _sample_bernoulli(rng, 0.85)
        v["perm_accessibility"] = _sample_bernoulli(rng, 0.5)
        v["perm_device_admin"] = _sample_bernoulli(rng, 0.25)
        v["perm_read_call_log"] = _sample_bernoulli(rng, 0.3)
        v["manifest_sms_filter"] = 1.0
        v["manifest_boot_filter"] = _sample_bernoulli(rng, 0.5)
        v["manifest_exported_receivers"] = _norm(int(rng.poisson(2)), 5)
        v["manifest_exported_services"] = _norm(int(rng.poisson(2)), 5)
        v["manifest_exported_count"] = _norm(int(rng.poisson(7)), 10)
        v["twin_matched"] = 1.0 if has_twin else 0.0
        v["twin_ui_similarity"] = rng.uniform(0.9, 1.0) if has_twin else 0.0
        v["twin_cert_score"] = 1.0 if has_twin else 0.0
        v["twin_perm_delta"] = _norm(int(rng.poisson(2)), 5) if has_twin else 0.0
        v["twin_injected_classes"] = _norm(int(rng.poisson(12)), 10) if has_twin else 0.0
        v["twin_c2_servers"] = _norm(int(rng.poisson(2)), 5)
        v["twin_visual_clone"] = _sample_bernoulli(rng, 0.8) if has_twin else 0.0
        v["str_otp_regex"] = _sample_bernoulli(rng, 0.85)
        v["str_base64_payload"] = _sample_bernoulli(rng, 0.6)
        v["str_suspicious_urls"] = _sample_bernoulli(rng, 0.8)
        v["str_url_count"] = _norm(int(rng.poisson(5)), 20)
        v["str_ip_count"] = _norm(int(rng.poisson(2)), 10)
        v["str_has_ips"] = v["str_ip_count"] > 0
        v["str_suspicious_cmds"] = _sample_bernoulli(rng, 0.4)
        v["dyn_c2_count"] = _norm(int(rng.poisson(2)), 10)
        v["dyn_data_exfiltrated"] = _sample_bernoulli(rng, 0.8)
        v["dyn_overlay"] = _sample_bernoulli(rng, 0.7)
        v["dyn_otp_apis"] = _sample_bernoulli(rng, 0.9)
        v["dyn_data_sent_kb"] = rng.uniform(0.0, 1.0)

    elif family in ("generic_malware",):
        # Malware that is NOT a bank clone (banker via web-injection, spyware).
        # Sits mid-HIGH: clearly malicious (SMS + C2 + base64 + overlays) but
        # lacks the near-perfect UI cloning + OTP plumbing of the flagship
        # clone family that drives CRITICAL.
        v["cert_self_signed"] = 1.0
        v["cert_not_psb"] = 1.0
        v["cert_is_debug"] = _sample_bernoulli(rng, 0.4)
        v["perm_read_sms"] = _sample_bernoulli(rng, 0.6)
        v["perm_system_alert"] = _sample_bernoulli(rng, 0.5)
        v["perm_accessibility"] = _sample_bernoulli(rng, 0.4)
        v["perm_device_admin"] = _sample_bernoulli(rng, 0.3)
        v["perm_record_audio"] = _sample_bernoulli(rng, 0.4)
        v["perm_read_call_log"] = _sample_bernoulli(rng, 0.3)
        v["perm_read_contacts"] = _sample_bernoulli(rng, 0.3)
        v["manifest_sms_filter"] = _sample_bernoulli(rng, 0.6)
        v["manifest_boot_filter"] = _sample_bernoulli(rng, 0.8)
        v["manifest_exported_receivers"] = _norm(int(rng.poisson(1)), 5)
        v["str_otp_regex"] = _sample_bernoulli(rng, 0.5)
        v["str_base64_payload"] = _sample_bernoulli(rng, 0.6)
        v["str_suspicious_urls"] = _sample_bernoulli(rng, 0.6)
        v["str_url_count"] = _norm(int(rng.poisson(6)), 20)
        v["str_ip_count"] = _norm(int(rng.poisson(3)), 10)
        v["str_has_ips"] = v["str_ip_count"] > 0
        v["str_banking_keywords"] = _norm(int(rng.poisson(3)), 20)
        v["twin_c2_servers"] = _norm(int(rng.poisson(1)), 5)
        v["dyn_c2_count"] = _norm(int(rng.poisson(1)), 10)
        v["dyn_shell_exec"] = _sample_bernoulli(rng, 0.4)
        v["dyn_dex_load"] = _sample_bernoulli(rng, 0.3)
        v["dyn_clipboard"] = _sample_bernoulli(rng, 0.4)
        v["dyn_audio_recording"] = _sample_bernoulli(rng, 0.3)
        v["dyn_foreign_ips"] = _norm(int(rng.poisson(2)), 10)
        v["dyn_data_sent_kb"] = rng.uniform(0.0, 1.0)

    elif family in ("advanced_spyware",):
        # Advanced banking trojan: IMSI theft, shell exec, dynamic dex loading,
        # audio recording and C2 exfiltration. Has twin matching but not a
        # full visual clone. Sits firmly in CRITICAL via the dyn_imsi_theft
        # + dyn_data_exfiltrated + dyn_c2_count combination.
        v["cert_self_signed"] = 1.0
        v["cert_not_psb"] = 1.0
        v["cert_is_debug"] = _sample_bernoulli(rng, 0.5)
        v["perm_read_sms"] = _sample_bernoulli(rng, 0.8)
        v["perm_receive_sms"] = _sample_bernoulli(rng, 0.9)
        v["perm_accessibility"] = _sample_bernoulli(rng, 0.7)
        v["perm_system_alert"] = _sample_bernoulli(rng, 0.7)
        v["perm_device_admin"] = _sample_bernoulli(rng, 0.6)
        v["perm_record_audio"] = _sample_bernoulli(rng, 0.6)
        v["perm_read_call_log"] = _sample_bernoulli(rng, 0.5)
        v["manifest_sms_filter"] = v["perm_receive_sms"] > 0
        v["manifest_boot_filter"] = _sample_bernoulli(rng, 0.7)
        v["twin_matched"] = _sample_bernoulli(rng, 0.6)
        v["twin_ui_similarity"] = rng.uniform(0.5, 0.85) * float(v["twin_matched"])
        v["twin_cert_score"] = float(v["twin_matched"])
        v["twin_c2_servers"] = _norm(int(rng.poisson(2)), 5)
        v["twin_perm_delta"] = _norm(int(rng.poisson(2)), 5)
        v["twin_visual_clone"] = _sample_bernoulli(rng, 0.15)  # rarely a visual clone
        v["str_suspicious_cmds"] = _sample_bernoulli(rng, 0.8)
        v["str_base64_payload"] = _sample_bernoulli(rng, 0.7)
        v["str_suspicious_urls"] = _sample_bernoulli(rng, 0.5)
        v["str_ip_count"] = _norm(int(rng.poisson(3)), 10)
        v["str_has_ips"] = v["str_ip_count"] > 0
        # Primary CRITICAL signals: IMSI theft + shell + dynamic exfil
        v["dyn_imsi_theft"] = _sample_bernoulli(rng, 0.85)
        v["dyn_shell_exec"] = _sample_bernoulli(rng, 0.9)
        v["dyn_dex_load"] = _sample_bernoulli(rng, 0.7)
        v["dyn_audio_recording"] = _sample_bernoulli(rng, 0.7)
        v["dyn_c2_count"] = _norm(int(rng.poisson(3)), 10)
        v["dyn_data_exfiltrated"] = _sample_bernoulli(rng, 0.9)
        v["dyn_data_sent_kb"] = rng.uniform(0.3, 1.0)
        v["dyn_foreign_ips"] = _norm(int(rng.poisson(3)), 10)
        v["dyn_clipboard"] = _sample_bernoulli(rng, 0.6)

    elif family in ("dynamic_only_threat",):
        # Evasive malware that hides static signatures but is caught dynamically.
        # KEY: cert_not_psb is NOT always set (varies 0/1) so the model learns
        # to trust dyn signals even when the cert looks completely clean.
        # This fixes the OOD problem where probe EDGE-004 has cert_not_psb=0
        # but training always had cert_not_psb=1.
        v["cert_self_signed"] = _sample_bernoulli(rng, 0.15)  # usually clean cert
        v["cert_not_psb"] = _sample_bernoulli(rng, 0.30)      # NOT always 1.0
        v["cert_is_debug"] = 0.0
        # Very minimal / no static permissions
        v["perm_camera"] = _sample_bernoulli(rng, 0.2)
        v["str_url_count"] = _norm(int(rng.poisson(1)), 20)
        # Strong, consistent dynamic signals — these are the classification signal
        v["dyn_c2_count"] = _norm(int(rng.poisson(5)), 10)
        v["dyn_data_exfiltrated"] = _sample_bernoulli(rng, 0.95)
        v["dyn_overlay"] = _sample_bernoulli(rng, 0.92)
        v["dyn_otp_apis"] = _sample_bernoulli(rng, 0.92)
        v["dyn_network_calls"] = _norm(int(rng.poisson(8)), 10)
        v["dyn_foreign_ips"] = _norm(int(rng.poisson(5)), 10)
        v["dyn_clipboard"] = _sample_bernoulli(rng, 0.55)
        v["dyn_data_sent_kb"] = rng.uniform(0.5, 1.0)
        v["dyn_shell_exec"] = _sample_bernoulli(rng, 0.35)

    elif family == "benign_thirdparty_banking":
        # Legitimate banking apps built by third-party fintech vendors (Kiya.ai,
        # Finacus, TCS BaNCS, Infosys Finacle) for Indian PSBs.  These apps:
        #   - Are signed with the VENDOR's cert (cert_not_psb=1), not the bank's
        #   - Have SMS permissions for OTP auto-fill — a normal banking feature
        #   - Contain banking keywords in UI strings
        #   - Have exported receivers for payment callbacks / push notifications
        #   - Are NOT in the PSB registry (twin_matched=0) — genuine but unregistered
        #   - Have 0 VT detections (clean)
        # Ground truth: LOW  (clean app, just unrecognised by the registry)
        # This family prevents the model from confusing "legitimate vendor-signed bank
        # app not yet in registry" with "unknown suspicious app with banking features".
        v["cert_self_signed"] = _sample_bernoulli(rng, 0.05)   # vendor uses proper CA cert
        v["cert_not_psb"] = 1.0          # vendor cert — always non-PSB
        v["cert_is_debug"] = 0.0         # production-signed, never debug
        v["perm_read_sms"] = _sample_bernoulli(rng, 0.80)      # OTP auto-fill
        v["perm_receive_sms"] = _sample_bernoulli(rng, 0.80)   # OTP auto-fill
        v["perm_send_sms"] = 0.0         # real bank apps NEVER send SMS
        v["perm_accessibility"] = 0.0    # no accessibility abuse
        v["perm_device_admin"] = 0.0     # no device admin
        v["perm_system_alert"] = 0.0     # no overlay capability
        v["perm_camera"] = _sample_bernoulli(rng, 0.7)        # cheque scan, KYC
        v["perm_read_contacts"] = _sample_bernoulli(rng, 0.5) # beneficiary management
        v["perm_get_accounts"] = _sample_bernoulli(rng, 0.6)  # account linking
        v["perm_boot_completed"] = _sample_bernoulli(rng, 0.4) # background refresh
        v["manifest_sms_filter"] = float(v["perm_receive_sms"] > 0)  # tied to SMS perm
        v["manifest_exported_receivers"] = _norm(int(rng.poisson(3)), 5)  # payment callbacks
        v["manifest_exported_services"] = _norm(int(rng.poisson(1)), 5)
        v["manifest_exported_count"] = _norm(int(rng.poisson(4)), 10)
        v["manifest_boot_filter"] = float(v["perm_boot_completed"] > 0)
        v["manifest_allow_backup"] = _sample_bernoulli(rng, 0.3)
        v["str_banking_keywords"] = _norm(int(rng.poisson(10)), 20)  # many legitimate keywords
        v["str_url_count"] = _norm(int(rng.poisson(6)), 20)   # bank endpoint URLs
        v["str_ip_count"] = _norm(int(rng.poisson(0)), 10)    # no raw IPs
        v["str_has_ips"] = 0.0
        v["str_otp_regex"] = 0.0         # no hardcoded OTP harvesting regex
        v["str_suspicious_cmds"] = 0.0   # no shell commands
        v["str_base64_payload"] = 0.0    # no obfuscated payloads
        v["str_suspicious_urls"] = _sample_bernoulli(rng, 0.05)  # occasional analytics URL
        # Twin signals: all zero — NOT impersonating anyone, just unregistered
        v["twin_matched"] = 0.0
        v["twin_ui_similarity"] = 0.0
        v["twin_cert_score"] = 0.0
        v["twin_perm_delta"] = 0.0
        v["twin_injected_classes"] = 0.0
        v["twin_c2_servers"] = 0.0
        v["twin_visual_clone"] = 0.0
        # Dynamic features: all zero (legitimate app, no malicious behavior)
        # (dynamic analysis disabled; zero-fill is the correct neutral value)

    else:  # pragma: no cover - defensive
        raise ValueError(f"Unknown family: {family}")
    # If a value was ever set beyond [0,1], clamp (mirrors Stage 5 internally).
    for name in FEATURE_NAMES:
        v[name] = min(1.0, max(0.0, float(v.get(name, 0.0)) or 0.0))

    v.pop("rec_read_call_log", None)
    return v


def ground_truth_risk(v: dict[str, float]) -> float:
    """Latent risk a malicious/benign app *truly* carries given its features.

    Mirrors BankShield's threat semantics: certificate tampering, OTP/overlay
    plumbing, injected code, C2 and UI-cloning are the load-bearing signals.
    """
    risk = 1.0
    # cert_self_signed: mild ambient signal (sideloaded apps are legitimately
    # self-signed; weight lowered to match corrected extractor semantics).
    risk += 1.5 * v["cert_self_signed"]
    # cert_not_psb: ONLY a meaningful signal when the app was twin-matched
    # (i.e. it is actually claiming to be a PSB app). A random non-bank app
    # always has cert_not_psb=1 — that is NOT a risk signal on its own.
    risk += 1.0 * v["cert_not_psb"]                                     # ambient
    risk += 3.0 * v["cert_not_psb"] * (0.25 + 0.75 * v["twin_matched"]) # cloning
    risk += 1.5 * v["cert_is_debug"]
    # SMS permissions: weight is high when combined with twin matching (clone/trojan
    # scenario) but softened when twin_matched=0 — a legitimate bank app not yet in
    # the registry has these perms for OTP auto-fill without being malicious.
    # Full weight 4.0 applies only when the app is impersonating a PSB app.
    risk += (4.0 * v["twin_matched"] + 1.5 * (1.0 - v["twin_matched"])) * v["perm_read_sms"]
    risk += (3.0 * v["twin_matched"] + 1.0 * (1.0 - v["twin_matched"])) * v["perm_receive_sms"]
    risk += 2.5 * v["perm_send_sms"]
    risk += 2.5 * v["perm_accessibility"]
    risk += 3.5 * v["perm_device_admin"]    # raised 2.5->3.5: HIGH-003 margin +1.0sigma
    risk += 2.5 * v["perm_system_alert"]
    risk += 2.5 * v["perm_record_audio"]
    # Privacy permission weights: raised from (2.0, 2.0, 1.5) to (2.5, 2.5, 2.0)
    # so combined patterns (contacts+accounts+calllog) score solidly inside MEDIUM
    # (+1.6 sigma margin) without pushing adware/privacy_heavy worst-cases into HIGH.
    risk += 2.5 * v["perm_read_contacts"]
    risk += 2.5 * v["perm_get_accounts"]
    risk += 2.0 * v["perm_read_call_log"]
    risk += 1.0 * v["perm_camera"]
    risk += 1.5 * v["manifest_boot_filter"]
    risk += 2.5 * v["manifest_sms_filter"]  # raised 2.0->2.5: strengthens HIGH-003 and HIGH-001
    risk += 0.8 * v["manifest_exported_receivers"]
    risk += 0.5 * v["manifest_exported_services"]
    risk += 2.5 * v["str_otp_regex"]
    risk += 2.0 * v["str_base64_payload"]
    risk += 2.5 * v["str_suspicious_urls"]
    risk += 0.5 * v["str_ip_count"]
    risk += 1.0 * v["str_suspicious_cmds"]
    risk += 2.5 * v["twin_perm_delta"]
    risk += 1.5 * v["twin_injected_classes"]
    risk += 2.5 * v["twin_c2_servers"]
    risk += 2.0 * v["twin_visual_clone"]
    risk += 1.5 * v["twin_cert_score"]
    # High UI similarity is only dangerous when the app is *not* the genuine
    # one (a cloned look-alike), hence the cert_not_psb gate.
    risk += 2.0 * (v["twin_ui_similarity"] or 0.0) * v["cert_not_psb"]
    risk += 3.0 * v["dyn_c2_count"]
    risk += 2.5 * v["dyn_data_exfiltrated"]
    risk += 2.0 * v["dyn_overlay"]
    risk += 1.0 * v["dyn_otp_apis"]
    risk += 1.0 * v["dyn_foreign_ips"]
    # dyn_network_calls: present in feature set but was missing from risk function.
    risk += 0.5 * v["dyn_network_calls"]
    # Dynamic signals previously missing from risk function:
    risk += 4.0 * v["dyn_imsi_theft"]       # IMSI theft is CRITICAL-tier
    risk += 2.0 * v["dyn_shell_exec"]        # shell execution -> HIGH tier
    risk += 2.0 * v["dyn_dex_load"]          # dynamic dex loading -> HIGH tier
    risk += 1.5 * v["dyn_clipboard"]         # clipboard interception
    risk += 1.5 * v["dyn_audio_recording"]   # audio recording
    risk += 0.5 * v["dyn_data_sent_kb"]      # data volume exfiltrated
    return risk


def risk_to_class(risk: float) -> str:
    """Bucket a latent risk into the four BankShield risk classes."""
    # Thresholds are derived from RISK_BUCKETS (single source of truth) so the
    # two can never drift apart. Buckets are ordered LOW..CRITICAL ascending.
    for cls, threshold in reversed(RISK_BUCKETS):
        if risk >= threshold:
            return cls
    return RISK_BUCKETS[0][0]


def generate(counts: dict[str, int] | None = None,
             seed: int = RNG_SEED,
             noise_sigma: float = NOISE_SIGMA,
             flip_prob: float = FLIP_PROB) -> tuple[np.ndarray, np.ndarray, list[str], list[str]]:
    """Generate the full benchmark.

    Returns ``(X, y, families, class_names)`` where ``X`` is float32
    (n, 52) in [0,1], ``y`` is the encoded risk class, ``families`` is the
    per-row scenario family name (evaluation only, never fed to the model).
    """
    rng = np.random.default_rng(seed)
    counts = counts or DEFAULT_COUNTS

    rows: list[list[float]] = []
    labels: list[str] = []
    families: list[str] = []

    for family, count in counts.items():
        for _ in range(int(count)):
            v = _features_for(family, rng)
            rows.append([v[name] for name in FEATURE_NAMES])
            families.append(family)

            risk = ground_truth_risk(v) + rng.normal(0.0, noise_sigma)
            true_class = risk_to_class(risk)

            if rng.random() < flip_prob:
                idx = CLASS_CODE[true_class]
                neighbor = idx + (1 if rng.random() < 0.5 else -1)
                if 0 <= neighbor < len(CLASSES):
                    true_class = CLASSES[neighbor]

            labels.append(true_class)

    X = np.asarray(rows, dtype=np.float32)
    y = np.asarray([CLASS_CODE[l] for l in labels], dtype=np.int64)
    return X, y, families, CLASSES
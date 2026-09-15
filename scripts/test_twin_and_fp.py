"""
BankShield - Twin Engine & False Positive Validation Test
Tests the distinction between: REAL app, TWIN (clone), FAKE (unrelated), and
TYPOSQUAT (similar package but different brand).

Run with:
    python scripts/test_twin_and_fp.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pipeline.stage3_twin.engine import AppTwinEngine, _brand_tokens
from pipeline.stage5_features.extractor import FeatureExtractor, FEATURE_NAMES
from pipeline.stage6_ml.predictor import rule_based_predict

engine = AppTwinEngine()
extractor = FeatureExtractor()

SEP = "=" * 110


def make_static(package_name, permissions=None, cert_fp="", is_self_signed=False,
                is_debug=False, urls=None, ips=None):
    """Build a minimal static analysis result dict."""
    perms = permissions or []
    return {
        "manifest": {
            "package_name": package_name,
            "permissions": perms,
            "exported_components": [],
            "intent_filters": [],
            "application_flags": {"allow_backup": False},
            "min_sdk": 21,
            "target_sdk": 33,
        },
        "permissions": {
            "CRITICAL": [p for p in perms if "SMS" in p or "ACCESSIBILITY" in p],
            "HIGH": [p for p in perms if "READ_CONTACTS" in p or "GET_ACCOUNTS" in p],
            "MEDIUM": [p for p in perms if "CAMERA" in p],
            "LOW": [p for p in perms if "INTERNET" in p or "VIBRATE" in p],
        },
        "certificate": {
            "sha256_fingerprint": cert_fp,
            "is_self_signed": is_self_signed,
            "is_debug_cert": is_debug,
            "is_psb_cert": False,
            "validity_days": 3650,
            "days_since_issued": 365,
        },
        "strings": {
            "findings": {
                "url_http": urls or [],
                "ip_address": ips or [],
            },
            "has_suspicious_urls": False,
            "has_ip_addresses": bool(ips),
        },
    }


def score_app(label, static, work_dir="/tmp"):
    """Run twin engine + feature extraction + rule-based scoring."""
    twin = engine.analyze("fake.apk", static, work_dir)
    fvec = extractor.extract(static, twin, None)
    pred = rule_based_predict(fvec)

    pkg = static["manifest"]["package_name"]
    twin_status = twin.get("status", "?")
    match_type = twin.get("match_type", "-")
    genuine = twin.get("genuine_app_confirmed", False)
    tamper = twin.get("tamper_risk_score", 0)
    risk = pred["risk_class"]
    fast_path = pred.get("fast_path", "")

    status_icon = {
        "LOW": "✅",
        "MEDIUM": "⚠️",
        "HIGH": "🔴",
        "CRITICAL": "💀",
    }.get(risk, "?")

    twin_icon = "🎯" if twin_status == "MATCHED" else "⬜"
    gen_icon = "👑" if genuine else ""

    print(f"  {status_icon} {risk:<8}  {twin_icon} {twin_status:<10} "
          f"{match_type:<12} tamper={tamper:5.1f}  genuine={str(genuine):<5}  "
          f"pkg={pkg}  [{label}]"
          + (f"  fast_path={fast_path}" if fast_path else ""))
    return risk


# ─────────────────────────────────────────────────────────────────────────────
# Brand token extraction sanity check
# ─────────────────────────────────────────────────────────────────────────────
print(SEP)
print("  BRAND TOKEN EXTRACTION SANITY CHECK")
print(SEP)
token_tests = [
    ("com.sbi.lotus",            {"sbi", "lotus"}),
    ("com.snapwork.hdfc",        {"snapwork", "hdfc"}),
    ("com.icici.mobile",         {"icici"}),
    ("com.axis.mobile",          {"axis"}),
    ("com.msf.kbank.mobile",     {"msf", "kbank"}),
    ("com.google.android.gm",    {"google", "gm"}),
    ("org.fdroid.fdroid",        {"fdroid"}),
    ("com.mobilebanking.sbi",    {"sbi"}),   # should match SBI brand
    ("com.sbi.fake.app",         {"sbi", "fake"}),  # should match SBI
    ("com.randomapp.xyz",        {"randomapp", "xyz"}),  # should NOT match any bank
    ("com.yesbank.mobilebanking",{"yesbank"}),
    ("com.idfcfirstbank.optimus",{"idfcfirstbank", "optimus"}),
    ("com.indusind.mobileapp",   {"indusind"}),
]
all_ok = True
for pkg, expected in token_tests:
    got = _brand_tokens(pkg)
    ok = expected.issubset(got)
    icon = "✅" if ok else "❌"
    print(f"  {icon} {pkg:<40}  expected⊆actual: {sorted(expected)} ⊆ {sorted(got)}")
    if not ok:
        all_ok = False
print(f"\n  Token extraction: {'ALL PASS ✅' if all_ok else 'FAILURES ❌'}")


# ─────────────────────────────────────────────────────────────────────────────
# Main scoring tests
# ─────────────────────────────────────────────────────────────────────────────
print(f"\n{SEP}")
print("  TWIN ENGINE + RISK SCORING VALIDATION")
print("  Expected: REAL→LOW, UNRELATED→LOW, TYPOSQUAT_CLEAN→LOW, CLONE→HIGH/CRITICAL")
print(SEP)
print(f"  {'Risk':<8}  {'Twin':<3} {'Status':<10} "
      f"{'MatchType':<12} {'Tamper':>6}  {'Genuine':<5}  Description")
print("  " + "-" * 105)

STANDARD_BANK_PERMS = [
    "android.permission.INTERNET",
    "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.CAMERA",
    "android.permission.USE_BIOMETRIC",
    "android.permission.VIBRATE",
    "android.permission.READ_CONTACTS",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
]

results = []

# ── Real bank apps (exact package match, no cert reference → NO_REFERENCE → LOW) ──
for pkg, label in [
    ("com.sbi.lotus",             "Real YONO SBI"),
    ("com.snapwork.hdfc",         "Real HDFC Bank"),
    ("com.icici.mobile",          "Real ICICI iMobile"),
    ("com.axis.mobile",           "Real Axis Mobile"),
    ("com.msf.kbank.mobile",      "Real Kotak Mobile"),
    ("com.pnb.app",               "Real PNB ONE"),
    ("com.snapwork.bob",          "Real bob World"),
    ("com.idfcfirstbank.optimus", "Real IDFC FIRST"),
    ("com.yesbank.mobilebanking", "Real Yes Bank"),
    ("com.indusind.mobileapp",    "Real IndusInd"),
    ("com.fedbank.federalbankmobile", "Real Federal Bank"),
    ("com.rblbank.mobank",        "Real RBL Bank"),
    ("com.bandhanbank.mobile",    "Real Bandhan Bank"),
    ("com.ucobank.mbanking",      "Real UCO Bank"),
    ("com.canarabank.mobility",   "Real Canara Bank"),
    ("com.iob.mobilebanking",     "Real IOB Mobile"),
    ("com.bankofindia.BOIMobile", "Real BOI Mobile"),
    ("com.unionbank.mobile",      "Real Union Bank"),
    ("com.IndianBank.MobileApp",  "Real IndOASIS"),
]:
    static = make_static(pkg, STANDARD_BANK_PERMS)
    r = score_app(label, static)
    results.append((label, r, "LOW"))

print()

# ── Completely unrelated apps — should be LOW (NO_MATCH from twin engine) ──
for pkg, label in [
    ("com.google.android.gm",      "Gmail (Google)"),
    ("com.whatsapp",               "WhatsApp"),
    ("org.fdroid.fdroid",          "F-Droid"),
    ("com.anydo",                  "AnyDo task manager"),
    ("com.netflix.mediaclient",    "Netflix"),
    ("com.calculator.simple",      "Calculator app"),
    ("com.adobe.reader",           "Adobe Reader"),
]:
    static = make_static(pkg, ["android.permission.INTERNET", "android.permission.CAMERA"])
    r = score_app(label, static)
    results.append((label, r, "LOW"))

print()

# ── Typosquat-lookalike packages with clean signals — LOW/MEDIUM expected ──
for pkg, label in [
    ("com.sbi.fake",                "Typosquat SBI — clean (self-signed)"),
    ("com.hdfc.mobileapp",          "Typosquat HDFC — clean"),
    ("com.icici.pay",               "Typosquat ICICI — clean"),
]:
    static = make_static(pkg, ["android.permission.INTERNET", "android.permission.CAMERA"],
                         is_self_signed=True)
    r = score_app(label, static)
    results.append((label, r, "LOW_OR_MEDIUM"))

print()

# ── Confirmed clones — HIGH or CRITICAL expected ──
MALICIOUS_PERMS = STANDARD_BANK_PERMS + [
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.SEND_SMS",
]

for pkg, label in [
    ("com.sbi.lotus",         "CLONE YONO SBI — re-signed, SMS+accessibility"),
    ("com.snapwork.hdfc",     "CLONE HDFC — re-signed, debug cert, SMS"),
    ("com.icici.mobile",      "CLONE ICICI — re-signed, overlay + SMS"),
    ("com.axis.mobile",       "CLONE Axis — re-signed, SMS harvest"),
]:
    static = make_static(pkg, MALICIOUS_PERMS, is_self_signed=True, is_debug=True,
                         urls=["https://evil-c2.xyz/gate", "http://198.51.100.5/steal"])
    # Manually set fingerprint to a different value to simulate re-signing
    # (registry has empty cert_sha256_fingerprint so L1 = NO_REFERENCE,
    #  but SMS + overlay + C2 urls should still push it HIGH)
    r = score_app(label, static)
    results.append((label, r, "HIGH_OR_CRITICAL"))

print()

# ── Summary ────────────────────────────────────────────────────────────────
print(f"\n{SEP}")
print("  SUMMARY")
print(SEP)

passed = 0
failed = 0
for label, got, expected in results:
    if expected == "LOW":
        ok = got == "LOW"
    elif expected == "LOW_OR_MEDIUM":
        ok = got in ("LOW", "MEDIUM")
    elif expected == "HIGH_OR_CRITICAL":
        ok = got in ("HIGH", "CRITICAL")
    else:
        ok = False

    icon = "✅ PASS" if ok else "❌ FAIL"
    if ok:
        passed += 1
    else:
        failed += 1
        print(f"  {icon}  [{label}]: got={got}, expected={expected}")

total = passed + failed
pct = 100.0 * passed / total if total else 0
print(f"\n  Result: {passed}/{total} passed ({pct:.0f}%)")
if failed == 0:
    print("  🎉 All tests passed! False positive / twin engine fixes verified.")
else:
    print(f"  ⚠️  {failed} test(s) failed — review the scoring logic above.")
print(SEP)

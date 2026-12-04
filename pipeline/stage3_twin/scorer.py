C2_BONUS = 10.0


def _classify(score: float) -> str:
    if score >= 85:
        return "CRITICAL"
    if score >= 65:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


class TwinScorer:
    """
    Weighted fusion of the five comparison levels into the final
    Tampering Report (guide §1.8):

        Tamper_Risk = L1×0.35 + L2×0.22 + L3×0.28 + L4×0.10 + L5×0.05
                      + C2_BONUS(+10 if a C2 endpoint was confirmed)

    Genuine-app short-circuit
    -------------------------
    When L1 certificate comparison returns ``status=MATCH`` (fingerprint
    matches the official PSB cert), the app IS the genuine bank app — it is
    not a clone regardless of what other levels report.  In this case the
    tamper risk is capped at 5 and the classification is forced to ``LOW``.

    This prevents the scenario where a real banking app is matched via exact
    package name, L1 cert correctly matches (proving it's genuine), but L2/L3
    noise from the empty registry still inflates the score.

    Re-signed clone floor
    ---------------------
    When L1 reports a certificate MISMATCH against a measured reference and the
    APK identifies as that app by exact package name, typosquat, or an
    identical compiled-code payload, the tamper risk is floored at 65 (HIGH) —
    85 (CRITICAL) when injected code, injected critical permissions or C2 were
    also measured.
    """

    def compute(self, results: dict, candidate: dict) -> dict:
        # A failed/missing comparison must contribute no evidence, including
        # lists that older comparators populated before checking the reference.
        results = {
            key: value if value.get("status") in ("COMPLETED", "MATCH", "MISMATCH")
            else {"status": value.get("status", "UNAVAILABLE"), "level_score": 0}
            for key, value in results.items()
        }
        levels = list(results.keys())

        l1 = results.get("L1") or {}

        # ── Genuine-app short-circuit ──────────────────────────────────────
        # If the L1 certificate comparison confirmed a fingerprint match, the
        # app is provably the real bank app.  Cap risk at 5 (informational
        # only) and skip the weighted sum — any L2/L3/L4 signals are noise
        # caused by missing reference data in the starter registry.
        if l1.get("status") == "MATCH" and l1.get("match") is True and not l1.get("known_malicious_cert"):
            return {
                "report_id": self._report_id(candidate),
                "matched_real_app": self._matched_label(candidate),
                "twin_similarity_score": 0.0,
                "tamper_risk_score": 0.0,
                "risk_classification": "LOW",
                "genuine_app_confirmed": True,
                "levels": results,
                "injected_classes": [],
                "c2_servers": [],
                "c2_confirmed": False,
                "scorer_note": (
                    "Certificate fingerprint matches the official PSB cert — "
                    "app is the genuine bank app."
                ),
            }

        weighted = sum(
            (results.get(level, {}).get("level_score", 0.0) or 0.0) * weight
            for level, weight in (
                ("L1", 0.35), ("L2", 0.22), ("L3", 0.28), ("L4", 0.10), ("L5", 0.05),
            )
        )

        c2_confirmed = any(results.get(l, {}).get("c2_confirmed") for l in levels)
        tamper_risk = weighted + (C2_BONUS if c2_confirmed else 0.0)

        # ── Re-signed clone floor ────────────────���────────────────────────
        # The signature is the one part of an APK a repackager must change.
        # When the package name is exactly the real bank's package — or a
        # typosquat that shares the bank's brand token — but the signing
        # certificate differs from the measured official fingerprint, the APK
        # is a modified/re-signed build even when permissions and code are
        # otherwise identical (the common "repackaged twin" case).
        match_type = candidate.get("_match_type")
        impersonates_bank = (
            match_type in ("exact", "typosquat", "code_clone")
            or results.get("L2", {}).get("package_name_match") is True
            or results.get("L2", {}).get("typosquat_detected") is True
        )
        resigned_clone = (
            impersonates_bank
            and l1.get("status") == "MISMATCH"
            and l1.get("match") is False
        )
        tamper_floor = 0.0
        if resigned_clone:
            tamper_floor = 65.0
            # Known-bad signing key, injected code or confirmed C2 make the
            # clone operationally malicious, not merely re-signed.
            if (
                l1.get("known_malicious_cert")
                or results.get("L2", {}).get("critical_permissions_injected")
                or results.get("L3", {}).get("injected_classes_total")
                or c2_confirmed
            ):
                tamper_floor = 85.0
            tamper_risk = max(tamper_risk, tamper_floor)

        tamper_risk = max(0.0, min(100.0, round(tamper_risk, 2)))

        # Prefer measured UI similarity; when no decoded resources are
        # available (apktool absent) fall back to the class-inventory
        # similarity so a byte-identical clone is not reported as 0%.
        l4 = results.get("L4", {})
        l3 = results.get("L3", {})
        twin_similarity = 0.0
        if l4.get("status") == "COMPLETED":
            twin_similarity = l4.get("ui_similarity_score", 0.0)
        elif l3.get("status") == "COMPLETED":
            twin_similarity = l3.get("class_similarity_score", 0.0)

        injected_classes = results.get("L3", {}).get("injected_classes", [])
        c2_servers = [
            e["host"] for e in results.get("L5", {}).get("injected_endpoints", [])
            if e.get("malicious") or e.get("suspicious")
        ]

        report = {
            "report_id": self._report_id(candidate),
            "matched_real_app": self._matched_label(candidate),
            "twin_similarity_score": float(twin_similarity),
            "tamper_risk_score": tamper_risk,
            "risk_classification": _classify(tamper_risk),
            "genuine_app_confirmed": False,
            "levels": results,
            "injected_classes": injected_classes[:20],
            "c2_servers": c2_servers[:20],
            "c2_confirmed": c2_confirmed,
        }
        if resigned_clone:
            impersonation = {
                "exact": "Package name is identical to the official app",
                "typosquat": "Package name impersonates the official app",
                "code_clone": "Compiled code is byte-identical to the official app",
            }.get(match_type, "Package impersonates the official app")
            report["scorer_note"] = (
                f"{impersonation} but the signing certificate differs — "
                "re-signed clone; tamper risk raised to at least HIGH."
            )
        return report

    def _report_id(self, candidate: dict) -> str:
        return (
            f"TWN-{candidate.get('bank', 'UNKNOWN').replace(' ', '_')}"
            f"-{abs(hash(candidate.get('package_name', ''))) % 10000:04d}"
        )

    def _matched_label(self, candidate: dict) -> str:
        return f"{candidate.get('app_name', '')} ({candidate.get('package_name', '')})"

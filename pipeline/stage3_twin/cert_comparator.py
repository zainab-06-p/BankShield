WEIGHT = 0.35


class CertificateComparator:
    """
    Level 1 — Certificate Fingerprint Comparison.

    A cloned banking APK MUST be re-signed with a different key, so a
    certificate mismatch versus the official PSB certificate is strong
    evidence of tampering. Comparison runs against the PSB registry entry
    (cert fingerprint + issuer recorded from the official APK).

    When the registry entry has no reference fingerprint (``cert_sha256_fingerprint``
    is blank — the usual state for a starter registry), the status is set to
    ``NO_REFERENCE`` and the level score is 0. Critically, ``cert_verified_genuine``
    is set to ``False`` in this case — the absence of a reference fingerprint
    does NOT mean the cert is wrong; it just means we cannot verify.
    """

    def compare(self, static_result: dict, candidate: dict, registry: dict | None = None) -> dict:
        cert = static_result.get("certificate") or {}

        suspicious_fp = (cert.get("sha256_fingerprint") or "").upper()
        real_fp = (candidate.get("cert_sha256_fingerprint") or "").upper()

        output = {
            "level": "L1_CERTIFICATE",
            "suspicious_cert_sha256": suspicious_fp or None,
            "real_cert_sha256": real_fp or None,
            "suspicious_cert_issuer": cert.get("issuer"),
            "suspicious_cert_self_signed": cert.get("is_self_signed"),
            "suspicious_cert_debug": cert.get("is_debug_cert"),
            "known_malicious_cert": False,
            # cert_verified_genuine=True only when we have a reference AND the
            # fingerprints match exactly. Downstream consumers (extractor.py)
            # use this to avoid penalising legitimate apps.
            "cert_verified_genuine": False,
        }

        if not real_fp:
            # No reference fingerprint in the registry — cannot verify.
            # Score 0 and do NOT treat the cert as mismatched.
            output.update({
                "status": "NO_REFERENCE",
                "match": None,
                "level_score": 0,
                "score_contribution": 0,
            })
            return output

        if not suspicious_fp:
            output.update(status="UNAVAILABLE", match=None, level_score=0, score_contribution=0)
            return output

        match = real_fp == suspicious_fp
        output["match"] = match
        output["status"] = "MATCH" if match else "MISMATCH"

        if match:
            output["cert_verified_genuine"] = True

        # Registry-level cross-check: same fake cert seen on known bad samples.
        malicious_certs = (registry or {}).get("known_malicious_certs") or []
        if suspicious_fp and suspicious_fp in [c.upper() for c in malicious_certs]:
            output["known_malicious_cert"] = True

        # Score: mismatch is near-definitive tampering evidence.
        level_score = 0.0
        if output["known_malicious_cert"]:
            level_score = 100.0
        elif not match:
            level_score = 100.0
            # Re-signed with a debug cert is even more damning.
            if cert.get("is_debug_cert"):
                level_score = 100.0
        else:
            level_score = 0.0

        output["level_score"] = level_score
        output["score_contribution"] = round(level_score * WEIGHT, 2)
        return output

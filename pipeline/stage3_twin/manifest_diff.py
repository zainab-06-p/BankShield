import re
from difflib import SequenceMatcher

from pipeline.stage2_static.permission_analyzer import PERMISSION_RISK

WEIGHT = 0.22

# Permission severity used to weight injected-permission findings.
CRITICAL_PERMS = {
    p for p, tier in PERMISSION_RISK.items() if tier == "CRITICAL"
}
HIGH_PERMS = {
    p for p, tier in PERMISSION_RISK.items() if tier == "HIGH"
}

# Generic Android/banking package segments that should NOT count as a brand
# token for typosquat detection. Must be kept in sync with engine.py.
_GENERIC_SEGMENTS = frozenset({
    "com", "org", "net", "in", "co", "app", "mobile", "android",
    "banking", "bank", "mobilebanking", "netbanking", "pay", "payment",
    "wallet", "finance", "money", "digital", "online", "secure",
    "ltd", "pvt", "inc", "llc",
})


def _brand_tokens(package_name: str) -> frozenset[str]:
    """Extract meaningful brand tokens (mirrors engine.py helper)."""
    parts = re.split(r"[.\-_]", package_name.lower())
    return frozenset(p for p in parts if p and p not in _GENERIC_SEGMENTS and len(p) > 1)


class ManifestDiffer:
    """
    Level 2 — Package & Manifest Structural Diff.

    Injected functionality almost always requires new permissions or new
    exported components. Diffs the suspicious manifest (already parsed in
    Stage 2) against the reference PSB registry entry.

    Typosquat detection
    -------------------
    A suspicious package is only flagged as a typosquat when it meets ALL of:

    1. Package name differs from the reference.
    2. At least one non-generic *brand* token is shared (same logic as
       ``engine.py._identify_candidate``).
    3. SequenceMatcher ratio ≥ 0.82 (aligned with the engine's threshold).

    The old threshold of 0.60 was too low and caused legitimate apps whose
    package name happened to be character-similar to be flagged. The score
    contribution for typosquat_detected is also reduced from 40 → 20 because
    it is a soft signal; the heavy penalty comes from cert mismatch (L1) when
    the app actually uses a different signing key.
    """

    def diff(self, static_result: dict, candidate: dict) -> dict:
        manifest = static_result.get("manifest") or {}
        if "permissions" not in candidate or candidate["permissions"] is None:
            return {"level": "L2_MANIFEST", "status": "NO_REFERENCE",
                    "level_score": 0, "score_contribution": 0}
        if "permissions" not in manifest:
            return {"level": "L2_MANIFEST", "status": "UNAVAILABLE",
                    "level_score": 0, "score_contribution": 0}
        suspicious_pkg = manifest.get("package_name") or ""
        real_pkg = candidate.get("package_name") or ""

        suspicious_perms = set(manifest.get("permissions") or [])
        real_perms = set(candidate.get("permissions") or [])

        permissions_added = sorted(suspicious_perms - real_perms)
        permissions_removed = sorted(real_perms - suspicious_perms)

        # Typosquat check — brand-token-gated, threshold aligned with engine.
        typosquat = False
        if suspicious_pkg != real_pkg:
            sus_tokens = _brand_tokens(suspicious_pkg)
            ref_tokens = _brand_tokens(real_pkg)
            shared = sus_tokens & ref_tokens
            if shared:
                ratio = SequenceMatcher(None, suspicious_pkg, real_pkg).ratio()
                if ratio >= 0.82:
                    typosquat = True

        exported_components = manifest.get("exported_components") or []
        new_exported = [
            c for c in exported_components
            if c.get("permission") is None  # publicly triggerable
        ]
        new_exported_receivers = [
            c["name"] for c in exported_components
            if c.get("type") == "receiver"
        ]
        new_services = [
            c["name"] for c in exported_components
            if c.get("type") == "service"
        ]

        critical_injected = [p for p in permissions_added if p in CRITICAL_PERMS]
        high_injected = [p for p in permissions_added if p in HIGH_PERMS]

        output = {
            "level": "L2_MANIFEST",
            "status": "COMPLETED",
            "package_name_match": suspicious_pkg == real_pkg,
            "package_name": suspicious_pkg,
            "typosquat_detected": typosquat,
            "permissions_added": permissions_added,
            "permissions_removed": permissions_removed,
            "critical_permissions_injected": critical_injected,
            "high_permissions_injected": high_injected,
            "new_exported_components_count": len(new_exported),
            "new_exported_receivers": new_exported_receivers,
            "new_services": new_services,
        }

        level_score = self._score(output)
        output["level_score"] = level_score
        output["score_contribution"] = round(level_score * WEIGHT, 2)
        return output

    def _score(self, output: dict) -> float:
        score = 0.0
        # Typosquat alone is a soft signal (20 pts, was 40).
        # The definitive evidence of cloning comes from cert mismatch (L1).
        if output["typosquat_detected"]:
            score += 20.0
        score += min(30.0, len(output["critical_permissions_injected"]) * 15.0)
        score += min(15.0, len(output["high_permissions_injected"]) * 5.0)
        # The registry has no component inventory; exported does not mean new.
        return min(100.0, score)

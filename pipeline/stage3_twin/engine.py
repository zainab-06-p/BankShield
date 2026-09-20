import json
import re
from difflib import SequenceMatcher
from pathlib import Path

from loguru import logger

from .cert_comparator import CertificateComparator
from .code_diff import CodeDiffer
from .manifest_diff import ManifestDiffer
from .network_diff import NetworkDiffer
from .scorer import TwinScorer
from .ui_comparator import UIComparator

PSB_REGISTRY_PATH = Path(__file__).parent / "psb_registry.json"

# Package name segments that are structural noise — shared by almost every
# Android app — and should NOT count as a brand match.
_GENERIC_SEGMENTS = frozenset({
    "com", "org", "net", "in", "co", "app", "mobile", "android",
    "banking", "bank", "mobilebanking", "netbanking", "pay", "payment",
    "wallet", "finance", "money", "digital", "online", "secure",
    "ltd", "pvt", "inc", "llc",
})


def _brand_tokens(package_name: str) -> frozenset[str]:
    """Extract meaningful brand tokens from a package name.

    Splits on dots, removes generic Android/banking segments, and keeps
    only the tokens that are specific to the organisation.

    Examples
    --------
    ``com.sbi.lotus``           → {``sbi``, ``lotus``}
    ``com.snapwork.hdfc``       → {``snapwork``, ``hdfc``}
    ``com.icici.mobile``        → {``icici``}
    ``com.axis.mobile``         → {``axis``}
    ``com.google.android.gm``   → {``google``, ``gm``}
    """
    parts = re.split(r"[.\-_]", package_name.lower())
    return frozenset(p for p in parts if p and p not in _GENERIC_SEGMENTS and len(p) > 1)


class AppTwinEngine:
    """
    Orchestrates the 5-level comparison between a suspicious APK and the
    closest matching PSB app in the reference registry.

    Registry-based levels (L1 cert, L2 manifest, L5 network) always run
    against the reference metadata. Corpus-file levels (L3 code, L4 UI) run
    against the registry metadata and degrade gracefully to NO_REFERENCE when
    the real bank APK has not been added to the corpus.

    Match taxonomy
    --------------
    ``exact``       — package name is byte-for-byte identical (real app or clone)
    ``typosquat``   — package name is similar AND shares a brand token with a
                      known PSB app (possible look-alike); requires both
                      brand-token overlap AND ratio ≥ 0.82
    """

    def __init__(self, registry_path: str | None = None):
        path = Path(registry_path) if registry_path else PSB_REGISTRY_PATH
        with open(path) as f:
            self.registry = json.load(f)

        self.cert_comparator = CertificateComparator()
        self.manifest_differ = ManifestDiffer()
        self.code_differ = CodeDiffer()
        self.ui_comparator = UIComparator()
        self.network_differ = NetworkDiffer()
        self.scorer = TwinScorer()

    def analyze(self, suspicious_apk: str, static_result: dict, work_dir: str) -> dict:
        candidate = self._identify_candidate(static_result)

        if not candidate:
            return {
                "status": "NO_MATCH",
                "message": "Suspicious APK does not appear to clone any known PSB app",
                "twin_similarity_score": 0,
                "tamper_risk_score": 0,
                "risk_classification": "LOW",
            }

        logger.info(
            f"Twin engine matched candidate: {candidate['app_name']} "
            f"({candidate['package_name']}) via {candidate.get('_match_type', 'unknown')}"
        )

        # Starter registry permission/host lists are illustrative, not measured
        # APK baselines. Only diff those against a versioned reference snapshot.
        candidate = dict(candidate)
        if not candidate.get("sha256"):
            candidate.update(permissions=None, hardcoded_endpoints=[],
                             class_inventory={}, resource_phash_corpus={})

        results = {
            "L1": self.cert_comparator.compare(static_result, candidate, self.registry),
            "L2": self.manifest_differ.diff(static_result, candidate),
            "L3": self.code_differ.diff(static_result, candidate, work_dir),
            "L4": self.ui_comparator.compare(static_result, candidate, work_dir),
            "L5": self.network_differ.diff(static_result, candidate),
        }

        report = self.scorer.compute(results, candidate)
        report["status"] = "MATCHED"
        report["reference_available"] = any(
            level.get("status") in ("MATCH", "MISMATCH", "COMPLETED")
            for level in results.values()
        )
        report["match_type"] = candidate.get("_match_type", "unknown")
        return report

    def _identify_candidate(self, static_result: dict) -> dict | None:
        pkg = (static_result.get("manifest") or {}).get("package_name") or ""

        # ── Phase 1: Exact package name match ─────────────────────────────
        for entry in self.registry["apps"]:
            if entry["package_name"] == pkg:
                entry["_match_type"] = "exact"
                return entry

        # ── Phase 2: Brand-token-gated fuzzy match ─────────────────────────
        # A typosquat candidate must:
        #   1. Share at least one non-generic brand token with the reference.
        #   2. Have a SequenceMatcher ratio ≥ 0.82 (raised from 0.75 to reduce
        #      false positives from legitimate non-bank apps whose package names
        #      happen to be character-similar but belong to unrelated brands).
        #
        # Without the brand-token gate a package like ``com.mobilebank.sms``
        # would match ``com.sbi.lotus`` on ratio alone because both contain
        # "mobile" and "bank" fragments. The gate ensures at least one
        # *organisation-specific* token (e.g. ``sbi``, ``hdfc``, ``icici``)
        # must be shared.
        suspicious_tokens = _brand_tokens(pkg)

        best_match = None
        best_ratio = 0.0
        for entry in self.registry["apps"]:
            ref_pkg = entry["package_name"]
            ref_tokens = _brand_tokens(ref_pkg)

            # Require at least one shared brand token (the core guard).
            shared_tokens = suspicious_tokens & ref_tokens
            if not shared_tokens:
                continue

            ratio = SequenceMatcher(None, pkg, ref_pkg).ratio()
            if ratio > best_ratio:
                best_ratio = ratio
                best_match = entry
                best_match = dict(entry)  # shallow copy to avoid mutating registry
                best_match["_shared_tokens"] = sorted(shared_tokens)

        # Secondary ratio threshold (0.82) after the brand-token gate.
        if best_ratio >= 0.82 and best_match:
            logger.info(
                f"Typosquat candidate for '{pkg}': {best_match['package_name']} "
                f"(ratio={best_ratio:.2f}, shared_tokens={best_match.get('_shared_tokens')})"
            )
            best_match["_match_type"] = "typosquat"
            return best_match

        return None

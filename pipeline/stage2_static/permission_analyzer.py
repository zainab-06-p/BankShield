# Tiered permission risk classification
PERMISSION_RISK = {
    # CRITICAL — Direct OTP/credential theft vector
    "android.permission.READ_SMS": "CRITICAL",
    "android.permission.RECEIVE_SMS": "CRITICAL",
    "android.permission.SEND_SMS": "CRITICAL",
    "android.permission.BIND_DEVICE_ADMIN": "CRITICAL",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "CRITICAL",
    "android.permission.READ_CALL_LOG": "CRITICAL",
    "android.permission.PROCESS_OUTGOING_CALLS": "CRITICAL",

    # HIGH — Privacy / overlay / surveillance
    "android.permission.SYSTEM_ALERT_WINDOW": "HIGH",
    "android.permission.RECORD_AUDIO": "HIGH",
    "android.permission.READ_CONTACTS": "HIGH",
    "android.permission.GET_ACCOUNTS": "HIGH",
    "android.permission.USE_CREDENTIALS": "HIGH",
    "android.permission.READ_PHONE_STATE": "HIGH",

    # MEDIUM — Risky but not always malicious
    "android.permission.CAMERA": "MEDIUM",
    "android.permission.READ_EXTERNAL_STORAGE": "MEDIUM",
    "android.permission.WRITE_EXTERNAL_STORAGE": "MEDIUM",
    "android.permission.INTERNET": "MEDIUM",
    "android.permission.ACCESS_FINE_LOCATION": "MEDIUM",

    # LOW — Normal app permissions
    "android.permission.VIBRATE": "LOW",
    "android.permission.WAKE_LOCK": "LOW",
    "android.permission.RECEIVE_BOOT_COMPLETED": "MEDIUM",
}


def classify_permissions(permissions: list[str]) -> dict:
    """
    Classify a list of permission strings by risk tier.
    Returns counts and lists for each tier.
    """
    result = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "UNKNOWN": []}
    for perm in permissions:
        tier = PERMISSION_RISK.get(perm, "UNKNOWN")
        result[tier].append(perm)

    result["risk_summary"] = {
        "critical_count": len(result["CRITICAL"]),
        "high_count": len(result["HIGH"]),
        "overall_risk": _compute_perm_risk(result),
    }
    return result


def _compute_perm_risk(classified: dict) -> str:
    """Overall risk = highest-risk tier present in the requested set."""
    for tier in ("CRITICAL", "HIGH", "MEDIUM"):
        if classified[tier]:
            return tier
    return "LOW"

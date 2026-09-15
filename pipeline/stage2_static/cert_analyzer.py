import datetime

try:
    from androguard.core.apk import APK  # androguard >= 4.x
except ImportError:
    from androguard.core.bytecodes.apk import APK  # androguard 3.x fallback
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from loguru import logger


class CertificateAnalyzer:

    def analyze(self, apk_path: str) -> dict:
        apk = APK(apk_path)

        certs = None
        for method in ("get_certificates_der_v2", "get_certificates_der_v3"):
            try:
                certs = getattr(apk, method)()
                if certs:
                    break
            except Exception as e:
                logger.debug(f"Certificate extraction via {method} failed: {e}")
                certs = None

        if not certs:
            # Fallback: parse META-INF/*.RSA (v1 JAR signing) manually.
            certs = self._extract_metainf_cert(apk)

        if not certs:
            return {"error": "No signing certificate found", "self_signed": True}

        cert_der = certs[0]
        cert = x509.load_der_x509_certificate(cert_der)

        # Compute fingerprints
        sha256_fp = cert.fingerprint(hashes.SHA256()).hex().upper()
        sha256_fp_colon = self._fingerprint_format(cert)

        # Self-signed check: issuer == subject
        is_self_signed = cert.issuer == cert.subject

        # Validity period
        now = datetime.datetime.now(datetime.timezone.utc)
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        validity_days = (not_after - not_before).days
        days_since_issued = (now - not_before).days

        result = {
            "sha256_fingerprint": sha256_fp_colon,
            "issuer": cert.issuer.rfc4514_string(),
            "subject": cert.subject.rfc4514_string(),
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "validity_days": validity_days,
            "days_since_issued": days_since_issued,
            "is_self_signed": is_self_signed,
            "is_expired": now > not_after,
            "is_debug_cert": self._is_debug_cert(cert),
            "serial_number": str(cert.serial_number),
            "known_malicious_cert": False,  # Populated by App Twin / threat intel
        }
        return result

    def _fingerprint_format(self, cert) -> str:
        """SHA-256 fingerprint as colon-separated uppercase hex."""
        fp = cert.fingerprint(hashes.SHA256()).hex().upper()
        return ':'.join(fp[i:i + 2] for i in range(0, len(fp), 2))

    def _extract_metainf_cert(self, apk: APK) -> list[bytes] | None:
        """Fallback: pull the v1 (META-INF) signing certificate via androguard.

        ``get_certificate_der(filename)`` requires the signature file name,
        which is enumerated by ``get_signature_names()``.
        """
        try:
            sig_names = apk.get_signature_names()
        except Exception as e:
            logger.debug(f"Signature name enumeration failed: {e}")
            return []

        certs = []
        for sig_name in sig_names:
            try:
                certs.append(apk.get_certificate_der(sig_name))
            except Exception as e:
                logger.debug(f"Certificate extraction from {sig_name} failed: {e}")
        return certs

    def _is_debug_cert(self, cert) -> bool:
        """Debug certs have CN=Android Debug or O=Android."""
        issuer_str = cert.issuer.rfc4514_string().lower()
        return "android debug" in issuer_str or (
            "cn=android" in issuer_str and "o=android" in issuer_str
        )

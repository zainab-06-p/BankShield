import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from pipeline.stage2_static.cert_analyzer import CertificateAnalyzer


def _make_cert(cn: str = "BankShield Corp") -> x509.Certificate:
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Android"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=30))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )


def test_debug_cert_detected():
    debug_cert = _make_cert(cn="Android Debug")
    assert CertificateAnalyzer()._is_debug_cert(debug_cert) is True


def test_normal_cert_not_debug():
    cert = _make_cert(cn="BankShield Corp")
    assert CertificateAnalyzer()._is_debug_cert(cert) is False


def test_self_signed_fingerprint_derivation():
    cert = _make_cert()
    analyzer = CertificateAnalyzer()
    fp = cert.fingerprint(hashes.SHA256()).hex().upper()
    expected = ":".join(fp[i:i + 2] for i in range(0, len(fp), 2))
    assert analyzer._fingerprint_format(cert) == expected


def test_self_signed_issuer_equals_subject():
    cert = _make_cert()
    assert cert.issuer == cert.subject

import os
import zipfile

import pytest

from pipeline.stage1_intake.validator import ApkValidationError, ApkValidator


def make_apk(path, entries=None):
    """Build a minimal (fake) APK — a ZIP containing the mandatory entries.

    Includes a padding entry of incompressible data so the file exceeds the
    validator's 1 KB minimum (mirroring how real APKs contain resources beyond
    the two mandatory files).
    """
    entries = dict(entries or {"AndroidManifest.xml": b"<manifest/>", "classes.dex": b"\x64\x65\x78"})
    entries.setdefault("res/padding.bin", os.urandom(4096))
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return str(path)


def make_corrupt_apk(path):
    """Build a ZIP whose compressed entry data is flipped, breaking its CRC."""
    apk_path = make_apk(path)
    data = bytearray(open(path, "rb").read())
    # Flip a byte well inside the archive body (within an entry's data stream).
    index = int(len(data) * 0.30)
    data[index] ^= 0xFF
    open(path, "wb").write(data)
    return apk_path


def test_valid_apk_passes(tmp_path):
    path = make_apk(tmp_path / "valid.apk")
    ApkValidator().validate(path)  # should not raise


def test_multidex_passes(tmp_path):
    path = make_apk(tmp_path / "multidex.apk", {
        "AndroidManifest.xml": b"<manifest/>",
        "classes.dex": b"\x00",
        "classes2.dex": b"\x00",
        "classes3.dex": b"\x00",
    })
    ApkValidator().validate(path)


def test_file_not_found(tmp_path):
    with pytest.raises(ApkValidationError, match="File not found"):
        ApkValidator().validate(str(tmp_path / "missing.apk"))


def test_file_too_small(tmp_path):
    tiny = tmp_path / "tiny.apk"
    tiny.write_bytes(b"x" * 100)
    with pytest.raises(ApkValidationError, match="too small"):
        ApkValidator().validate(str(tiny))


def test_file_too_large(tmp_path):
    path = make_apk(tmp_path / "big.apk")
    # Force a tiny limit so even a minimal APK exceeds it.
    validator = ApkValidator(max_size_bytes=512)
    with pytest.raises(ApkValidationError, match="exceeds maximum size"):
        validator.validate(path)


def test_not_a_zip_rejected(tmp_path):
    plain = tmp_path / "not_apk.txt"
    plain.write_text("this is definitely not an apk" * 50)
    with pytest.raises(ApkValidationError):
        ApkValidator().validate(str(plain))


def test_missing_manifest_rejected(tmp_path):
    path = make_apk(tmp_path / "no_manifest.apk", {"classes.dex": b"\x00"})
    with pytest.raises(ApkValidationError, match="AndroidManifest.xml"):
        ApkValidator().validate(path)


def test_missing_dex_rejected(tmp_path):
    path = make_apk(tmp_path / "no_dex.apk", {"AndroidManifest.xml": b"<manifest/>"})
    with pytest.raises(ApkValidationError, match="classes.dex"):
        ApkValidator().validate(path)


def test_corrupt_zip_rejected(tmp_path):
    path = make_corrupt_apk(tmp_path / "corrupt.apk")
    # libmagic may still classify it as zip; the ZIP integrity check must catch it.
    with pytest.raises(ApkValidationError, match="not a valid ZIP|Corrupted entry"):
        ApkValidator().validate(path)

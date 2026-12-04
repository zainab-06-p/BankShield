import struct

from pipeline.stage3_twin.code_diff import (
    CodeDiffer,
    _class_inventory_from_dex,
    _class_inventory_from_smali,
    code_payload_digest,
)


def _write_smali(root, path: str):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(".class public Ltest;\n")


def test_inventory_from_smali_tree(tmp_path):
    _write_smali(tmp_path, "smali/com/bankofindia/LoginActivity.smali")
    _write_smali(tmp_path, "smali_classes2/com/evil/SmsInterceptor.smali")
    classes = _class_inventory_from_smali(tmp_path)
    assert "com.bankofindia.LoginActivity" in classes
    assert "com.evil.SmsInterceptor" in classes


def test_injected_classes_detected(tmp_path):
    _write_smali(tmp_path, "apktool_out/smali/com/bankofindia/LoginActivity.smali")
    _write_smali(tmp_path, "apktool_out/smali/com/evil/OtpUploader.smali")

    candidate = {
        "apk_path": "",
        "class_inventory": {"class_names": ["com.bankofindia.LoginActivity"]},
    }
    result = CodeDiffer().diff({}, candidate, str(tmp_path))
    assert "com.evil.OtpUploader" in result["injected_classes"]
    assert result["injected_classes_total"] == 1
    assert result["level_score"] > 0


def test_no_reference_is_neutral(tmp_path):
    _write_smali(tmp_path, "smali/com/foo/A.smali")
    candidate = {"apk_path": "", "class_inventory": {"class_names": []}}
    result = CodeDiffer().diff({}, candidate, str(tmp_path))
    assert result["status"] == "NO_REFERENCE"
    assert result["level_score"] == 0


def _minimal_dex(descriptor: str) -> bytes:
    """Build just enough of a DEX file to exercise the class-id reader."""
    string_off = 0x70 + 4 + 4 + 32
    encoded = bytes([len(descriptor)]) + descriptor.encode() + b"\x00"
    buf = bytearray(string_off + len(encoded))
    buf[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", buf, 0x38, 1)        # string_ids_size
    struct.pack_into("<I", buf, 0x3C, 0x70)     # string_ids_off
    struct.pack_into("<I", buf, 0x40, 1)        # type_ids_size
    struct.pack_into("<I", buf, 0x44, 0x74)     # type_ids_off
    struct.pack_into("<I", buf, 0x60, 1)        # class_defs_size
    struct.pack_into("<I", buf, 0x64, 0x78)     # class_defs_off
    struct.pack_into("<I", buf, 0x70, string_off)
    struct.pack_into("<I", buf, 0x74, 0)        # type -> string 0
    struct.pack_into("<I", buf, 0x78, 0)        # class_def -> type 0
    buf[string_off:] = encoded
    return bytes(buf)


def test_code_payload_digest_ignores_signature_and_entry_order(tmp_path):
    """A re-signed twin has the same code identity as the genuine build."""
    import zipfile

    dex = _minimal_dex("Lcom/example/Fake;")
    genuine = tmp_path / "genuine.apk"
    twin = tmp_path / "twin.apk"
    with zipfile.ZipFile(genuine, "w") as zf:
        zf.writestr("classes.dex", dex)
        zf.writestr("META-INF/CERT.RSA", b"bank-key")
    with zipfile.ZipFile(twin, "w") as zf:
        zf.writestr("META-INF/CERT.RSA", b"attacker-key")
        zf.writestr("classes.dex", dex)
    assert code_payload_digest(genuine) == code_payload_digest(twin)

    different_code = tmp_path / "other.apk"
    with zipfile.ZipFile(different_code, "w") as zf:
        zf.writestr("classes.dex", _minimal_dex("Lcom/example/Other;"))
    assert code_payload_digest(different_code) != code_payload_digest(genuine)
    assert code_payload_digest(tmp_path / "missing.apk") == ""


def test_dex_class_inventory_without_apktool():
    dex = _minimal_dex("Lcom/example/Fake;")
    assert _class_inventory_from_dex(dex) == {"com.example.Fake"}


def test_suspicious_apk_dex_fallback(tmp_path):
    """When no smali tree exists, read classes*.dex directly from the APK."""
    import zipfile

    apk = tmp_path / "sample.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("classes.dex", _minimal_dex("Lcom/example/Fake;"))

    candidate = {"apk_path": "", "class_inventory": {"class_names": ["com.example.Other"]}}
    result = CodeDiffer().diff({}, candidate, str(tmp_path), suspicious_apk=str(apk))
    assert result["status"] == "COMPLETED"
    assert result["total_classes_suspicious"] == 1
    assert result["injected_classes"] == ["com.example.Fake"]
    assert result["suspicious_source"] == "dex"

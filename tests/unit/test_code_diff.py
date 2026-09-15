from pipeline.stage3_twin.code_diff import CodeDiffer, _class_inventory_from_smali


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

from pipeline.stage2_static.string_extractor import StringExtractor


def _write_smali(root, path: str, body: str):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(body)


def test_ip_and_url_patterns_detected(tmp_path):
    _write_smali(
        tmp_path,
        "smali/com/example/Main.smali",
        'const-string v0, "http://evil.example.com/steal"\n'
        'const-string v1, "192.168.1.100"\n'
        'const-string v2, "benign value"\n',
    )
    result = StringExtractor().extract(str(tmp_path))

    assert result["has_suspicious_urls"] is True
    assert result["has_ip_addresses"] is True
    assert any("evil.example.com" in s for s in result["findings"]["url_http"])
    assert any("192.168.1.100" in s for s in result["findings"]["ip_address"])


def test_otp_pattern_detected(tmp_path):
    _write_smali(
        tmp_path,
        "smali/com/example/Sms.smali",
        'const-string v0, "Your OTP is 482913"\n',
    )
    result = StringExtractor().extract(str(tmp_path))

    assert result["has_otp_patterns"] is True
    assert any("OTP" in s for s in result["findings"]["otp_regex"])


def test_banking_keywords_detected(tmp_path):
    _write_smali(
        tmp_path,
        "smali/com/example/Pay.smali",
        'const-string v0, "Enter your CVV to verify"\n',
    )
    result = StringExtractor().extract(str(tmp_path))

    assert any("CVV" in s for s in result["findings"]["banking_keywords"])


def test_short_strings_ignored(tmp_path):
    _write_smali(
        tmp_path,
        "smali/com/example/Tiny.smali",
        'const-string v0, "ok"\nconst-string v1, "go"\n',
    )
    result = StringExtractor().extract(str(tmp_path))

    assert result["total_strings_scanned"] == 0

import hashlib

from pipeline.stage1_intake.hasher import compute_hashes


def test_compute_hashes_matches_hashlib(tmp_path):
    content = b"BankShield test APK payload \x00\x01\x02" * 1000
    file_path = tmp_path / "sample.apk"
    file_path.write_bytes(content)

    result = compute_hashes(str(file_path))

    assert result["md5"] == hashlib.md5(content).hexdigest()
    assert result["sha1"] == hashlib.sha1(content).hexdigest()
    assert result["sha256"] == hashlib.sha256(content).hexdigest()
    assert result["file_size_bytes"] == len(content)


def test_compute_hashes_deterministic(tmp_path):
    content = b"same input"
    a = tmp_path / "a.apk"
    b = tmp_path / "b.apk"
    a.write_bytes(content)
    b.write_bytes(content)

    ha = compute_hashes(str(a))
    hb = compute_hashes(str(b))

    assert ha["sha256"] == hb["sha256"]
    assert ha["md5"] == hb["md5"]


def test_compute_hashes_empty_file(tmp_path):
    empty = tmp_path / "empty.apk"
    empty.write_bytes(b"")
    result = compute_hashes(str(empty))
    assert result["file_size_bytes"] == 0
    assert result["sha256"] == hashlib.sha256(b"").hexdigest()

import hashlib
from pathlib import Path


def compute_hashes(file_path: str) -> dict:
    """Compute MD5, SHA1, and SHA256 hashes of the APK file."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "file_size_bytes": Path(file_path).stat().st_size,
    }

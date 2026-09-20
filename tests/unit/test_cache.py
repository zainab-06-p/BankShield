import zipfile

from backend.worker.pipeline import _count_dex_files, check_cache
from pipeline.stage5_features.schema import FEATURE_NAMES, SCHEMA_HASH, SCHEMA_VERSION


class FakeCollection:
    def __init__(self, docs):
        self.docs = docs

    def find_one(self, filter_):
        for doc in self.docs:
            if all(doc.get(k) == v for k, v in filter_.items()):
                return doc
        return None


class FakeDB:
    def __init__(self, collections):
        self._collections = collections

    def __getitem__(self, name):
        return FakeCollection(self._collections.get(name, []))


def test_check_cache_returns_none_when_unknown(monkeypatch):
    monkeypatch.setattr("backend.worker.pipeline.get_sync_db", lambda: FakeDB({}))
    assert check_cache("definitely-not-analyzed") is None


def test_check_cache_returns_cached_result(monkeypatch):
    cached = {"sha256": "abc123", "file_name": "x.apk", "intake": {"status": "PASSED"},
              "features": {"feature_names": FEATURE_NAMES, "schema_hash": SCHEMA_HASH, "schema_version": SCHEMA_VERSION}}
    db = FakeDB({"analysis_results": [cached]})
    monkeypatch.setattr("backend.worker.pipeline.get_sync_db", lambda: db)

    assert check_cache("abc123") == cached
    assert check_cache("other") is None


def test_old_schema_cache_requires_reanalysis(monkeypatch):
    cached = {"sha256": "abc123", "features": {"schema_hash": "old"}}
    monkeypatch.setattr("backend.worker.pipeline.get_sync_db", lambda: FakeDB({"analysis_results": [cached]}))
    assert check_cache("abc123") is None


def test_count_dex_files_counts_multidex(tmp_path):
    apk_path = tmp_path / "multidex.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"<manifest/>")
        zf.writestr("classes.dex", b"\x00")
        zf.writestr("classes2.dex", b"\x00")
        zf.writestr("classes10.dex", b"\x00")
        zf.writestr("res/x.txt", b"not a dex")

    assert _count_dex_files(str(apk_path)) == 3


def test_count_dex_files_returns_zero_when_none(tmp_path):
    apk_path = tmp_path / "no_dex.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"<manifest/>")

    assert _count_dex_files(str(apk_path)) == 0

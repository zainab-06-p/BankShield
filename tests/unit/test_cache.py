import zipfile

from backend.worker.pipeline import _count_dex_files, check_cache
from pipeline.stage5_features.schema import FEATURE_NAMES, SCHEMA_HASH, SCHEMA_VERSION
from pipeline.stage6_ml.predictor import SCORING_VERSION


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
              "features": {"feature_names": FEATURE_NAMES, "schema_hash": SCHEMA_HASH, "schema_version": SCHEMA_VERSION},
              "ml": {"risk_class": "LOW", "method": "rule_based", "score": 6.8,
                     "scoring_version": SCORING_VERSION},
              "reports": {"status": "COMPLETED"}}
    db = FakeDB({"analysis_results": [cached]})
    monkeypatch.setattr("backend.worker.pipeline.get_sync_db", lambda: db)

    assert check_cache("abc123") == cached
    assert check_cache("other") is None


def test_old_schema_cache_requires_reanalysis(monkeypatch):
    cached = {"sha256": "abc123", "features": {"schema_hash": "old"}}
    monkeypatch.setattr("backend.worker.pipeline.get_sync_db", lambda: FakeDB({"analysis_results": [cached]}))
    assert check_cache("abc123") is None


def _current_features():
    return {"feature_names": FEATURE_NAMES, "schema_hash": SCHEMA_HASH, "schema_version": SCHEMA_VERSION}


def test_pre_fix_rule_based_result_is_not_served_from_cache(monkeypatch):
    """Old rule-based docs lack ml.score; their verdicts came from the old scorer."""
    cached = {"sha256": "abc123", "features": _current_features(),
              "ml": {"risk_class": "MEDIUM", "method": "rule_based", "confidence": 0.65}}
    monkeypatch.setattr("backend.worker.pipeline.get_sync_db", lambda: FakeDB({"analysis_results": [cached]}))
    assert check_cache("abc123") is None


def test_current_rule_based_result_is_served_from_cache(monkeypatch):
    cached = {"sha256": "abc123", "features": _current_features(),
              "ml": {"risk_class": "LOW", "method": "rule_based", "score": 6.8,
                     "scoring_version": SCORING_VERSION},
              "reports": {"status": "COMPLETED"}}
    monkeypatch.setattr("backend.worker.pipeline.get_sync_db", lambda: FakeDB({"analysis_results": [cached]}))
    assert check_cache("abc123") == cached


def test_ensemble_result_needs_no_rule_score(monkeypatch):
    cached = {"sha256": "abc123", "features": _current_features(),
              "ml": {"risk_class": "HIGH", "method": "ensemble", "confidence": 0.91,
                     "scoring_version": SCORING_VERSION},
              "reports": {"status": "COMPLETED"}}
    monkeypatch.setattr("backend.worker.pipeline.get_sync_db", lambda: FakeDB({"analysis_results": [cached]}))
    assert check_cache("abc123") == cached


def test_result_with_a_failed_report_is_reanalysed(monkeypatch):
    """A cached analysis whose Stage 9 report failed has no downloadable PDF."""
    cached = {"sha256": "abc123", "features": _current_features(),
              "ml": {"risk_class": "HIGH", "method": "rule_based", "score": 25.7,
                     "scoring_version": SCORING_VERSION},
              "reports": {"status": "ERROR"}}
    monkeypatch.setattr("backend.worker.pipeline.get_sync_db", lambda: FakeDB({"analysis_results": [cached]}))
    assert check_cache("abc123") is None


def test_result_scored_by_a_previous_policy_is_reanalysed(monkeypatch):
    """A genuine bank app rated MEDIUM by the old policy must not stay cached."""
    cached = {"sha256": "abc123", "features": _current_features(),
              "ml": {"risk_class": "MEDIUM", "method": "rule_based", "score": 18.69}}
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

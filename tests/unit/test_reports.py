from backend.api.reports import _prefer_latest_analysis
from pipeline.stage6_ml.predictor import SCORING_VERSION

_CURRENT_ML = {"risk_class": "LOW", "method": "rule_based", "score": 8.0,
               "scoring_version": SCORING_VERSION}
_CURRENT_RESULT = {"job_id": "job-new", "ml": _CURRENT_ML,
                   "reports": {"status": "COMPLETED"}}


def test_stale_job_verdict_defers_to_latest_analysis():
    """A genuine app rated MEDIUM before the policy change must not persist."""
    old_job = {"job_id": "job-old", "ml": {"risk_class": "MEDIUM",
                                          "method": "rule_based", "score": 18.69}}
    assert _prefer_latest_analysis(old_job, _CURRENT_RESULT)


def test_current_job_verdict_is_not_overridden():
    job = {"job_id": "job-new", "ml": _CURRENT_ML,
           "reports": {"status": "COMPLETED"}}
    assert not _prefer_latest_analysis(job, _CURRENT_RESULT)


def test_job_record_kept_when_no_current_analysis_exists():
    job = {"job_id": "job-old", "ml": {"risk_class": "MEDIUM"}}
    assert not _prefer_latest_analysis(job, None)
    assert not _prefer_latest_analysis(job, {"job_id": "job-old", "ml": {"risk_class": "MEDIUM"}})

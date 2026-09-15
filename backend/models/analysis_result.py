from backend.database import get_sync_db


class AnalysisResult:
    """MongoDB collection wrapper for completed analyses (collection: analysis_results)."""

    COLLECTION = "analysis_results"

    @staticmethod
    def collection():
        return get_sync_db()[AnalysisResult.COLLECTION]

    @classmethod
    def insert(cls, document: dict) -> dict:
        cls.collection().insert_one(document)
        return document

    @classmethod
    def find_by_sha256(cls, sha256: str) -> dict | None:
        return cls.collection().find_one({"sha256": sha256})

    @classmethod
    def find_by_job_id(cls, job_id: str) -> dict | None:
        return cls.collection().find_one({"job_id": job_id})

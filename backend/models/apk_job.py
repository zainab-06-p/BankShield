from backend.database import get_sync_db


class ApkJob:
    """MongoDB collection wrapper for analysis jobs (collection: jobs)."""

    COLLECTION = "jobs"

    @staticmethod
    def collection():
        return get_sync_db()[ApkJob.COLLECTION]

    @classmethod
    def insert(cls, document: dict) -> dict:
        cls.collection().insert_one(document)
        return document

    @classmethod
    def update(cls, job_id: str, update_fields: dict) -> None:
        cls.collection().update_one(
            {"job_id": job_id},
            {"$set": update_fields},
        )

    @classmethod
    def find_one(cls, job_id: str) -> dict | None:
        return cls.collection().find_one({"job_id": job_id})

    @classmethod
    def find_by_sha256(cls, sha256: str) -> dict | None:
        return cls.collection().find_one({"sha256": sha256})

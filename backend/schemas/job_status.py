from pydantic import BaseModel


class JobStatusResponse(BaseModel):
    job_id: str
    status: str                 # QUEUED | PROCESSING | COMPLETED | FAILED
    progress: int = 0
    current_stage: str | None = None
    stage_number: int = 0
    total_stages: int = 9
    message: str | None = None
    intake: dict | None = None
    error: str | None = None
    result_url: str | None = None

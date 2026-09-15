from pydantic import BaseModel


class ReportResponse(BaseModel):
    job_id: str
    status: str
    intake: dict | None = None
    static: dict | None = None
    twin: dict | None = None
    vt: dict | None = None
    features: dict | None = None
    ml: dict | None = None
    genai: dict | None = None
    graph: dict | None = None
    reports: dict | None = None
    pending_stages: list[str] = []

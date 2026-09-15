from pydantic import BaseModel


class UploadResponse(BaseModel):
    job_id: str
    status: str
    message: str
    sha256: str
    file_name: str
    file_size_bytes: int
    cache_hit: bool = False


class CachedResultResponse(BaseModel):
    job_id: str
    status: str
    message: str
    sha256: str
    file_name: str
    file_size_bytes: int
    cache_hit: bool = True
    cached_analysis: dict

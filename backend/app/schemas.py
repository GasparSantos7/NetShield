
from pydantic import BaseModel, Field


class DNSStatsCreate(BaseModel):
    device_id: str = "esp32-netshield"

    total_queries: int = Field(ge=0)
    allowed_queries: int = Field(ge=0)
    blocked_queries: int = Field(ge=0)

    cache_hits: int = Field(ge=0)
    cache_misses: int = Field(ge=0)

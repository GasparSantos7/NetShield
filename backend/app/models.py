
from sqlalchemy import Column, Integer, String, DateTime
from datetime import datetime, timezone

from app.database import Base


class DNSStats(Base):
    __tablename__ = "dns_stats"

    id = Column(Integer, primary_key=True, index=True)

    device_id = Column(
        String,
        default="esp32-netshield",
        nullable=False
    )

    timestamp = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )

    total_queries = Column(Integer, default=0)
    allowed_queries = Column(Integer, default=0)
    blocked_queries = Column(Integer, default=0)

    cache_hits = Column(Integer, default=0)
    cache_misses = Column(Integer, default=0)

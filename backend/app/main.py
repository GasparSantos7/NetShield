
from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import Base, engine, SessionLocal
from app import models, schemas

Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="NetShield API",
    description="API for the NetShield DNS filtering system",
    version="1.0.0"
)


# Obter sessão da base de dados
def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()


@app.get("/")
def root():
    return {
        "message": "NetShield API is running",
        "status": "online"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "database": "connected"
    }


# Receber estatísticas DNS

# Receber estatísticas DNS
@app.post("/api/stats")
def receive_stats(
    stats: schemas.DNSStatsCreate,
    db: Session = Depends(get_db)
):
    try:
        new_stats = models.DNSStats(
            device_id=stats.device_id,
            total_queries=stats.total_queries,
            allowed_queries=stats.allowed_queries,
            blocked_queries=stats.blocked_queries,
            cache_hits=stats.cache_hits,
            cache_misses=stats.cache_misses
        )

        db.add(new_stats)
        db.commit()
        db.refresh(new_stats)

        return {
            "message": "Statistics received successfully",
            "id": new_stats.id,
            "device_id": new_stats.device_id
        }

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Failed to save statistics"
        )


# Consultar histórico de estatísticas DNS
@app.get("/api/stats")
def get_stats(db: Session = Depends(get_db)):
    stats = (
        db.query(models.DNSStats)
        .order_by(models.DNSStats.timestamp.desc())
        .all()
    )

    return stats


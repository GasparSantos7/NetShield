
from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import func
from app.database import Base, engine, SessionLocal
from app import models, schemas
from fastapi.middleware.cors import CORSMiddleware

Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="NetShield API",
    description="API for the NetShield DNS filtering system",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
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



# Resumo geral das estatísticas DNS
@app.get("/api/stats/summary")
def get_stats_summary(db: Session = Depends(get_db)):

    summary = db.query(
        func.coalesce(func.sum(models.DNSStats.total_queries), 0).label("total_queries"),
        func.coalesce(func.sum(models.DNSStats.allowed_queries), 0).label("allowed_queries"),
        func.coalesce(func.sum(models.DNSStats.blocked_queries), 0).label("blocked_queries"),
        func.coalesce(func.sum(models.DNSStats.cache_hits), 0).label("cache_hits"),
        func.coalesce(func.sum(models.DNSStats.cache_misses), 0).label("cache_misses")
    ).first()

    total_queries = summary.total_queries
    blocked_queries = summary.blocked_queries

    if total_queries > 0:
        block_percentage = round(
            (blocked_queries / total_queries) * 100, 2
        )
    else:
        block_percentage = 0

    devices_count = (
        db.query(func.count(func.distinct(models.DNSStats.device_id)))
        .scalar()
    )

    return {
        "total_queries": total_queries,
        "allowed_queries": summary.allowed_queries,
        "blocked_queries": blocked_queries,
        "block_percentage": block_percentage,
        "cache_hits": summary.cache_hits,
        "cache_misses": summary.cache_misses,
        "devices_count": devices_count
    }

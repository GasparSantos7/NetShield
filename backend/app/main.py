from fastapi import FastAPI

app = FastAPI(
    title="NetShield API",
    description="API for the NetShield DNS filtering system",
    version="1.0.0"
)


@app.get("/")
def root():
    return {
        "message": "NetShield API is running",
        "status": "online"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy"
    }

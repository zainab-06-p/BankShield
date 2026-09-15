from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from loguru import logger

from backend.api import feedback, graph, health, jobs, reports, search, upload
from backend.database import init_db, mongo
from backend.redis_client import init_redis


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application startup and shutdown events."""
    logger.info("BankShield API starting up...")
    await init_db()
    await init_redis()
    yield
    await mongo.close()
    logger.info("BankShield API shutting down...")


app = FastAPI(
    title="BankShield API",
    description="APK Threat Intelligence Platform for Indian Public Sector Banks",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS — allow React frontend origin
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Route registration
app.include_router(upload.router, prefix="/api", tags=["Upload"])
app.include_router(jobs.router, prefix="/api", tags=["Jobs"])
app.include_router(reports.router, prefix="/api", tags=["Reports"])
app.include_router(search.router, prefix="/api", tags=["Search"])
app.include_router(feedback.router, prefix="/api", tags=["Feedback"])
app.include_router(graph.router, prefix="/api", tags=["Knowledge Graph"])
app.include_router(health.router, tags=["Health"])

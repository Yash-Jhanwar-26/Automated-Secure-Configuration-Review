"""
CIS Benchmark Audit Script Factory — FastAPI Backend
"""
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import os

from .routers import benchmarks, zip_generator, admin

app = FastAPI(
    title="CIS Benchmark Audit Script Factory",
    description=(
        "Generates downloadable CIS Benchmark audit script ZIP packages. "
        "Scripts are read-only and produce JSON audit reports. "
        "Production-ready status requires official CIS PDF loaded via the ingestion pipeline."
    ),
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:5173", "*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(benchmarks.router, prefix="/api/v1")
app.include_router(zip_generator.router, prefix="/api/v1")
app.include_router(admin.router, prefix="/api/v1")


@app.get("/api/v1/health")
def health_check():
    return {
        "status": "ok",
        "service": "CIS Benchmark Audit Script Factory",
        "version": "1.0.0"
    }


@app.exception_handler(404)
async def not_found_handler(request: Request, exc):
    return JSONResponse(
        status_code=404,
        content={"detail": "Resource not found", "path": str(request.url.path)}
    )


@app.exception_handler(500)
async def server_error_handler(request: Request, exc):
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error. Check server logs."}
    )

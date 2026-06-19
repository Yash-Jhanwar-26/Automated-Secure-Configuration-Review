from fastapi import APIRouter, HTTPException, Query
from typing import List, Optional

from ..models.benchmark import BenchmarkInfo, CoverageReport
from ..services.benchmark_service import (
    get_all_benchmarks,
    get_benchmark_by_id,
    get_benchmarks_by_category,
    get_coverage_report,
)

router = APIRouter(prefix="/benchmarks", tags=["Benchmarks"])


@router.get("/", response_model=List[BenchmarkInfo])
def list_benchmarks(category: Optional[str] = Query(None, description="Filter by category")):
    """List all supported CIS benchmarks, optionally filtered by category."""
    if category:
        return get_benchmarks_by_category(category)
    return get_all_benchmarks()


@router.get("/categories")
def list_categories():
    """List all available benchmark categories."""
    benchmarks = get_all_benchmarks()
    categories = {}
    for b in benchmarks:
        if b.category not in categories:
            categories[b.category] = []
        categories[b.category].append({
            "id": b.id,
            "short_name": b.short_name,
            "status": b.status.value
        })
    return {"categories": categories}


@router.get("/{benchmark_id}", response_model=BenchmarkInfo)
def get_benchmark(benchmark_id: str):
    """Get details for a specific benchmark."""
    benchmark = get_benchmark_by_id(benchmark_id)
    if not benchmark:
        raise HTTPException(status_code=404, detail=f"Benchmark '{benchmark_id}' not found")
    return benchmark


@router.get("/{benchmark_id}/coverage", response_model=CoverageReport)
def get_benchmark_coverage(benchmark_id: str):
    """Get coverage validation report for a specific benchmark."""
    benchmark = get_benchmark_by_id(benchmark_id)
    if not benchmark:
        raise HTTPException(status_code=404, detail=f"Benchmark '{benchmark_id}' not found")
    return get_coverage_report(benchmark_id)

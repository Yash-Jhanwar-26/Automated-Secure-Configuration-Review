from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse, JSONResponse
import io

from ..models.benchmark import ZipGenerationRequest, ZipGenerationResponse
from ..services.zip_service import generate_audit_zip
from ..services.benchmark_service import get_benchmark_by_id

router = APIRouter(prefix="/zip", tags=["ZIP Generator"])


@router.post("/generate", response_model=ZipGenerationResponse)
def generate_zip_metadata(request: ZipGenerationRequest):
    """Generate metadata about what the ZIP will contain (no download)."""
    benchmark = get_benchmark_by_id(request.benchmark_id)
    if not benchmark:
        raise HTTPException(status_code=404, detail=f"Benchmark '{request.benchmark_id}' not found")
    try:
        _, response = generate_audit_zip(request.benchmark_id, request.profile)
        return response
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/download/{benchmark_id}")
def download_zip(benchmark_id: str, profile: str = None):
    """Download the audit ZIP package for a benchmark."""
    benchmark = get_benchmark_by_id(benchmark_id)
    if not benchmark:
        raise HTTPException(status_code=404, detail=f"Benchmark '{benchmark_id}' not found")

    try:
        zip_bytes, response = generate_audit_zip(benchmark_id, profile)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

    return StreamingResponse(
        io.BytesIO(zip_bytes),
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{response.zip_filename}"',
            "Content-Length": str(len(zip_bytes)),
            "X-Benchmark-Status": response.status.value,
            "X-Coverage-Percent": str(response.coverage_percent),
        }
    )


@router.get("/preview/{benchmark_id}")
def preview_zip_contents(benchmark_id: str):
    """Preview what files will be in the generated ZIP."""
    benchmark = get_benchmark_by_id(benchmark_id)
    if not benchmark:
        raise HTTPException(status_code=404, detail=f"Benchmark '{benchmark_id}' not found")

    zip_name = f"cis-{benchmark_id}-audit-pack"
    script_file = benchmark.script_file.split("/")[-1]

    return {
        "zip_name": f"{zip_name}.zip",
        "contents": [
            {"path": f"{zip_name}/README.md", "description": "Package documentation and usage instructions"},
            {"path": f"{zip_name}/coverage-summary.json", "description": "Coverage validation report"},
            {"path": f"{zip_name}/scripts/{benchmark_id}/{script_file}", "description": "Audit script"},
            {"path": f"{zip_name}/scripts/{benchmark_id}/checks_manifest.json", "description": "Machine-readable control list"},
            {"path": f"{zip_name}/scripts/{benchmark_id}/README.md", "description": "Script usage instructions"},
            {"path": f"{zip_name}/reports/sample_report.json", "description": "Sample audit output (JSON)"},
            {"path": f"{zip_name}/reports/sample_report.html", "description": "Sample audit output (HTML)"},
        ],
        "benchmark": {
            "id": benchmark.id,
            "name": benchmark.name,
            "status": benchmark.status.value,
            "pdf_loaded": benchmark.pdf_loaded,
            "coverage_percent": benchmark.coverage_percent,
        }
    }

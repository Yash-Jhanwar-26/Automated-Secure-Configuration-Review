import json
import os
from typing import List, Optional
from ..models.benchmark import BenchmarkInfo, ControlMapping, CoverageReport, BenchmarkStatus
from datetime import datetime, timezone

REGISTRY_PATH = os.path.join(os.path.dirname(__file__), "../../benchmark_registry/registry.json")
MAPPINGS_DIR = os.path.join(os.path.dirname(__file__), "../../control_mappings")


def _load_registry() -> dict:
    with open(REGISTRY_PATH, "r") as f:
        return json.load(f)


def get_all_benchmarks() -> List[BenchmarkInfo]:
    data = _load_registry()
    return [BenchmarkInfo(**b) for b in data["benchmarks"]]


def get_benchmark_by_id(benchmark_id: str) -> Optional[BenchmarkInfo]:
    data = _load_registry()
    for b in data["benchmarks"]:
        if b["id"] == benchmark_id:
            return BenchmarkInfo(**b)
    return None


def get_benchmarks_by_category(category: str) -> List[BenchmarkInfo]:
    data = _load_registry()
    return [BenchmarkInfo(**b) for b in data["benchmarks"] if b["category"] == category]


def get_control_mappings(benchmark_id: str) -> List[ControlMapping]:
    mapping_file = os.path.join(MAPPINGS_DIR, f"{benchmark_id.replace('-', '_')}.json")
    if not os.path.exists(mapping_file):
        return []
    with open(mapping_file, "r") as f:
        data = json.load(f)
    return [ControlMapping(**c) for c in data.get("controls", [])]


def get_coverage_report(benchmark_id: str) -> CoverageReport:
    benchmark = get_benchmark_by_id(benchmark_id)
    if not benchmark:
        raise ValueError(f"Benchmark {benchmark_id} not found")

    controls = get_control_mappings(benchmark_id)
    total = len(controls)

    automated = sum(1 for c in controls if c.automated_or_manual.value == "Automated")
    manual = sum(1 for c in controls if c.automated_or_manual.value == "Manual")
    not_applicable = sum(1 for c in controls if c.automated_or_manual.value == "Not Applicable")
    mapped = total  # all loaded controls are mapped
    missing = 0     # unknown until PDF is loaded

    coverage = (mapped / total * 100) if total > 0 else 0.0

    accuracy_notes = []
    if not benchmark.pdf_loaded:
        accuracy_notes.append(
            "Official CIS PDF not yet loaded. Controls are framework stubs only. "
            "Load the official PDF to achieve production-ready status."
        )
        accuracy_notes.append(
            f"Required PDF: {benchmark.pdf_required}"
        )
        coverage = 0.0
        status = BenchmarkStatus.DOCUMENT_REQUIRED
    elif coverage >= 95:
        status = BenchmarkStatus.PRODUCTION_READY
    else:
        status = BenchmarkStatus.DRAFT_ONLY
        accuracy_notes.append(
            f"Coverage {coverage:.1f}% is below the 95% production threshold. "
            "Review missing controls and map them before deploying."
        )

    return CoverageReport(
        benchmark_id=benchmark_id,
        benchmark_name=benchmark.name,
        benchmark_version="Pending PDF Load",
        total_controls=total,
        automated_controls=automated,
        manual_controls=manual,
        not_applicable_controls=not_applicable,
        mapped_controls=mapped,
        missing_controls=missing,
        failed_to_map_controls=0,
        coverage_percent=coverage,
        accuracy_risk_notes=accuracy_notes,
        production_readiness=status,
        pdf_source_loaded=benchmark.pdf_loaded,
        generated_at=datetime.now(timezone.utc).isoformat()
    )


def mark_pdf_loaded(benchmark_id: str, version: str) -> bool:
    """Called by PDF ingestion pipeline after successfully loading a CIS PDF."""
    registry_path = REGISTRY_PATH
    with open(registry_path, "r") as f:
        data = json.load(f)
    for b in data["benchmarks"]:
        if b["id"] == benchmark_id:
            b["pdf_loaded"] = True
            b["pdf_version"] = version
            with open(registry_path, "w") as f:
                json.dump(data, f, indent=2)
            return True
    return False

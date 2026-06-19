"""
Coverage Validation Engine.

Formula: coverage = (mapped_controls / total_controls) * 100

A benchmark is PRODUCTION_READY only when:
  - Official CIS PDF was used as source
  - coverage >= 95%

Otherwise it is DRAFT_ONLY or DOCUMENT_REQUIRED.
"""
from typing import List, Dict, Any
from datetime import datetime, timezone
from ..models.benchmark import ControlMapping, CoverageReport, BenchmarkStatus, AutomationType


PRODUCTION_THRESHOLD = 95.0


def validate_coverage(
    benchmark_id: str,
    benchmark_name: str,
    benchmark_version: str,
    controls: List[ControlMapping],
    expected_total: int,
    pdf_loaded: bool,
) -> CoverageReport:
    mapped = len(controls)
    total = max(expected_total, mapped)  # never show > 100%
    missing = max(total - mapped, 0)

    automated = sum(1 for c in controls if c.automated_or_manual == AutomationType.AUTOMATED)
    manual = sum(1 for c in controls if c.automated_or_manual == AutomationType.MANUAL)
    not_applicable = sum(1 for c in controls if c.automated_or_manual == AutomationType.NOT_APPLICABLE)

    coverage = (mapped / total * 100) if total > 0 else 0.0

    accuracy_notes: List[str] = []
    failed_to_map = 0

    if not pdf_loaded:
        status = BenchmarkStatus.DOCUMENT_REQUIRED
        accuracy_notes.append(
            "CRITICAL: Official CIS PDF has not been loaded. No production use is permitted. "
            "Provide the official CIS PDF to unlock production-ready generation."
        )
        coverage = 0.0
    elif coverage >= PRODUCTION_THRESHOLD:
        status = BenchmarkStatus.PRODUCTION_READY
        if coverage < 100.0:
            accuracy_notes.append(
                f"Coverage is {coverage:.1f}%. {missing} control(s) remain unmapped. "
                "Review and map remaining controls for complete coverage."
            )
    else:
        status = BenchmarkStatus.DRAFT_ONLY
        accuracy_notes.append(
            f"Coverage {coverage:.1f}% is below the {PRODUCTION_THRESHOLD}% production threshold. "
            f"{missing} control(s) are missing. Do not use in production."
        )

    # Validate each control for completeness
    for control in controls:
        issues = _validate_control(control)
        if issues:
            failed_to_map += 1
            accuracy_notes.append(
                f"Control {control.control_id} has incomplete mapping: {', '.join(issues)}"
            )

    return CoverageReport(
        benchmark_id=benchmark_id,
        benchmark_name=benchmark_name,
        benchmark_version=benchmark_version,
        total_controls=total,
        automated_controls=automated,
        manual_controls=manual,
        not_applicable_controls=not_applicable,
        mapped_controls=mapped - failed_to_map,
        missing_controls=missing,
        failed_to_map_controls=failed_to_map,
        coverage_percent=coverage,
        accuracy_risk_notes=accuracy_notes,
        production_readiness=status,
        pdf_source_loaded=pdf_loaded,
        generated_at=datetime.now(timezone.utc).isoformat()
    )


def _validate_control(control: ControlMapping) -> List[str]:
    """Return list of issues with a control mapping. Empty list = valid."""
    issues = []
    if not control.control_id or control.control_id.strip() == "":
        issues.append("missing control_id")
    if not control.control_title or control.control_title.strip() == "":
        issues.append("missing control_title")
    if not control.audit_procedure or control.audit_procedure.strip() == "":
        issues.append("missing audit_procedure")
    if not control.expected_result or control.expected_result.strip() == "":
        issues.append("missing expected_result")
    if not control.remediation or control.remediation.strip() == "":
        issues.append("missing remediation")
    if not control.evidence_collection_method or control.evidence_collection_method.strip() == "":
        issues.append("missing evidence_collection_method")
    return issues


def generate_coverage_summary_json(report: CoverageReport) -> Dict[str, Any]:
    return {
        "benchmark_id": report.benchmark_id,
        "benchmark_name": report.benchmark_name,
        "benchmark_version": report.benchmark_version,
        "coverage_summary": {
            "total_controls": report.total_controls,
            "mapped_controls": report.mapped_controls,
            "missing_controls": report.missing_controls,
            "failed_to_map": report.failed_to_map_controls,
            "coverage_percent": round(report.coverage_percent, 2),
            "production_readiness": report.production_readiness.value,
            "pdf_source_loaded": report.pdf_source_loaded
        },
        "control_breakdown": {
            "automated": report.automated_controls,
            "manual_review": report.manual_controls,
            "not_applicable": report.not_applicable_controls
        },
        "accuracy_risk_notes": report.accuracy_risk_notes,
        "generated_at": report.generated_at,
        "formula": "coverage = (mapped_controls / total_controls) * 100",
        "production_threshold": f">= {PRODUCTION_THRESHOLD}%"
    }

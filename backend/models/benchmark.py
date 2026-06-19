from pydantic import BaseModel
from typing import Optional, List, Any
from enum import Enum


class ControlStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    ERROR = "ERROR"


class CISLevel(str, Enum):
    LEVEL1 = "Level 1"
    LEVEL2 = "Level 2"


class AutomationType(str, Enum):
    AUTOMATED = "Automated"
    MANUAL = "Manual"
    NOT_APPLICABLE = "Not Applicable"


class BenchmarkStatus(str, Enum):
    PRODUCTION_READY = "PRODUCTION_READY"
    DRAFT_ONLY = "DRAFT_ONLY"
    DOCUMENT_REQUIRED = "DOCUMENT_REQUIRED"


class ControlResult(BaseModel):
    benchmark: str
    benchmark_version: str
    control_id: str
    control_title: str
    cis_level: str
    profile: str
    status: ControlStatus
    expected_value: str
    actual_value: str
    evidence: str
    remediation: str
    timestamp: str
    automated_or_manual: AutomationType = AutomationType.AUTOMATED
    section: Optional[str] = None
    scored: Optional[bool] = True


class ControlMapping(BaseModel):
    benchmark_name: str
    benchmark_version: str
    control_id: str
    control_title: str
    cis_level: CISLevel
    profile: str
    automated_or_manual: AutomationType
    audit_procedure: str
    expected_result: str
    remediation: str
    evidence_collection_method: str
    implementation_status: str
    section: Optional[str] = None
    scored: Optional[bool] = True
    references: Optional[List[str]] = []


class BenchmarkInfo(BaseModel):
    id: str
    name: str
    short_name: str
    category: str
    subcategory: str
    script_type: str
    pdf_required: str
    production_ready: bool
    status: BenchmarkStatus
    pdf_loaded: bool
    coverage_percent: float
    profiles: List[str]


class CoverageReport(BaseModel):
    benchmark_id: str
    benchmark_name: str
    benchmark_version: str
    total_controls: int
    automated_controls: int
    manual_controls: int
    not_applicable_controls: int
    mapped_controls: int
    missing_controls: int
    failed_to_map_controls: int
    coverage_percent: float
    accuracy_risk_notes: List[str]
    production_readiness: BenchmarkStatus
    pdf_source_loaded: bool
    generated_at: str


class ZipGenerationRequest(BaseModel):
    benchmark_id: str
    profile: Optional[str] = None
    include_remediation: bool = True
    include_sample_report: bool = True


class ZipGenerationResponse(BaseModel):
    benchmark_id: str
    benchmark_name: str
    zip_filename: str
    coverage_percent: float
    status: BenchmarkStatus
    controls_count: int
    generated_at: str
    download_url: str

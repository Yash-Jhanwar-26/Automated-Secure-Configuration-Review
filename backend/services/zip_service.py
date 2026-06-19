"""
ZIP Generation Service.

Assembles a downloadable audit package for a given benchmark:
  cis-<benchmark-id>-audit-pack/
    README.md
    coverage-summary.json
    scripts/
      <benchmark>/
        audit_script   (.ps1 / .sh / .py)
        checks_manifest.json
        README.md
    reports/
      sample_report.json
      sample_report.html
"""
import io
import json
import os
import zipfile
from datetime import datetime, timezone
from typing import Optional

from ..models.benchmark import BenchmarkStatus, ZipGenerationResponse
from ..services.benchmark_service import get_benchmark_by_id, get_control_mappings, get_coverage_report
from ..services.coverage_validator import generate_coverage_summary_json

SCRIPTS_DIR = os.path.join(os.path.dirname(__file__), "../../scripts")


def generate_audit_zip(benchmark_id: str, profile: Optional[str] = None) -> tuple[bytes, ZipGenerationResponse]:
    benchmark = get_benchmark_by_id(benchmark_id)
    if not benchmark:
        raise ValueError(f"Benchmark {benchmark_id} not found in registry")

    controls = get_control_mappings(benchmark_id)
    coverage_report = get_coverage_report(benchmark_id)
    coverage_summary = generate_coverage_summary_json(coverage_report)

    zip_buffer = io.BytesIO()
    zip_name = f"cis-{benchmark_id}-audit-pack"

    with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        # README.md
        zf.writestr(f"{zip_name}/README.md", _build_root_readme(benchmark, coverage_report))

        # coverage-summary.json
        zf.writestr(
            f"{zip_name}/coverage-summary.json",
            json.dumps(coverage_summary, indent=2)
        )

        # Script files
        script_path = os.path.join(os.path.dirname(__file__), "../../", benchmark.script_file)
        script_filename = os.path.basename(benchmark.script_file)

        if os.path.exists(script_path):
            with open(script_path, "r") as sf:
                script_content = sf.read()
        else:
            script_content = _build_placeholder_script(benchmark)

        zf.writestr(
            f"{zip_name}/scripts/{benchmark_id}/{script_filename}",
            script_content
        )

        # Checks manifest
        zf.writestr(
            f"{zip_name}/scripts/{benchmark_id}/checks_manifest.json",
            json.dumps(_build_checks_manifest(benchmark, controls), indent=2)
        )

        # Script-level README
        zf.writestr(
            f"{zip_name}/scripts/{benchmark_id}/README.md",
            _build_script_readme(benchmark, coverage_report)
        )

        # Sample report JSON
        sample_json = _build_sample_report_json(benchmark, controls)
        zf.writestr(
            f"{zip_name}/reports/sample_report.json",
            json.dumps(sample_json, indent=2)
        )

        # Sample report HTML
        zf.writestr(
            f"{zip_name}/reports/sample_report.html",
            _build_sample_report_html(benchmark, sample_json, coverage_report)
        )

    zip_bytes = zip_buffer.getvalue()
    response = ZipGenerationResponse(
        benchmark_id=benchmark_id,
        benchmark_name=benchmark.name,
        zip_filename=f"{zip_name}.zip",
        coverage_percent=coverage_report.coverage_percent,
        status=coverage_report.production_readiness,
        controls_count=len(controls),
        generated_at=datetime.now(timezone.utc).isoformat(),
        download_url=f"/api/v1/zip/download/{benchmark_id}"
    )
    return zip_bytes, response


def _build_root_readme(benchmark, coverage_report) -> str:
    status_badge = {
        BenchmarkStatus.PRODUCTION_READY: "✅ PRODUCTION_READY",
        BenchmarkStatus.DRAFT_ONLY: "⚠️  DRAFT_ONLY",
        BenchmarkStatus.DOCUMENT_REQUIRED: "🔴 DOCUMENT_REQUIRED",
    }.get(coverage_report.production_readiness, "❓ UNKNOWN")

    return f"""# CIS Benchmark Audit Pack — {benchmark.name}

## Status: {status_badge}

| Field | Value |
|-------|-------|
| Benchmark | {benchmark.name} |
| Category | {benchmark.category} |
| Script Type | {benchmark.script_type} |
| Coverage | {coverage_report.coverage_percent:.1f}% |
| Controls Mapped | {coverage_report.mapped_controls} / {coverage_report.total_controls} |
| PDF Loaded | {'Yes' if coverage_report.pdf_source_loaded else 'No — required for production'} |
| Generated | {coverage_report.generated_at} |

## ⚠️ Important Notices

{''.join(f"- {note}" + chr(10) for note in coverage_report.accuracy_risk_notes) if coverage_report.accuracy_risk_notes else '- No warnings.'}

## Package Contents

```
{benchmark_id_from_name(benchmark.name)}-audit-pack/
  README.md               ← This file
  coverage-summary.json   ← Coverage validation report
  scripts/
    {benchmark.id}/
      audit_script        ← The audit script to run on target
      checks_manifest.json← Machine-readable control list
      README.md           ← Script usage instructions
  reports/
    sample_report.json    ← Sample audit output (JSON)
    sample_report.html    ← Sample audit output (HTML)
```

## How to Use

1. Copy the script from `scripts/{benchmark.id}/` to your target system.
2. Run the script with appropriate privileges (read-only — no changes are made).
3. Collect the JSON output.
4. Review PASS/FAIL/MANUAL_REVIEW results.
5. Remediate FAIL items using the provided remediation guidance.

## Script Type

**{benchmark.script_type}** — See `scripts/{benchmark.id}/README.md` for execution instructions.

## Legal

This audit pack is generated from CIS Benchmark controls.
CIS Benchmarks are the property of the Center for Internet Security (CIS).
Use is subject to CIS Terms of Use: https://www.cisecurity.org/terms-of-use
"""


def benchmark_id_from_name(name: str) -> str:
    return name.lower().replace(" ", "-").replace("/", "-")


def _build_script_readme(benchmark, coverage_report) -> str:
    instructions = {
        "powershell": "```powershell\n# Run as Administrator\nSet-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process\n.\\audit_script.ps1\n```",
        "bash": "```bash\n# Run as root or with sudo\nchmod +x audit_script.sh\nsudo ./audit_script.sh\n```",
        "python": "```bash\n# Requires Python 3.9+\npip install -r requirements.txt\npython audit_script.py\n```",
        "powercli": "```powershell\n# Requires VMware PowerCLI\nInstall-Module VMware.PowerCLI -Scope CurrentUser\nConnect-VIServer -Server <vcenter-host>\n.\\audit_script.ps1\n```",
        "bash_python": "```bash\n# Requires Bash + Python 3.9+\nchmod +x audit_script.sh\nsudo ./audit_script.sh\n```",
    }

    return f"""# {benchmark.name} — Audit Script

## Execution

{instructions.get(benchmark.script_type, '```\nRun the script appropriate to your platform.\n```')}

## Output

The script produces a JSON file: `cis_audit_results_<timestamp>.json`

Each result entry contains:
- `control_id` — CIS control identifier
- `control_title` — Human-readable name
- `status` — PASS / FAIL / MANUAL_REVIEW / NOT_APPLICABLE / ERROR
- `expected_value` — What CIS requires
- `actual_value` — What was found on the system
- `evidence` — Raw evidence captured
- `remediation` — How to fix FAIL findings

## Coverage

- Total controls: {coverage_report.total_controls}
- Automated: {coverage_report.automated_controls}
- Manual review: {coverage_report.manual_controls}
- Coverage: {coverage_report.coverage_percent:.1f}%
- Status: {coverage_report.production_readiness.value}

## Prerequisites

{'- Windows target with PowerShell 5.1+' if 'windows' in benchmark.id or benchmark.script_type in ['powershell','powercli'] else ''}
{'- Administrator privileges on target system' if benchmark.script_type == 'powershell' else ''}
{'- Linux/macOS target with Bash' if benchmark.script_type in ['bash','bash_python'] else ''}
{'- Python 3.9+ on target or controller system' if 'python' in benchmark.script_type else ''}
{'- Read-only database credentials' if benchmark.category == 'databases' else ''}
{'- SSH access (read-only) to target device' if benchmark.category == 'network_devices' else ''}
{'- API token with read-only scope' if benchmark.category in ['platforms'] else ''}
"""


def _build_checks_manifest(benchmark, controls) -> dict:
    return {
        "benchmark_id": benchmark.id,
        "benchmark_name": benchmark.name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_controls": len(controls),
        "controls": [
            {
                "control_id": c.control_id,
                "control_title": c.control_title,
                "cis_level": c.cis_level.value,
                "profile": c.profile,
                "automated_or_manual": c.automated_or_manual.value,
                "scored": c.scored,
                "section": c.section,
                "audit_procedure_summary": c.audit_procedure[:200] + "..." if len(c.audit_procedure) > 200 else c.audit_procedure,
                "expected_result": c.expected_result,
            }
            for c in controls
        ]
    }


def _build_sample_report_json(benchmark, controls) -> dict:
    ts = datetime.now(timezone.utc).isoformat()
    results = []
    for c in controls:
        results.append({
            "benchmark": benchmark.name,
            "benchmark_version": "Loaded from official CIS PDF",
            "control_id": c.control_id,
            "control_title": c.control_title,
            "cis_level": c.cis_level.value,
            "profile": c.profile,
            "status": "MANUAL_REVIEW" if c.automated_or_manual.value == "Manual" else "PASS",
            "expected_value": c.expected_result,
            "actual_value": "[SAMPLE — run actual script against target]",
            "evidence": "[SAMPLE — evidence collected by script at runtime]",
            "remediation": c.remediation,
            "timestamp": ts
        })
    return {
        "report_type": "CIS Benchmark Audit Report",
        "benchmark": benchmark.name,
        "generated_at": ts,
        "note": "This is a SAMPLE report. Run the actual audit script against a real target to get real results.",
        "summary": {
            "total": len(results),
            "pass": sum(1 for r in results if r["status"] == "PASS"),
            "fail": 0,
            "manual_review": sum(1 for r in results if r["status"] == "MANUAL_REVIEW"),
            "not_applicable": 0,
            "error": 0
        },
        "results": results
    }


def _build_sample_report_html(benchmark, report_json, coverage_report) -> str:
    rows = ""
    for r in report_json["results"][:20]:  # first 20 for preview
        status_color = {
            "PASS": "#22c55e",
            "FAIL": "#ef4444",
            "MANUAL_REVIEW": "#f59e0b",
            "NOT_APPLICABLE": "#6b7280",
            "ERROR": "#dc2626"
        }.get(r["status"], "#6b7280")

        rows += f"""
        <tr>
          <td style="padding:8px;border:1px solid #e2e8f0;font-family:monospace;font-size:13px">{r['control_id']}</td>
          <td style="padding:8px;border:1px solid #e2e8f0;font-size:13px">{r['control_title']}</td>
          <td style="padding:8px;border:1px solid #e2e8f0;font-size:12px">{r['cis_level']}</td>
          <td style="padding:8px;border:1px solid #e2e8f0">
            <span style="background:{status_color};color:white;padding:2px 8px;border-radius:4px;font-size:12px;font-weight:600">
              {r['status']}
            </span>
          </td>
          <td style="padding:8px;border:1px solid #e2e8f0;font-size:12px;max-width:300px">{r['expected_value'][:100]}...</td>
        </tr>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>CIS Audit Report — {benchmark.name}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; margin:0; background:#f8fafc; color:#1e293b }}
    .header {{ background:linear-gradient(135deg,#1e293b,#334155); color:white; padding:32px 40px }}
    .header h1 {{ margin:0 0 8px; font-size:24px }}
    .header p {{ margin:0; opacity:0.7; font-size:14px }}
    .badge {{ display:inline-block; padding:4px 12px; border-radius:6px; font-size:13px; font-weight:600; margin-top:12px }}
    .badge.draft {{ background:#f59e0b; color:#1e293b }}
    .badge.ready {{ background:#22c55e; color:white }}
    .badge.required {{ background:#ef4444; color:white }}
    .container {{ max-width:1200px; margin:32px auto; padding:0 24px }}
    .summary-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:16px; margin-bottom:32px }}
    .summary-card {{ background:white; border-radius:12px; padding:20px; border:1px solid #e2e8f0; text-align:center }}
    .summary-card .value {{ font-size:32px; font-weight:700; color:#1e293b }}
    .summary-card .label {{ font-size:13px; color:#64748b; margin-top:4px }}
    table {{ width:100%; border-collapse:collapse; background:white; border-radius:12px; overflow:hidden; box-shadow:0 1px 3px rgba(0,0,0,0.1) }}
    th {{ background:#f1f5f9; padding:12px 8px; text-align:left; font-size:13px; font-weight:600; color:#374151; border-bottom:2px solid #e2e8f0 }}
    tr:hover td {{ background:#f8fafc }}
    .note {{ background:#fef3c7; border:1px solid #fbbf24; border-radius:8px; padding:16px; margin-bottom:24px; font-size:14px }}
  </style>
</head>
<body>
  <div class="header">
    <h1>CIS Benchmark Audit Report</h1>
    <p>{benchmark.name}</p>
    <span class="badge {'ready' if coverage_report.production_readiness.value == 'PRODUCTION_READY' else 'draft' if coverage_report.production_readiness.value == 'DRAFT_ONLY' else 'required'}">
      {coverage_report.production_readiness.value}
    </span>
  </div>
  <div class="container">
    <div class="note">
      ⚠️ <strong>Sample Report:</strong> This is a demonstration report.
      Run the actual audit script against a real target system to generate production results.
    </div>
    <div class="summary-grid">
      <div class="summary-card"><div class="value">{report_json['summary']['total']}</div><div class="label">Total Controls</div></div>
      <div class="summary-card"><div class="value" style="color:#22c55e">{report_json['summary']['pass']}</div><div class="label">PASS</div></div>
      <div class="summary-card"><div class="value" style="color:#ef4444">{report_json['summary']['fail']}</div><div class="label">FAIL</div></div>
      <div class="summary-card"><div class="value" style="color:#f59e0b">{report_json['summary']['manual_review']}</div><div class="label">Manual Review</div></div>
      <div class="summary-card"><div class="value">{coverage_report.coverage_percent:.0f}%</div><div class="label">Coverage</div></div>
    </div>
    <h2 style="font-size:18px;margin-bottom:16px">Control Results (preview — first 20)</h2>
    <table>
      <thead>
        <tr>
          <th>Control ID</th><th>Title</th><th>Level</th><th>Status</th><th>Expected Value</th>
        </tr>
      </thead>
      <tbody>{rows}</tbody>
    </table>
    <p style="color:#94a3b8;font-size:12px;margin-top:24px;text-align:center">
      Generated {report_json['generated_at']} · CIS Benchmarks © Center for Internet Security
    </p>
  </div>
</body>
</html>"""


def _build_placeholder_script(benchmark) -> str:
    warning = f"""# =============================================================================
# CIS BENCHMARK AUDIT SCRIPT — {benchmark.name}
# =============================================================================
# STATUS: DOCUMENT_REQUIRED
#
# This script cannot execute real audit checks until the official CIS PDF has
# been loaded into the system.
#
# Required PDF: {benchmark.pdf_required}
#
# To load the PDF:
#   1. Download it from https://downloads.cisecurity.org/#/
#   2. Place it in the pdf_ingestion/ directory
#   3. Run: python pdf_ingestion/ingest_pdf.py --benchmark {benchmark.id} --pdf <file>
#   4. Regenerate the ZIP
#
# =============================================================================
"""
    if benchmark.script_type == "powershell" or benchmark.script_type == "powercli":
        return warning + f"""
<#
.SYNOPSIS
    CIS Benchmark Audit Script — {benchmark.name}
.DESCRIPTION
    Reads system configuration and reports PASS/FAIL per CIS control.
    READ-ONLY. Makes no changes to the system.
.NOTES
    Requires: Official CIS PDF loaded via pdf_ingestion pipeline
    Status: DOCUMENT_REQUIRED — placeholder only
#>

$ErrorActionPreference = "Continue"
$timestamp = (Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")
$benchmarkName = "{benchmark.name}"
$results = @()

Write-Host "[$benchmarkName] DOCUMENT_REQUIRED - Load official CIS PDF first" -ForegroundColor Yellow
Write-Host "Required: {benchmark.pdf_required}" -ForegroundColor Red

$output = @{{
    report_type  = "CIS Benchmark Audit Report"
    benchmark    = $benchmarkName
    status       = "DOCUMENT_REQUIRED"
    generated_at = $timestamp
    message      = "Official CIS PDF has not been loaded. No audit controls are available."
    required_pdf = "{benchmark.pdf_required}"
    results      = $results
}}

$json = $output | ConvertTo-Json -Depth 10
$outFile = "cis_audit_results_$($timestamp -replace ':','-').json"
$json | Out-File -FilePath $outFile -Encoding UTF8
Write-Host "Output written to: $outFile"
"""
    elif "python" in benchmark.script_type:
        return warning + f"""
#!/usr/bin/env python3
\"\"\"CIS Benchmark Audit Script — {benchmark.name}\"\"\"

import json
from datetime import datetime, timezone

BENCHMARK_NAME = "{benchmark.name}"
REQUIRED_PDF = "{benchmark.pdf_required}"

def main():
    print(f"[{{BENCHMARK_NAME}}] DOCUMENT_REQUIRED — Load official CIS PDF first")
    print(f"Required: {{REQUIRED_PDF}}")

    output = {{
        "report_type": "CIS Benchmark Audit Report",
        "benchmark": BENCHMARK_NAME,
        "status": "DOCUMENT_REQUIRED",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "message": "Official CIS PDF has not been loaded. No audit controls are available.",
        "required_pdf": REQUIRED_PDF,
        "results": []
    }}

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = f"cis_audit_results_{{ts}}.json"
    with open(filename, "w") as f:
        json.dump(output, f, indent=2)
    print(f"Output written to: {{filename}}")

if __name__ == "__main__":
    main()
"""
    else:
        return warning + f"""#!/usr/bin/env bash
# CIS Benchmark Audit Script — {benchmark.name}
# STATUS: DOCUMENT_REQUIRED

BENCHMARK="{benchmark.name}"
REQUIRED_PDF="{benchmark.pdf_required}"
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

echo "[$BENCHMARK] DOCUMENT_REQUIRED — Load official CIS PDF first"
echo "Required: $REQUIRED_PDF"

OUTPUT_FILE="cis_audit_results_$(date -u +%Y%m%dT%H%M%SZ).json"
cat > "$OUTPUT_FILE" <<EOF
{{
  "report_type": "CIS Benchmark Audit Report",
  "benchmark": "$BENCHMARK",
  "status": "DOCUMENT_REQUIRED",
  "generated_at": "$TIMESTAMP",
  "message": "Official CIS PDF has not been loaded. No audit controls are available.",
  "required_pdf": "$REQUIRED_PDF",
  "results": []
}}
EOF

echo "Output written to: $OUTPUT_FILE"
"""

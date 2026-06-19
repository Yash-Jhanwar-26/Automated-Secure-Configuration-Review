# Automated Secure Configuration Review

> **40 production-ready audit scripts** that verify CIS Benchmark compliance across every major platform — Linux, Windows, databases, containers, web servers, browsers, network devices, and more. Each script outputs a structured JSON report ready for SIEM ingestion, dashboard rendering, or automated remediation pipelines.

[![Scripts](https://img.shields.io/badge/Audit%20Scripts-40-blue?style=flat-square)](scripts/)
[![Checks](https://img.shields.io/badge/Total%20Checks-6%2C296-green?style=flat-square)](scripts/INDEX.json)
[![Platforms](https://img.shields.io/badge/Platforms-11%20Categories-orange?style=flat-square)](scripts/)
[![License](https://img.shields.io/badge/License-MIT-purple?style=flat-square)](LICENSE)
[![CIS Benchmarks](https://img.shields.io/badge/Standard-CIS%20Benchmarks-red?style=flat-square)](https://www.cisecurity.org/cis-benchmarks)

---

## What Is This?

The **Automated Secure Configuration Review (SCR)** toolkit is a comprehensive collection of security audit scripts derived directly from official [CIS Benchmark](https://www.cisecurity.org/cis-benchmarks) PDFs. It automates the manual work of hardening verification — replacing lengthy spreadsheet checklists with executable scripts that produce machine-readable compliance reports in seconds.

Whether you're a security engineer running quarterly audits, a DevSecOps team enforcing baseline standards in CI/CD, or a compliance analyst preparing for SOC 2 / ISO 27001 / NIST assessments, this toolkit accelerates the entire workflow.

### Key Highlights

- **6,296 individual security checks** across 40 benchmarks
- **Zero external dependencies** — scripts use only native OS commands
- **Structured JSON output** on every run — ingest into Splunk, Elastic, or any SIEM
- **Three-state results**: `PASS`, `FAIL`, `MANUAL` — no ambiguous output
- **Remediation guidance** embedded in every failed check
- **Covers CIS Levels 1 and 2** for all supported platforms

---

## Supported Platforms

### 🐧 Linux (8 benchmarks · 4,077 checks)

| Platform | CIS Version | Checks | Script |
|---|---|---|---|
| Ubuntu Linux 22.04 LTS | v3.0.0 | 519 | [`linux/ubuntu_22_04_cis_audit.sh`](scripts/linux/ubuntu_22_04_cis_audit.sh) |
| Debian Linux 12 | v2.0.0 | 556 | [`linux/debian_12_cis_audit.sh`](scripts/linux/debian_12_cis_audit.sh) |
| Debian Linux 11 | v2.0.0 | 519 | [`linux/debian_11_cis_audit.sh`](scripts/linux/debian_11_cis_audit.sh) |
| Red Hat Enterprise Linux 9 | v2.0.0 | 512 | [`linux/rhel_9_cis_audit.sh`](scripts/linux/rhel_9_cis_audit.sh) |
| Amazon Linux 2023 | v1.0.0 | 408 | [`linux/amazon_linux_2023_cis_audit.sh`](scripts/linux/amazon_linux_2023_cis_audit.sh) |
| Oracle Linux 8 | v4.0.0 | 555 | [`linux/oracle_linux_8_cis_audit.sh`](scripts/linux/oracle_linux_8_cis_audit.sh) |
| Oracle Linux 9 | v2.0.0 | 512 | [`linux/oracle_linux_9_cis_audit.sh`](scripts/linux/oracle_linux_9_cis_audit.sh) |
| SUSE Linux Enterprise 15 | v2.0.1 | 496 | [`linux/suse_linux_15_cis_audit.sh`](scripts/linux/suse_linux_15_cis_audit.sh) |

### 🪟 Windows (4 benchmarks · 480 checks)

| Platform | CIS Version | Checks | Script |
|---|---|---|---|
| Windows 10 Enterprise | v4.0.0 | 100 | [`windows/windows_10_enterprise_cis_audit.ps1`](scripts/windows/windows_10_enterprise_cis_audit.ps1) |
| Windows 11 Enterprise | v5.0.1 | 192 | [`windows/windows_11_enterprise_cis_audit.ps1`](scripts/windows/windows_11_enterprise_cis_audit.ps1) |
| Windows Server 2019 | v3.0.0 | 76 | [`windows/windows_server_2019_cis_audit.ps1`](scripts/windows/windows_server_2019_cis_audit.ps1) |
| Windows Server 2022 | v2.0.0 | 112 | [`windows/windows_server_2022_cis_audit.ps1`](scripts/windows/windows_server_2022_cis_audit.ps1) |

### 🗄️ Databases (7 benchmarks · 372 checks)

| Platform | CIS Version | Checks | Script |
|---|---|---|---|
| Microsoft SQL Server 2019 | v1.5.2 | 32 | [`databases/sql_server_2019_cis_audit.sql`](scripts/databases/sql_server_2019_cis_audit.sql) |
| Microsoft SQL Server 2022 | v1.3.0 | 35 | [`databases/sql_server_2022_cis_audit.sql`](scripts/databases/sql_server_2022_cis_audit.sql) |
| Microsoft SQL Server 2025 | v1.0.0 | 35 | [`databases/sql_server_2025_cis_audit.sql`](scripts/databases/sql_server_2025_cis_audit.sql) |
| Oracle MySQL Enterprise 8.0 | v1.5.0 | 92 | [`databases/mysql_8_cis_audit.sh`](scripts/databases/mysql_8_cis_audit.sh) |
| Oracle Database 19c | v2.0.0 | 52 | [`databases/oracle_db_19c_cis_audit.sh`](scripts/databases/oracle_db_19c_cis_audit.sh) |
| PostgreSQL 16 | v1.1.0 | 102 | [`databases/postgresql_16_cis_audit.sh`](scripts/databases/postgresql_16_cis_audit.sh) |
| MongoDB 6 | v1.1.0 | 24 | [`databases/mongodb_6_cis_audit.sh`](scripts/databases/mongodb_6_cis_audit.sh) |

### 🌐 Web Servers (4 benchmarks · 309 checks)

| Platform | CIS Version | Checks | Script |
|---|---|---|---|
| Apache HTTP Server 2.4 | v2.3.0 | 124 | [`webservers/apache_http_2_4_cis_audit.sh`](scripts/webservers/apache_http_2_4_cis_audit.sh) |
| Apache Tomcat 9 | v1.2.0 | 13 | [`webservers/apache_tomcat_9_cis_audit.sh`](scripts/webservers/apache_tomcat_9_cis_audit.sh) |
| NGINX | v3.0.0 | 54 | [`webservers/nginx_cis_audit.sh`](scripts/webservers/nginx_cis_audit.sh) |
| Microsoft IIS 10 | v1.2.1 | 118 | [`webservers/iis_10_cis_audit.ps1`](scripts/webservers/iis_10_cis_audit.ps1) |

### 📦 Containers & Virtualization (3 benchmarks · 288 checks)

| Platform | CIS Version | Checks | Script |
|---|---|---|---|
| Docker | v1.8.0 | 107 | [`containers/docker_cis_audit.sh`](scripts/containers/docker_cis_audit.sh) |
| Kubernetes | v2.0.1 | 54 | [`containers/kubernetes_cis_audit.sh`](scripts/containers/kubernetes_cis_audit.sh) |
| VMware ESXi 8.0 | v1.3.0 | 127 | [`vmware/vmware_esxi_8_cis_audit.sh`](scripts/vmware/vmware_esxi_8_cis_audit.sh) |

### 🌍 Browsers (5 benchmarks · 293 checks)

| Platform | CIS Version | Checks | Script |
|---|---|---|---|
| Google Chrome | v3.0.0 | 39 | [`browsers/google_chrome_cis_audit.ps1`](scripts/browsers/google_chrome_cis_audit.ps1) |
| Microsoft Edge | v4.0.0 | 37 | [`browsers/microsoft_edge_cis_audit.ps1`](scripts/browsers/microsoft_edge_cis_audit.ps1) |
| Mozilla Firefox ESR (GPO) | v1.0.0 | 62 | [`browsers/firefox_esr_gpo_cis_audit.ps1`](scripts/browsers/firefox_esr_gpo_cis_audit.ps1) |
| Mozilla Firefox 102 ESR | v1.0.0 | 103 | [`browsers/firefox_102_esr_cis_audit.ps1`](scripts/browsers/firefox_102_esr_cis_audit.ps1) |
| Mozilla Firefox 38 ESR | v1.0.0 | 52 | [`browsers/firefox_38_esr_cis_audit.ps1`](scripts/browsers/firefox_38_esr_cis_audit.ps1) |

### 🏢 Microsoft Office & Productivity (4 benchmarks · 114 checks)

| Platform | CIS Version | Checks | Script |
|---|---|---|---|
| Microsoft Office 2016 | v1.1.0 | 16 | [`platforms/ms_office_2016_cis_audit.ps1`](scripts/platforms/ms_office_2016_cis_audit.ps1) |
| Microsoft Office Enterprise | v1.2.0 | 69 | [`platforms/ms_office_enterprise_cis_audit.ps1`](scripts/platforms/ms_office_enterprise_cis_audit.ps1) |
| Microsoft Office Outlook 2016 | v1.1.0 | 21 | [`platforms/ms_outlook_2016_cis_audit.ps1`](scripts/platforms/ms_outlook_2016_cis_audit.ps1) |
| Microsoft Office Word 2016 | v1.1.0 | 8 | [`platforms/ms_word_2016_cis_audit.ps1`](scripts/platforms/ms_word_2016_cis_audit.ps1) |

### 🔌 Network Devices (2 benchmarks · 77 checks)

| Platform | CIS Version | Checks | Script |
|---|---|---|---|
| Cisco IOS XE 17.x | v2.2.1 | 44 | [`network/cisco_ios_xe_17_cis_audit.sh`](scripts/network/cisco_ios_xe_17_cis_audit.sh) |
| Palo Alto Firewall 10 | v1.3.0 | 33 | [`network/palo_alto_fw10_cis_audit.sh`](scripts/network/palo_alto_fw10_cis_audit.sh) |

### 🍎 macOS & Mobile (3 benchmarks · 286 checks)

| Platform | CIS Version | Checks | Script |
|---|---|---|---|
| Apple macOS 14.0 Sonoma | v3.1.0 | 118 | [`macos/macos_14_sonoma_cis_audit.sh`](scripts/macos/macos_14_sonoma_cis_audit.sh) |
| Apple iPadOS 26 | v1.0.0 | 86 | [`mobile/ipad_os_26_cis_audit.sh`](scripts/mobile/ipad_os_26_cis_audit.sh) |
| Google Android | v1.6.0 | 82 | [`mobile/android_cis_audit.sh`](scripts/mobile/android_cis_audit.sh) |

---

## Quick Start

### Linux / macOS (Bash scripts)

```bash
# Clone the repository
git clone https://github.com/Yash-Jhanwar-26/Automated-Secure-Configuration-Review.git
cd Automated-Secure-Configuration-Review/scripts

# Run an audit (requires root)
sudo bash linux/ubuntu_22_04_cis_audit.sh > report.json

# Pretty-print the result
cat report.json | python3 -m json.tool
```

### Windows (PowerShell scripts)

```powershell
# Open PowerShell as Administrator
Set-ExecutionPolicy RemoteSigned -Scope CurrentUser

# Run an audit
.\scripts\windows\windows_11_enterprise_cis_audit.ps1 | Out-File report.json

# View summary
Get-Content report.json | ConvertFrom-Json | Select-Object -ExpandProperty summary
```

### SQL Server (T-SQL scripts)

```sql
-- Run in SSMS or sqlcmd connected to the target instance
:r scripts\databases\sql_server_2022_cis_audit.sql
```

---

## JSON Output Format

Every script produces a single JSON object to stdout — consistent across all platforms:

```json
{
  "benchmark": "CIS Ubuntu Linux 22.04 LTS Benchmark",
  "version": "v3.0.0",
  "date": "2026-06-19T14:32:00Z",
  "hostname": "prod-web-01",
  "summary": {
    "total": 519,
    "pass": 412,
    "fail": 87,
    "manual": 20,
    "score_pct": 82.6
  },
  "results": [
    {
      "id": "1.1.1.1",
      "title": "Ensure cramfs kernel module is not available",
      "level": 1,
      "assessment": "Automated",
      "status": "PASS",
      "actual": "",
      "remediation": ""
    },
    {
      "id": "1.1.1.2",
      "title": "Ensure freevxfs kernel module is not available",
      "level": 1,
      "assessment": "Automated",
      "status": "FAIL",
      "actual": "freevxfs 16384 0",
      "remediation": "Run: modprobe -r freevxfs && echo 'install freevxfs /bin/false' >> /etc/modprobe.d/cis.conf"
    }
  ]
}
```

### Result Status Values

| Status | Meaning |
|---|---|
| `PASS` | Control is correctly configured — no action required |
| `FAIL` | Control is misconfigured — remediation guidance is included |
| `MANUAL` | Control requires human judgement or physical inspection |

---

## Repository Structure

```
.
├── scripts/
│   ├── INDEX.json              ← Machine-readable index of all 40 scripts
│   ├── linux/                  ← 8 Bash scripts for Linux distributions
│   ├── windows/                ← 4 PowerShell scripts for Windows platforms
│   ├── databases/              ← 7 scripts (Bash + T-SQL) for RDBMS & NoSQL
│   ├── webservers/             ← 4 scripts for Apache, NGINX, IIS, Tomcat
│   ├── containers/             ← 2 Bash scripts for Docker and Kubernetes
│   ├── vmware/                 ← 1 Bash script for VMware ESXi
│   ├── browsers/               ← 5 PowerShell scripts for browser hardening
│   ├── platforms/              ← 4 PowerShell scripts for Microsoft Office
│   ├── network/                ← 2 Bash scripts for Cisco & Palo Alto
│   ├── macos/                  ← 1 Bash script for macOS Sonoma
│   └── mobile/                 ← 2 Bash/MDM scripts for iOS & Android
├── backend/                    ← FastAPI service for serving scripts via REST API
│   ├── main.py
│   ├── routers/
│   ├── services/
│   └── requirements.txt
├── benchmark_registry/
│   └── registry.json           ← Canonical benchmark metadata registry
└── pdf_ingestion/
    └── ingest_pdf.py           ← PDF-to-script parser (used to generate scripts)
```

---

## Script Index

The [`scripts/INDEX.json`](scripts/INDEX.json) file provides a machine-readable inventory of every script:

```json
{
  "version": "1.0.0",
  "total_scripts": 40,
  "benchmarks": [
    {
      "id": "linux-ubuntu-2204",
      "name": "CIS Ubuntu Linux 22.04 LTS Benchmark",
      "version": "v3.0.0",
      "category": "linux",
      "file": "linux/ubuntu_22_04_cis_audit.sh",
      "script_type": "bash",
      "run_as": "root",
      "checks": 519,
      "platform": "Ubuntu Linux 22.04 LTS"
    }
  ]
}
```

Use the index to programmatically discover and invoke the correct script for any target system.

---

## Backend API

A FastAPI backend is included to expose the scripts via a REST API — ideal for integration with security dashboards, ITSM platforms, or custom compliance portals.

```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload
```

Endpoints:

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/benchmarks` | List all available benchmarks |
| `GET` | `/api/benchmarks/{id}` | Get metadata for a specific benchmark |
| `GET` | `/api/benchmarks/{id}/download` | Download the audit script |
| `POST` | `/api/zip` | Generate a zip archive of selected scripts |

---

## Use Cases

### SOC 2 & ISO 27001 Compliance
Run hardening audits against every system in scope and export JSON reports for your auditor. The structured output maps directly to CIS Controls, which underpin most major compliance frameworks.

### DevSecOps / CI/CD Integration
Bake security baselines into your deployment pipeline. Run the appropriate audit script as a post-deploy check and fail the pipeline if the score drops below your threshold.

### Vulnerability Management
Use FAIL results as an input feed to your ticketing system. Each failed check includes CIS-derived remediation steps — no manual lookup required.

### Baseline Drift Detection
Run scripts on a schedule and compare JSON output over time. A rising FAIL count signals configuration drift before it becomes a vulnerability.

---

## Requirements

### Bash scripts (Linux, macOS, containers, network, mobile)
- Bash 4.0+
- `root` or equivalent privileges
- Standard coreutils (`grep`, `awk`, `find`, `stat`)

### PowerShell scripts (Windows, browsers, Office)
- PowerShell 5.1+ (Windows) or PowerShell 7+ (cross-platform)
- `Administrator` privileges
- `Get-ItemProperty`, `Get-Service`, registry access

### T-SQL scripts (SQL Server)
- SQL Server 2019 / 2022 / 2025
- `sysadmin` role or `VIEW SERVER STATE` + `VIEW ANY DEFINITION` permissions
- SSMS 19+ or `sqlcmd`

### Network scripts (Cisco, Palo Alto)
- **Cisco IOS XE**: running-config file or set `CISCO_HOST` env var
- **Palo Alto**: set `PA_HOST` and `PA_KEY` env vars (API key)

---

## Compliance Frameworks Covered

Scripts in this repository support evidence collection for the following frameworks:

| Framework | Relevant Categories |
|---|---|
| **CIS Controls v8** | All categories |
| **NIST SP 800-53** | Linux, Windows, Databases, Network |
| **SOC 2 Type II** | Linux, Windows, Databases, Containers |
| **ISO/IEC 27001:2022** | All categories |
| **PCI DSS v4.0** | Linux, Windows, Databases, Network |
| **HIPAA** | Linux, Windows, Databases |
| **FedRAMP** | Linux, Windows, Containers, Network |

---

## Contributing

Contributions are welcome. To add a new benchmark or update an existing one:

1. Fork this repository
2. Place the new script in the appropriate category folder under `scripts/`
3. Add an entry to `scripts/INDEX.json`
4. Ensure the script follows the standard JSON output format
5. Open a pull request with a description of the benchmark and version

---

## Disclaimer

These scripts are audit tools — they **read** system configuration and **never modify** it. However, always review any script before running it in production. Certain checks may produce high I/O or brief spikes in system calls on resource-constrained systems.

Scripts are derived from publicly available CIS Benchmark documentation. CIS Benchmarks are trademarks of the Center for Internet Security, Inc. This project is not affiliated with or endorsed by CIS.

---

## License

MIT License — see [LICENSE](LICENSE) for details. Free to use, modify, and distribute for commercial and non-commercial purposes.

---

*Built to make security compliance fast, scriptable, and auditable.*

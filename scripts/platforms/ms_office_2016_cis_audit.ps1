#Requires -Version 5.0
# ============================================================
# CIS Microsoft Office 2016 Benchmark
# Version: v1.1.0
# Secure Configuration Review (SCR) Audit Script
# All 16 test cases extracted from official CIS Benchmark PDF
# ============================================================

$Benchmark = "CIS Microsoft Office 2016 Benchmark"
$Version = "v1.1.0"
$RegBase = "HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0"
$Results = [System.Collections.Generic.List[hashtable]]::new()
$Pass = 0; $Fail = 0; $Manual = 0; $Total = 0

function Get-RegVal {
    param([string]$Path, [string]$Name)
    try { return (Get-ItemProperty -Path $Path -Name $Name -EA Stop).$Name }
    catch { return $null }
}

function Run-Check {
    param([string]$Id, [string]$Title, [int]$Level, [scriptblock]$Cmd, [string]$Expected, [string]$Remediation)
    $script:Total++
    try { $Actual = (& $Cmd 2>$null) | Out-String } catch { $Actual = "ERROR: $($_.Exception.Message)" }
    if ($Expected -eq "") {
        $Status = if ([string]::IsNullOrWhiteSpace($Actual)) { $script:Pass++; "PASS" } else { $script:Fail++; "FAIL" }
    } else {
        $Status = if ($Actual -match $Expected) { $script:Pass++; "PASS" } else { $script:Fail++; "FAIL" }
    }
    $script:Results.Add(@{id=$Id; title=$Title; level=$Level; assessment="Automated"; status=$Status; actual=$Actual.Trim(); remediation=$Remediation})
}

function Run-Manual {
    param([string]$Id, [string]$Title, [int]$Level, [string]$Guidance)
    $script:Total++; $script:Manual++
    $script:Results.Add(@{id=$Id; title=$Title; level=$Level; assessment="Manual"; status="MANUAL"; guidance=$Guidance})
}

# ============================================================
# HARDCODED AUDIT CHECKS
# ============================================================

# === Section 2.24 ===
Run-Check -Id '2.24.1.1' -Title 'Ensure ''Disable Opt-in Wizard on First Run'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0'' -Name ''DisableOpt-inWizardonFirstRun'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisableOpt-inWizardonFirstRun'' } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 2.29 ===
Run-Check -Id '2.29.1' -Title 'Ensure ''Suppress External Signature Service'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0'' -Name ''SuppressExternalSignatureService'' -EA SilentlyContinue | Select-Object -ExpandProperty ''SuppressExternalSignatureService'' } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 2.35 ===
Run-Check -Id '2.35.1.1' -Title 'Ensure ''Allow PNG As an Output Format'' is set to Disabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0'' -Name ''AllowPNGAsanOutputFormat'' -EA SilentlyContinue | Select-Object -ExpandProperty ''AllowPNGAsanOutputFormat'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 1.3 ===
Run-Check -Id '1.3.1' -Title 'Ensure ''Enable Automatic Updates'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\software\policies\microsoft\office\16.0\common\officeupdate'' -Name ''enableautomaticupdate'' -EA SilentlyContinue | Select-Object -ExpandProperty ''enableautomaticupdate'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. Computer Configuration\Administrative Templates\Microsoft Office 2016 (Machine)\Updates\Enable Automatic Updates'

# === Section 2.24 ===
Run-Check -Id '2.24.1.4' -Title 'Ensure ''Send Office Feedback'' is set to Disabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0'' -Name ''SendOfficeFeedback'' -EA SilentlyContinue | Select-Object -ExpandProperty ''SendOfficeFeedback'' } \
    -Expected 'Disabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Disabled. User Configuration\Administrative Templates\Microsoft Office 2016\Privacy\Trust Center\Send Office Feedback'
Run-Check -Id '2.24.1.5' -Title 'Ensure ''Send personal information'' is set to Disabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0'' -Name ''Sendpersonalinformation'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Sendpersonalinformation'' } \
    -Expected 'Disabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Disabled. User Configuration\Administrative Templates\Microsoft Office 2016\Privacy\Trust Center\Send personal information'

# === Section 2.25 ===
Run-Check -Id '2.25.4' -Title 'Ensure ''Suppress Hyperlink Warnings'' is set to Disabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0'' -Name ''SuppressHyperlinkWarnings'' -EA SilentlyContinue | Select-Object -ExpandProperty ''SuppressHyperlinkWarnings'' } \
    -Expected 'Disabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Disabled. User Configuration\Administrative Templates\Microsoft Office 2016\Security Settings\Suppress Hyperlink Warnings  84 | P a g e'
Run-Check -Id '2.25.7' -Title 'Ensure ''Load Controls in Forms3'' is set to Disabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0'' -Name ''LoadControlsinForms3'' -EA SilentlyContinue | Select-Object -ExpandProperty ''LoadControlsinForms3'' } \
    -Expected 'Disabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Disabled. User Configuration\Administrative Templates\Microsoft Office 2016\Security Settings\Load Controls in Forms3'
Run-Check -Id '2.25.9' -Title 'Ensure ''Encryption Type for Password Protected Office 972003 files'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0'' -Name ''EncryptionTypeforPasswordProtectedOffice972003files'' -EA SilentlyContinue | Select-Object -ExpandProperty ''EncryptionTypeforPasswordProtectedOffice972003files'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Office 2016\Security Settings\Encryption Type for Password Protected Office 97-2003 files'
Run-Check -Id '2.25.10' -Title 'Ensure ''Disable Password to Open UI'' is set to Disabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0'' -Name ''DisablePasswordtoOpenUI'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisablePasswordtoOpenUI'' } \
    -Expected 'Disabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Disabled. User Configuration\Administrative Templates\Microsoft Office 2016\Security Settings\Disable Password to Open UI'
Run-Check -Id '2.25.13' -Title 'Ensure ''ActiveX Control Initialization'' is set to Disabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0'' -Name ''ActiveXControlInitialization'' -EA SilentlyContinue | Select-Object -ExpandProperty ''ActiveXControlInitialization'' } \
    -Expected 'Disabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Disabled. User Configuration\Administrative Templates\Microsoft Office 2016\Security Settings\ActiveX Control Initialization'

# === Section 2.27 ===
Run-Check -Id '2.27.1.1' -Title 'Ensure ''Disable Internet Fax Feature'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0'' -Name ''DisableInternetFaxFeature'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisableInternetFaxFeature'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Office 2016\Services\Fax\Disable Internet Fax Feature  105 | P a g e'

# === Section 2.29 ===
Run-Check -Id '2.29.1' -Title 'Ensure ''Suppress External Signature Service'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0'' -Name ''SuppressExternalSignatureService'' -EA SilentlyContinue | Select-Object -ExpandProperty ''SuppressExternalSignatureService'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Office 2016\Signing\Suppress External Signature Service  108 | P a g e'
Run-Check -Id '2.29.2' -Title 'Ensure ''Legacy Format Signatures'' is set to Disabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0'' -Name ''LegacyFormatSignatures'' -EA SilentlyContinue | Select-Object -ExpandProperty ''LegacyFormatSignatures'' } \
    -Expected 'Disabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Disabled. User Configuration\Administrative Templates\Microsoft Office 2016\Signing\Legacy Format Signatures'

# === Section 2.35 ===
Run-Check -Id '2.35.1.1' -Title 'Ensure ''Allow PNG As an Output Format'' is set to Disabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0'' -Name ''AllowPNGAsanOutputFormat'' -EA SilentlyContinue | Select-Object -ExpandProperty ''AllowPNGAsanOutputFormat'' } \
    -Expected 'Disabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Disabled. User Configuration\Administrative Templates\Microsoft Office 2016\Tools | Options | General | Web Options...\Browsers\Allow PING As an Output Format'

# === Section 2.36 ===
Run-Check -Id '2.36.1.1' -Title 'Ensure ''Improve Proofing Tools'' is set to Disabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0'' -Name ''ImproveProofingTools'' -EA SilentlyContinue | Select-Object -ExpandProperty ''ImproveProofingTools'' } \
    -Expected 'Disabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Disabled. User Configuration\Administrative Templates\Microsoft Office 2016\Tools | Options | Spelling\Proofing Data Collection\Improve Proofing Tools'

$score = if ($Total -gt 0) { [int]($Pass * 100 / $Total) } else { 0 }
$output = [ordered]@{
    benchmark = $Benchmark; version = $Version
    date = (Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")
    hostname = $env:COMPUTERNAME
    summary = [ordered]@{ total=$Total; pass=$Pass; fail=$Fail; manual=$Manual; score_pct=$score }
    results = $Results
}
$output | ConvertTo-Json -Depth 5

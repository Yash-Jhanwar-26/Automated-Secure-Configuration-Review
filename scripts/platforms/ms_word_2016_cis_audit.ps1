#Requires -Version 5.0
# ============================================================
# CIS Microsoft Office Word 2016 Benchmark
# Version: v1.1.0
# Secure Configuration Review (SCR) Audit Script
# All 8 test cases extracted from official CIS Benchmark PDF
# ============================================================

$Benchmark = "CIS Microsoft Office Word 2016 Benchmark"
$Version = "v1.1.0"
$RegBase = "HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Word"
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

# === Section 1.6 ===
Run-Check -Id '1.6.2' -Title 'Ensure ''Use Online Translation Dictionaries'' is set to Disabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Word'' -Name ''UseOnlineTranslationDictionaries'' -EA SilentlyContinue | Select-Object -ExpandProperty ''UseOnlineTranslationDictionaries'' } \
    -Expected 'Disabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Disabled.  11 | P a g e   User Configuration\Administrative Templates\Microsoft Word 2016\Miscellaneous\Use Online Translation Dictionaries'

# === Section 1.8 ===
Run-Check -Id '1.8.1.2' -Title 'Ensure ''Custom Markup Warning'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Word'' -Name ''CustomMarkupWarning'' -EA SilentlyContinue | Select-Object -ExpandProperty ''CustomMarkupWarning'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Word 2016\Word Options\Advanced\Custom Markup Warning'
Run-Check -Id '1.8.1.3' -Title 'Ensure ''Update Automatic Links at Open'' is set to Disabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Word'' -Name ''UpdateAutomaticLinksatOpen'' -EA SilentlyContinue | Select-Object -ExpandProperty ''UpdateAutomaticLinksatOpen'' } \
    -Expected 'Disabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Disabled. User Configuration\Administrative Templates\Microsoft Word 2016\Word Options\Advanced\Update Automatic Links at Open'
Run-Check -Id '1.8.3.1' -Title 'Ensure ''Hidden Text'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Word'' -Name ''HiddenText'' -EA SilentlyContinue | Select-Object -ExpandProperty ''HiddenText'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Word 2016\Word Options\Display\Hidden Text  19 | P a g e'
Run-Check -Id '1.8.7.2.3.2' -Title 'Ensure ''Disable All Trusted Locations'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Word'' -Name ''DisableAllTrustedLocations'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisableAllTrustedLocations'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Word 2016\Word Options\Security\Trust Center\Trusted Locations\Disable All Trusted Locations'
Run-Check -Id '1.8.7.2.7' -Title 'Ensure ''Trust Access to Visual Basic Project'' to Disabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Word'' -Name ''TrustAccesstoVisualBasicProject'' -EA SilentlyContinue | Select-Object -ExpandProperty ''TrustAccesstoVisualBasicProject'' } \
    -Expected '0|False' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Word 2016\Word Options\Security\Trust Center\Trust Access to Visual Basic Project'
Run-Check -Id '1.8.7.3' -Title 'Ensure ''Make Hidden Markup Visible'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Word'' -Name ''MakeHiddenMarkupVisible'' -EA SilentlyContinue | Select-Object -ExpandProperty ''MakeHiddenMarkupVisible'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Word 2016\Word Options\Security\Make Hidden Markup Visible'
Run-Check -Id '1.8.7.4' -Title 'Ensure ''Turn Off File Validation'' is set to Disabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Word'' -Name ''TurnOffFileValidation'' -EA SilentlyContinue | Select-Object -ExpandProperty ''TurnOffFileValidation'' } \
    -Expected 'Disabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Disabled. User Configuration\Administrative Templates\Microsoft Word 2016\Word Options\Security\Turn Off File Validation'

$score = if ($Total -gt 0) { [int]($Pass * 100 / $Total) } else { 0 }
$output = [ordered]@{
    benchmark = $Benchmark; version = $Version
    date = (Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")
    hostname = $env:COMPUTERNAME
    summary = [ordered]@{ total=$Total; pass=$Pass; fail=$Fail; manual=$Manual; score_pct=$score }
    results = $Results
}
$output | ConvertTo-Json -Depth 5

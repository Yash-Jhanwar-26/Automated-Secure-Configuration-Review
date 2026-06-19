#Requires -Version 5.0
# ============================================================
# CIS Microsoft Office Outlook 2016 Benchmark
# Version: v1.1.0
# Secure Configuration Review (SCR) Audit Script
# All 21 test cases extracted from official CIS Benchmark PDF
# ============================================================

$Benchmark = "CIS Microsoft Office Outlook 2016 Benchmark"
$Version = "v1.1.0"
$RegBase = "HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook"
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

# === Section 1.9 ===
Run-Check -Id '1.9.8.1.2.3' -Title 'Ensure ''Prevent publishing to Office.com'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''PreventpublishingtoOffice.com'' -EA SilentlyContinue | Select-Object -ExpandProperty ''PreventpublishingtoOffice.com'' } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 1.13 ===
Run-Check -Id '1.13.2.1.3' -Title 'Ensure ''Missing Root Certificates'' is set to Enabled:Warning' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''MissingRootCertificates'' -EA SilentlyContinue | Select-Object -ExpandProperty ''MissingRootCertificates'' } \
    -Expected 'Enabled:Warning' \
    -Remediation ''
Run-Check -Id '1.13.2.5' -Title 'Ensure ''Minimum Encryption Settings:'' is set to Enabled:168' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''MinimumEncryptionSettings:'' -EA SilentlyContinue | Select-Object -ExpandProperty ''MinimumEncryptionSettings:'' } \
    -Expected 'Enabled:168' \
    -Remediation ''

# === Section 1.1 ===
Run-Check -Id '1.1.2.6' -Title 'Ensure ''Enable RPC encryption'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''EnableRPCencryption'' -EA SilentlyContinue | Select-Object -ExpandProperty ''EnableRPCencryption'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Outlook 2016\Account Settings\Exchange\Enable RPC encryption'
Run-Check -Id '1.1.6.3' -Title 'Ensure ''Turn Off RSS Feature'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''TurnOffRSSFeature'' -EA SilentlyContinue | Select-Object -ExpandProperty ''TurnOffRSSFeature'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Outlook 2016\Account Settings\RSS Feeds\Turn Off RSS Feature'

# === Section 1.8 ===
Run-Check -Id '1.8.2.1' -Title 'Ensure ''PST Null Data On Delete'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''PSTNullDataOnDelete'' -EA SilentlyContinue | Select-Object -ExpandProperty ''PSTNullDataOnDelete'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Outlook 2016\Miscellaneous\PST Settings'

# === Section 1.9 ===
Run-Check -Id '1.9.4.2.2' -Title 'Ensure '' Outlook Rich Text Options'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''OutlookRichTextOptions'' -EA SilentlyContinue | Select-Object -ExpandProperty ''OutlookRichTextOptions'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Outlook 2016\Outlook Options\Mail Format\Internet Formatting\Outlook Rich Text Options'
Run-Check -Id '1.9.4.2.3' -Title 'Ensure ''Plain Text Options'' is set to Disabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''PlainTextOptions'' -EA SilentlyContinue | Select-Object -ExpandProperty ''PlainTextOptions'' } \
    -Expected 'Disabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Disabled.  41 | P a g e   User Configuration\Administrative Templates\Microsoft Outlook 2016\Outlook Options\Mail Format\Internet Formatting\Plain text options\: Encode attachments in UUENCODE format'
Run-Check -Id '1.9.8.1.2.1' -Title 'Ensure ''Access to published calendars'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''Accesstopublishedcalendars'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Accesstopublishedcalendars'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Outlook 2016\Outlook Options\Preferences\Calendar Options\Office.com Sharing Service\Access to published calendars'
Run-Check -Id '1.9.8.1.2.5' -Title 'Ensure ''Restrict upload method'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''Restrictuploadmethod'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Restrictuploadmethod'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled.  65 | P a g e   User Configuration\Administrative Templates\Microsoft Outlook 2016\Outlook Options\Preferences\Calendar Options\Office.com Sharing Service\Restrict upload method'
Run-Check -Id '1.9.8.3.3' -Title 'Ensure ''Read e-mail as plain text'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''Reade-mailasplaintext'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Reade-mailasplaintext'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Outlook 2016\Outlook Options\Preferences\E-mail Options\Read e-mail as plain text  68 | P a g e'
Run-Check -Id '1.9.8.3.4' -Title 'Ensure ''Read signed e-mail as plain text'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''Readsignede-mailasplaintext'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Readsignede-mailasplaintext'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Outlook 2016\Outlook Options\Preferences\E-mail Options\Read signed e-mail as plain text  70 | P a g e'
Run-Check -Id '1.9.8.4.2' -Title 'Ensure ''Hide Junk Mail UI'' is set to Disabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''HideJunkMailUI'' -EA SilentlyContinue | Select-Object -ExpandProperty ''HideJunkMailUI'' } \
    -Expected 'Disabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Disabled. User Configuration\Administrative Templates\Microsoft Outlook 2016\Outlook Options\Preferences\Junk E-mail\Hide Junk Mail UI'
Run-Check -Id '1.9.8.4.4' -Title 'Ensure ''Trust e-mail from contacts'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''Truste-mailfromcontacts'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Truste-mailfromcontacts'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Outlook 2016\Outlook Options\Preferences\Junk E-mail\Trust e-mail from contacts  78 | P a g e'

# === Section 1.10 ===
Run-Manual -Id '1.10.2' -Title 'Ensure ''Turn Off Outlook Social Connector" is set to Enabled' -Level 1 -Guidance 'Navigate to the UI Path articulated in the Remediation section and confirm it is set as prescribed. This group policy setting is backed by the following registry location: HKEY_USERS\<SID>\software\Policies\Microsoft\Office\Outlook\SocialConnector\RunOSC'

# === Section 1.13 ===
Run-Check -Id '1.13.1.2' -Title 'Ensure ''Block Trusted Zones'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''BlockTrustedZones'' -EA SilentlyContinue | Select-Object -ExpandProperty ''BlockTrustedZones'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Outlook 2016\Security\Automatic Picture Download Settings\Block Trusted Zones'
Run-Check -Id '1.13.1.3' -Title 'Ensure ''Display pictures and external content in HTML email'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''DisplaypicturesandexternalcontentinHTMLemail'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisplaypicturesandexternalcontentinHTMLemail'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Outlook 2016\Security\Automatic Picture Download Settings\Display pictures and external content in HTML e-mail'
Run-Check -Id '1.13.2.1.2' -Title 'Ensure ''Missing CRLs'' is set to Enabled:Error' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''MissingCRLs'' -EA SilentlyContinue | Select-Object -ExpandProperty ''MissingCRLs'' } \
    -Expected 'Enabled:Error' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Outlook 2016\Security\Cryptography\Signature Status dialog box\Missing CRLs  Then set the Indicate a missing CRL as a(n): option to Error.'
Run-Check -Id '1.13.3.1.2' -Title 'Ensure ''Display Level 1 attachments'' is set to Disabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''DisplayLevel1attachments'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisplayLevel1attachments'' } \
    -Expected 'Disabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Disabled. User Configuration\Administrative Templates\Microsoft Outlook 2016\Security\Security Form Settings\Attachment Security\Display Level 1 attachments  125 | P a g e'
Run-Check -Id '1.13.3.4' -Title 'Ensure ''Outlook Security Mode'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''OutlookSecurityMode'' -EA SilentlyContinue | Select-Object -ExpandProperty ''OutlookSecurityMode'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Outlook 2016\Security\Security Form Settings\Outlook Security Mode  Then set the Outlook Security Policy: option to Use Outlook Security Group Policy.'
Run-Check -Id '1.13.8' -Title 'Ensure ''Do not automatically sign replies'' is set to Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office\16.0\Outlook'' -Name ''Donotautomaticallysignreplies'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Donotautomaticallysignreplies'' } \
    -Expected 'Enabled' \
    -Remediation 'To implement the recommended configuration state, set the following Group Policy setting to Enabled. User Configuration\Administrative Templates\Microsoft Outlook 2016\Security\Do not automatically sign replies'

$score = if ($Total -gt 0) { [int]($Pass * 100 / $Total) } else { 0 }
$output = [ordered]@{
    benchmark = $Benchmark; version = $Version
    date = (Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")
    hostname = $env:COMPUTERNAME
    summary = [ordered]@{ total=$Total; pass=$Pass; fail=$Fail; manual=$Manual; score_pct=$score }
    results = $Results
}
$output | ConvertTo-Json -Depth 5

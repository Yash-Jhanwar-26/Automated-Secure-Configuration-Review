#Requires -Version 5.0
# ============================================================
# CIS Google Chrome Benchmark
# Version: v3.0.0
# Secure Configuration Review (SCR) Audit Script
# All 39 test cases extracted from official CIS Benchmark PDF
# ============================================================

$Benchmark = "CIS Google Chrome Benchmark"
$Version = "v3.0.0"
$RegBase = "HKLM:\SOFTWARE\Policies\Google\Chrome"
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

# === Section 1.1 ===
Run-Check -Id '1.1.1' -Title 'Ensure ''Cross-origin HTTP Authentication prompts'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google\Chrome'' -Name ''Cross-originHTTPAuthenticationprompts'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Cross-originHTTPAuthenticationprompts'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 1.19 ===
Run-Check -Id '1.19' -Title 'Ensure ''Enable third party software injection blocking'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google\Chrome'' -Name ''Enablethirdpartysoftwareinjectionblocking'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Enablethirdpartysoftwareinjectionblocking'' } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 2.3 ===
Run-Check -Id '2.3.3' -Title 'Ensure ''Configure extension installation blocklist'' is set to ''Enabled: *''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google\Chrome'' -Name ''Configureextensioninstallationblocklist'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Configureextensioninstallationblocklist'' } \
    -Expected 'Enabled: *' \
    -Remediation ''

# === Section 2.8 ===
Run-Manual -Id '2.8.1' -Title 'Ensure ''Allow remote access connections to this machine'' is set to ''Disabled''' -Level 1 -Guidance ''
Run-Check -Id '2.8.4' -Title 'Ensure ''Enable curtaining of remote access hosts'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google\Chrome'' -Name ''Enablecurtainingofremoteaccesshosts'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Enablecurtainingofremoteaccesshosts'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 2.21 ===
Run-Check -Id '2.21' -Title 'Ensure ''Allow reporting of domain reliability related data'' Is Disabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google\Chrome'' -Name ''Allowreportingofdomainreliabilityrelateddata'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Allowreportingofdomainreliabilityrelateddata'' } \
    -Expected '0|False' \
    -Remediation ''

# === Section 2.31 ===
Run-Check -Id '2.31' -Title 'Ensure ''Enable strict MIME type checking for worker scripts'' Is Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google\Chrome'' -Name ''EnablestrictMIMEtypecheckingforworkerscripts'' -EA SilentlyContinue | Select-Object -ExpandProperty ''EnablestrictMIMEtypecheckingforworkerscripts'' } \
    -Expected '1|True' \
    -Remediation ''

# === Section 3.7 ===
Run-Check -Id '3.7' -Title 'Ensure ''Disable synchronization of data with Google'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google\Chrome'' -Name ''DisablesynchronizationofdatawithGoogle'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisablesynchronizationofdatawithGoogle'' } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 3.13 ===
Run-Check -Id '3.13' -Title 'Ensure ''Enable Safe Browsing for trusted sources'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google\Chrome'' -Name ''EnableSafeBrowsingfortrustedsources'' -EA SilentlyContinue | Select-Object -ExpandProperty ''EnableSafeBrowsingfortrustedsources'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 4.2 ===
Run-Check -Id '4.2.5' -Title 'Ensure ''Default clipboard setting'' Is ''Enabled'' to ''Deny Permissions''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google\Chrome'' -Name ''Defaultclipboardsetting'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Defaultclipboardsetting'' } \
    -Expected '1|True' \
    -Remediation ''

# === Section 1.21 ===
Run-Check -Id '1.21' -Title 'Ensure ''Ephemeral profile'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google'' -Name ''Chrome:ForceEphemeralProfiles'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Chrome:ForceEphemeralProfiles'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via Group Policy, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\Ephemeral profile'

# === Section 2.9 ===
Run-Manual -Id '2.9.1' -Title 'Ensure ''Enable First-Party Sets'' Is Disabled' -Level 1 -Guidance 'Navigate to the UI Path articulated in the Remediation section and confirm it is set as prescribed. This group policy setting is backed by the following registry location which should be set to 0: HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome:FirstPartySetsEnabled'

# === Section 2.15 ===
Run-Check -Id '2.15' -Title 'Ensure ''Force Google SafeSearch'' is set to ''Enabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google'' -Name ''Chrome:ForceGoogleSafeSearch'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Chrome:ForceGoogleSafeSearch'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\Force Google SafeSearch'

# === Section 2.22 ===
Run-Check -Id '2.22' -Title 'Ensure ''Enable TLS Encrypted ClientHello'' Is Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google'' -Name ''Chrome:EncryptedClientHelloEnable'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Chrome:EncryptedClientHelloEnable'' } \
    -Expected '1|True' \
    -Remediation 'To establish the recommended configuration via Group Policy, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\Enable TLS Encrypted ClientHello'

# === Section 2.26 ===
Run-Check -Id '2.26' -Title 'Ensure ''Enable Google Search Side Panel'' Is Disabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google'' -Name ''Chrome:GoogleSearchSidePanelEnabl'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Chrome:GoogleSearchSidePanelEnabl'' } \
    -Expected '0|False' \
    -Remediation 'To establish the recommended configuration via Group Policy, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\Enable Google Search Side Panel'

# === Section 2.27 ===
Run-Manual -Id '2.27' -Title 'Ensure ''Http Allowlist'' Is Properly Configured' -Level 1 -Guidance 'Navigate to the UI Path articulated in the Remediation section and confirm it is set as prescribed. This group policy setting is backed by the following registry location which should be set individually to your organization''s allowed URLs: HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome\HttpAllowlist\<number> = <url>  Example: HKEY_LOCAL_MACHIN'

# === Section 2.28 ===
Run-Check -Id '2.28' -Title 'Ensure ''Enable automatic HTTPS upgrades'' Is Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google'' -Name ''Chrome:HttpsUpgradesEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Chrome:HttpsUpgradesEnabled'' } \
    -Expected '1|True' \
    -Remediation 'To establish the recommended configuration via Group Policy, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\Enable automatic HTTPS upgrades'

# === Section 2.30 ===
Run-Check -Id '2.30' -Title 'Ensure ''Enable Renderer App Container'' Is Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google'' -Name ''Chrome:RendererAppContainerEnable'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Chrome:RendererAppContainerEnable'' } \
    -Expected '1|True' \
    -Remediation 'To establish the recommended configuration via Group Policy, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\Enable Renderer App Container'

# === Section 2.32 ===
Run-Check -Id '2.32' -Title 'Ensure ''Allow remote debugging'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\Software\Policies\Google'' -Name ''Chrome:RemoteDebuggingAllowed'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Chrome:RemoteDebuggingAllowed'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via Group Policy, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\Allow remote debugging  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template google.admx/adml that can be downloaded from: Download Chrome Browser for Your Business - Chrome En'

# === Section 3.2 ===
Run-Check -Id '3.2.1' -Title 'Ensure ''Enable Google Cast'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google'' -Name ''Chrome:EnableMediaRouter'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Chrome:EnableMediaRouter'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via Group Policy, set the following UI path to Disabled: Computer Configuration\Administrative Templates\Google\Google Chrome\Google Cast\Enable Google Cast'

# === Section 3.4 ===
Run-Check -Id '3.4' -Title 'Ensure ''Block third party cookies'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google'' -Name ''Chrome:BlockThirdPartyCookies'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Chrome:BlockThirdPartyCookies'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via Group Policy, set the following UI path to Enabled: Computer Configuration\Administrative Templates\Google\Google Chrome\Block third party cookies'

# === Section 3.8 ===
Run-Check -Id '3.8' -Title 'Ensure ''Enable alternate error pages'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google'' -Name ''Chrome:AlternateErrorPagesEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Chrome:AlternateErrorPagesEnabled'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via Group Policy, set the following UI path to Disabled: Computer Configuration\Administrative Templates\Google\Google Chrome\Enable alternate error pages'

# === Section 3.14 ===
Run-Check -Id '3.14' -Title 'Ensure ''Enable search suggestions'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google'' -Name ''Chrome:SearchSuggestEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Chrome:SearchSuggestEnabled'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via Group Policy, set the following UI path to Disabled: Computer Configuration\Administrative Templates\Google\Google Chrome\Enable search suggestions'

# === Section 3.15 ===
Run-Check -Id '3.15' -Title 'Ensure ''Enable Translate'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google'' -Name ''Chrome:TranslateEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Chrome:TranslateEnabled'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via Group Policy, set the following UI path to Disabled: Computer Configuration\Administrative Templates\Google\Google Chrome\Enable Translate'

# === Section 4.2 ===
Run-Manual -Id '4.2.3' -Title 'Ensure ''Allow clipboard for these sites'' Is Configured' -Level 1 -Guidance 'Navigate to the UI Path articulated in the Remediation section and confirm it is set as prescribed. This group policy setting is backed by the following registry location which should be set individually to your organization''s allowed URLs: HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome\ClipboardAllowedForUrls\<n umber> = <url>  Example: HKEY_L'
Run-Manual -Id '4.2.4' -Title 'Ensure ''Block clipboard on these sites'' Is Configured' -Level 1 -Guidance 'Navigate to the UI Path articulated in the Remediation section and confirm it is set as prescribed. This group policy setting is backed by the following registry location which should be set individually to your organization''s blocked URLs: HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome\ClipboardBlockedForUrls\<n umber> = <url>  Example: HKEY_L'

# === Section 4.4 ===
Run-Check -Id '4.4' -Title 'Ensure ''Allow or deny audio capture'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google'' -Name ''Chrome:AudioCaptureAllowed'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Chrome:AudioCaptureAllowed'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via Group Policy, set the following UI path to Disabled: Computer Configuration\Administrative Templates\Google\Google Chrome\Allow or deny audio capture'

# === Section 4.5 ===
Run-Check -Id '4.5' -Title 'Ensure ''Allow or deny video capture'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google'' -Name ''Chrome:VideoCaptureAllowed'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Chrome:VideoCaptureAllowed'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via Group Policy, set the following UI path to Disabled: Computer Configuration\Administrative Templates\Google\Google Chrome\Allow or deny video capture'

# === Section 4.6 ===
Run-Check -Id '4.6' -Title 'Ensure ''Allow user feedback'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google'' -Name ''Chrome:UserFeedbackAllowed'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Chrome:UserFeedbackAllowed'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via Group Policy, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Google\Google Chrome\Allow user feedback'

# === Section 4.8 ===
Run-Check -Id '4.8' -Title 'Ensure ''Enable AutoFill for addresses'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google'' -Name ''Chrome:AutofillAddressEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Chrome:AutofillAddressEnabled'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via Group Policy, set the following UI path to Disabled: Computer Configuration\Administrative Templates\Google\Google Chrome\Enable AutoFill for addresses'

# === Section 1.21 ===
Run-Check -Id '1.21' -Title 'Ensure ''Ephemeral profile'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google\Chrome'' -Name ''Ephemeralprofile'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Ephemeralprofile'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 2.9 ===
Run-Manual -Id '2.9.1' -Title 'Ensure ''Enable First-Party Sets'' Is Disabled' -Level 1 -Guidance ''

# === Section 2.27 ===
Run-Manual -Id '2.27' -Title 'Ensure ''Http Allowlist'' Is Properly Configured' -Level 1 -Guidance ''

# === Section 2.30 ===
Run-Check -Id '2.30' -Title 'Ensure ''Enable Renderer App Container'' Is Enabled' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google\Chrome'' -Name ''EnableRendererAppContainer'' -EA SilentlyContinue | Select-Object -ExpandProperty ''EnableRendererAppContainer'' } \
    -Expected '1|True' \
    -Remediation ''

# === Section 2.32 ===
Run-Check -Id '2.32' -Title 'Ensure ''Allow remote debugging'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google\Chrome'' -Name ''Allowremotedebugging'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Allowremotedebugging'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 3.2 ===
Run-Check -Id '3.2.1' -Title 'Ensure ''Enable Google Cast'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google\Chrome'' -Name ''EnableGoogleCast'' -EA SilentlyContinue | Select-Object -ExpandProperty ''EnableGoogleCast'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 3.4 ===
Run-Check -Id '3.4' -Title 'Ensure ''Block third party cookies'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google\Chrome'' -Name ''Blockthirdpartycookies'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Blockthirdpartycookies'' } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 3.15 ===
Run-Check -Id '3.15' -Title 'Ensure ''Enable Translate'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google\Chrome'' -Name ''EnableTranslate'' -EA SilentlyContinue | Select-Object -ExpandProperty ''EnableTranslate'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 4.6 ===
Run-Check -Id '4.6' -Title 'Ensure ''Allow user feedback'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Google\Chrome'' -Name ''Allowuserfeedback'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Allowuserfeedback'' } \
    -Expected 'Disabled' \
    -Remediation ''

$score = if ($Total -gt 0) { [int]($Pass * 100 / $Total) } else { 0 }
$output = [ordered]@{
    benchmark = $Benchmark; version = $Version
    date = (Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")
    hostname = $env:COMPUTERNAME
    summary = [ordered]@{ total=$Total; pass=$Pass; fail=$Fail; manual=$Manual; score_pct=$score }
    results = $Results
}
$output | ConvertTo-Json -Depth 5

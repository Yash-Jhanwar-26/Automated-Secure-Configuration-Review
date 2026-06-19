#Requires -Version 5.0
# ============================================================
# CIS Microsoft Edge Benchmark
# Version: v4.0.0
# Secure Configuration Review (SCR) Audit Script
# All 37 test cases extracted from official CIS Benchmark PDF
# ============================================================

$Benchmark = "CIS Microsoft Edge Benchmark"
$Version = "v4.0.0"
$RegBase = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"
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

# === Section 1.44 ===
Run-Check -Id '1.44' -Title 'Ensure ''Allow importing of search engine settings'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Microsoft\Edge'' -Name ''Allowimportingofsearchenginesettings'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Allowimportingofsearchenginesettings'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 1.60 ===
Run-Check -Id '1.60' -Title 'Ensure ''AutoLaunch Protocols Component Enabled'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Microsoft\Edge'' -Name ''AutoLaunchProtocolsComponentEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''AutoLaunchProtocolsComponentEnabled'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 1.72 ===
Run-Check -Id '1.72' -Title 'Ensure ''Configure Related Matches in Find on Page'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Microsoft\Edge'' -Name ''ConfigureRelatedMatchesinFindonPage'' -EA SilentlyContinue | Select-Object -ExpandProperty ''ConfigureRelatedMatchesinFindonPage'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 1.97 ===
Run-Check -Id '1.97' -Title 'Ensure ''Enable globally scoped HTTP auth cache'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Microsoft\Edge'' -Name ''EnablegloballyscopedHTTPauthcache'' -EA SilentlyContinue | Select-Object -ExpandProperty ''EnablegloballyscopedHTTPauthcache'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 1.122 ===
Run-Check -Id '1.122' -Title 'Ensure ''Set disk cache size, in bytes'' is set to ''Enabled: 250609664''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Microsoft\Edge'' -Name ''Setdiskcachesize,inbytes'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Setdiskcachesize,inbytes'' } \
    -Expected 'Enabled: 250609664' \
    -Remediation ''

# === Section 1.2 ===
Run-Check -Id '1.2.1' -Title 'Ensure ''Enable Google Cast'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Microsoft'' -Name ''Edge:EnableMediaRouter'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Edge:EnableMediaRouter'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Cast\Enable Google Cast  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template MSEdge.admx/adml that can be downloaded from: Download Microsoft Edge for Business - Microsoft.'

# === Section 1.11 ===
Run-Check -Id '1.11.1' -Title 'Ensure ''Enable Gamer Mode'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Microsoft'' -Name ''Edge:GamerModeEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Edge:GamerModeEnabled'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Games settings\Enable gamer mode  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template MSEdge.admx/adml that can be downloaded from Microsoft from Download Edge for Business.'

# === Section 1.14 ===
Run-Check -Id '1.14.1' -Title 'Ensure ''Guided Switch Enabled'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Microsoft'' -Name ''Edge:GuidedSwitchEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Edge:GuidedSwitchEnabled'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Identity and sign-in\Guided Switch Enabled  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template MSEdge.admx/adml that can be downloaded from: Download Microsoft Edge for Business - Microsoft.'

# === Section 1.24 ===
Run-Check -Id '1.24.1' -Title 'Ensure ''Enable startup boost'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Microsoft'' -Name ''Edge:StartupBoostEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Edge:StartupBoostEnabled'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled:    Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Performance\Enable startup boost  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template MSEdge.admx/adml that can be downloaded from: Download Microsoft Edge for Business - Microsoft.'

# === Section 1.36 ===
Run-Check -Id '1.36' -Title 'Ensure ''Allow file selection dialogs'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Microsoft'' -Name ''Edge:AllowFileSelectionDialogs'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Edge:AllowFileSelectionDialogs'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Allow file selection dialogs  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template MSEdge.admx/adml that can be downloaded from: Download Microsoft Edge for Business - Microsoft.'

# === Section 1.46 ===
Run-Check -Id '1.46' -Title 'Ensure ''Allow or block audio capture'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Microsoft'' -Name ''Edge:AudioCaptureAllowed'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Edge:AudioCaptureAllowed'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Allow or block audio capture  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template MSEdge.admx/adml that can be downloaded from: Download Microsoft Edge for Business - Microsoft.'

# === Section 1.47 ===
Run-Check -Id '1.47' -Title 'Ensure ''Allow or block video capture'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Microsoft'' -Name ''Edge:VideoCaptureAllowed'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Edge:VideoCaptureAllowed'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Allow or block video capture  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template MSEdge.admx/adml that can be downloaded from: Download Microsoft Edge for Business - Microsoft.'

# === Section 1.51 ===
Run-Check -Id '1.51' -Title 'Ensure ''Allow remote debugging'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Microsoft'' -Name ''Edge:RemoteDebuggingAllowed'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Edge:RemoteDebuggingAllowed'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Allow remote debugging  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template MSEdge.admx/adml that can be downloaded from: Download Microsoft Edge for Business - Microsoft.'

# === Section 1.54 ===
Run-Check -Id '1.54' -Title 'Ensure ''Allow user feedback'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Microsoft'' -Name ''Edge:UserFeedbackAllowed'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Edge:UserFeedbackAllowed'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Allow user feedback  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template MSEdge.admx/adml that can be downloaded from: Download Microsoft Edge for Business - Microsoft.'

# === Section 1.63 ===
Run-Check -Id '1.63' -Title 'Ensure ''Block third party cookies'' is set to ''Enabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Microsoft'' -Name ''Edge:BlockThirdPartyCookies'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Edge:BlockThirdPartyCookies'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Block third party cookies  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template MSEdge.admx/adml that can be downloaded from: Download Microsoft Edge for Business - Microsoft.'

# === Section 1.89 ===
Run-Check -Id '1.89' -Title 'Ensure ''Edge Wallet E-Tree Enabled'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Microsoft'' -Name ''Edge:EdgeWalletEtreeEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Edge:EdgeWalletEtreeEnabled'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Edge Wallet E-Tree Enabled  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template MSEdge.admx/adml that can be downloaded from Microsoft from Download Edge for Business.'

# === Section 1.98 ===
Run-Check -Id '1.98' -Title 'Ensure ''Enable guest mode'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Microsoft'' -Name ''Edge:BrowserGuestModeEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Edge:BrowserGuestModeEnabled'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Enable guest mode  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template MSEdge.admx/adml that can be downloaded from: Download Microsoft Edge for Business - Microsoft.'

# === Section 1.102 ===
Run-Check -Id '1.102' -Title 'Ensure ''Enable search suggestions'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Microsoft'' -Name ''Edge:SearchSuggestEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Edge:SearchSuggestEnabled'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Enable search suggestions  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template MSEdge.admx/adml that can be downloaded from: Download Microsoft Edge for Business - Microsoft.'

# === Section 1.105 ===
Run-Check -Id '1.105' -Title 'Ensure ''Enable the Search bar'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Microsoft'' -Name ''Edge:SearchbarAllowed'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Edge:SearchbarAllowed'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Enable the Search bar  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template MSEdge.admx/adml that can be downloaded from Microsoft from Download Edge for Business.'

# === Section 1.107 ===
Run-Check -Id '1.107' -Title 'Ensure ''Enable Translate'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Microsoft'' -Name ''Edge:TranslateEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Edge:TranslateEnabled'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Enable Translate  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template MSEdge.admx/adml that can be downloaded from: Download Microsoft Edge for Business - Microsoft.'

# === Section 1.114 ===
Run-Check -Id '1.114' -Title 'Ensure ''Enforce Google SafeSearch'' is set to ''Enabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Microsoft'' -Name ''Edge:ForceGoogleSafeSearch'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Edge:ForceGoogleSafeSearch'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Enforce Google SafeSearch  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template MSEdge.admx/adml that can be downloaded from: Download Microsoft Edge for Business - Microsoft.'

# === Section 1.118 ===
Run-Check -Id '1.118' -Title 'Ensure ''In-app support Enabled'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Microsoft'' -Name ''Edge:InAppSupportEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Edge:InAppSupportEnabled'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Inapp support Enabled  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template MSEdge.admx/adml that can be downloaded from: Download Microsoft Edge for Business - Microsoft.'

# === Section 1.119 ===
Run-Check -Id '1.119' -Title 'Ensure ''Live captions allowed'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Microsoft'' -Name ''Edge:LiveCaptionsAllowed'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Edge:LiveCaptionsAllowed'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Live captions allowed  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template MSEdge.admx/adml that can be downloaded from Microsoft from Download Edge for Business.'

# === Section 1.136 ===
Run-Check -Id '1.136' -Title 'Ensure ''Wallet Donation Enabled'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Microsoft'' -Name ''Edge:WalletDonationEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Edge:WalletDonationEnabled'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Microsoft Edge\Wallet Donation Enabled  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template MSEdge.admx/adml that can be downloaded from Microsoft from Download Edge for Business.'

# === Section 1.2 ===
Run-Check -Id '1.2.1' -Title 'Ensure ''Enable Google Cast'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Microsoft\Edge'' -Name ''EnableGoogleCast'' -EA SilentlyContinue | Select-Object -ExpandProperty ''EnableGoogleCast'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 1.11 ===
Run-Check -Id '1.11.1' -Title 'Ensure ''Enable Gamer Mode'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Microsoft\Edge'' -Name ''EnableGamerMode'' -EA SilentlyContinue | Select-Object -ExpandProperty ''EnableGamerMode'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 1.14 ===
Run-Check -Id '1.14.1' -Title 'Ensure ''Guided Switch Enabled'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Microsoft\Edge'' -Name ''GuidedSwitchEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''GuidedSwitchEnabled'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 1.24 ===
Run-Check -Id '1.24.1' -Title 'Ensure ''Enable startup boost'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Microsoft\Edge'' -Name ''Enablestartupboost'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Enablestartupboost'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 1.51 ===
Run-Check -Id '1.51' -Title 'Ensure ''Allow remote debugging'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Microsoft\Edge'' -Name ''Allowremotedebugging'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Allowremotedebugging'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 1.54 ===
Run-Check -Id '1.54' -Title 'Ensure ''Allow user feedback'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Microsoft\Edge'' -Name ''Allowuserfeedback'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Allowuserfeedback'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 1.63 ===
Run-Check -Id '1.63' -Title 'Ensure ''Block third party cookies'' is set to ''Enabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Microsoft\Edge'' -Name ''Blockthirdpartycookies'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Blockthirdpartycookies'' } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 1.98 ===
Run-Check -Id '1.98' -Title 'Ensure ''Enable guest mode'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Microsoft\Edge'' -Name ''Enableguestmode'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Enableguestmode'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 1.105 ===
Run-Check -Id '1.105' -Title 'Ensure ''Enable the Search bar'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Microsoft\Edge'' -Name ''EnabletheSearchbar'' -EA SilentlyContinue | Select-Object -ExpandProperty ''EnabletheSearchbar'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 1.107 ===
Run-Check -Id '1.107' -Title 'Ensure ''Enable Translate'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Microsoft\Edge'' -Name ''EnableTranslate'' -EA SilentlyContinue | Select-Object -ExpandProperty ''EnableTranslate'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 1.118 ===
Run-Check -Id '1.118' -Title 'Ensure ''In-app support Enabled'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Microsoft\Edge'' -Name ''In-appsupportEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''In-appsupportEnabled'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 1.119 ===
Run-Check -Id '1.119' -Title 'Ensure ''Live captions allowed'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Microsoft\Edge'' -Name ''Livecaptionsallowed'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Livecaptionsallowed'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 1.136 ===
Run-Check -Id '1.136' -Title 'Ensure ''Wallet Donation Enabled'' is set to ''Disabled'' ' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Microsoft\Edge'' -Name ''WalletDonationEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''WalletDonationEnabled'' } \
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

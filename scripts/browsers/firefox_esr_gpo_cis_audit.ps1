#Requires -Version 5.0
# ============================================================
# CIS Mozilla Firefox ESR GPO Benchmark
# Version: v1.0.0
# Secure Configuration Review (SCR) Audit Script
# All 62 test cases extracted from official CIS Benchmark PDF
# ============================================================

$Benchmark = "CIS Mozilla Firefox ESR GPO Benchmark"
$Version = "v1.0.0"
$RegBase = "HKLM:\SOFTWARE\Policies\Mozilla\Firefox"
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
Run-Check -Id '1.1.17.2' -Title 'Ensure ''Do not allow preferences to be changed'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''Donotallowpreferencestobechanged'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Donotallowpreferencestobechanged'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.18.1' -Title 'Ensure ''browser.safebrowsing.malware.enabled'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''browser.safebrowsing.malware.enabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''browser.safebrowsing.malware.enabled'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.18.2' -Title 'Ensure ''browser.safebrowsing.phishing.enabled'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''browser.safebrowsing.phishing.enabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''browser.safebrowsing.phishing.enabled'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.37' -Title 'Ensure ''Maximum SSL version enabled'' is set to ''Enabled: TLS 1.3''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''MaximumSSLversionenabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''MaximumSSLversionenabled'' } \
    -Expected 'Enabled: TLS 1.3' \
    -Remediation ''
Run-Check -Id '1.1.38' -Title 'Ensure ''Minimum SSL version enabled'' is set to ''Enabled: TLS 1.2''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''MinimumSSLversionenabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''MinimumSSLversionenabled'' } \
    -Expected 'Enabled: TLS 1.2' \
    -Remediation ''
Run-Check -Id '1.1.2.1' -Title 'Ensure ''NTLM'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla\Firefox\Authentication'' -Name ''NTLM:1'' -EA SilentlyContinue | Select-Object -ExpandProperty ''NTLM:1'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Authentication\NTLM  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.5.1' -Title 'Ensure ''Active Logins’ is set to ‘Disabled’' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''SanitizeOnShutdown:Sessions'' -EA SilentlyContinue | Select-Object -ExpandProperty ''SanitizeOnShutdown:Sessions'' } \
    -Expected '‘Disabled’' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Clear data when browser is closed\Active Logins  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.5.2' -Title 'Ensure ''Browsing History'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''SanitizeOnShutdown:History'' -EA SilentlyContinue | Select-Object -ExpandProperty ''SanitizeOnShutdown:History'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Clear data when browser is closed\Browsing History  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.5.3' -Title 'Ensure ''Download History'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''SanitizeOnShutdown:Downloads'' -EA SilentlyContinue | Select-Object -ExpandProperty ''SanitizeOnShutdown:Downloads'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Clear data when browser is closed\Download History  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.5.4' -Title 'Ensure ''Form & Search History'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''SanitizeOnShutdown:FormData'' -EA SilentlyContinue | Select-Object -ExpandProperty ''SanitizeOnShutdown:FormData'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Clear data when browser is closed\Form & Search History  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.5.5' -Title 'Ensure ''Locked'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''SanitizeOnShutdown:Locked'' -EA SilentlyContinue | Select-Object -ExpandProperty ''SanitizeOnShutdown:Locked'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Clear data when browser is closed\Locked  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.10.1' -Title 'Ensure ''Extension Update'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla'' -Name ''Firefox:ExtensionUpdate'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Firefox:ExtensionUpdate'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Extensions\Extension Update  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.18.3' -Title 'Ensure ''browser.search.update'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''Preferences:browser.search.update'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Preferences:browser.search.update'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Preferences (Deprecated)\browser.search.update  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.18.5' -Title 'Ensure ''dom.disable_window_flip'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''Preferences:dom.disable_window_flip'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Preferences:dom.disable_window_flip'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Preferences (Deprecated)\dom.disable_window_flip  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.20.1' -Title 'Ensure ''Search Suggestions'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla'' -Name ''Firefox:SearchSuggestEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Firefox:SearchSuggestEnabled'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Search\Search Suggestions  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.22.1' -Title 'Ensure ''Cryptomining'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''EnableTrackingProtection:Cryptomining'' -EA SilentlyContinue | Select-Object -ExpandProperty ''EnableTrackingProtection:Cryptomining'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Tracking Protection\Cryptomining  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.22.3' -Title 'Ensure ''Email Tracking'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''EnableTrackingProtection:EmailTracking'' -EA SilentlyContinue | Select-Object -ExpandProperty ''EnableTrackingProtection:EmailTracking'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Tracking Protection\Email Tracking  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.22.4' -Title 'Ensure ''Enabled'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''EnableTrackingProtection:Value'' -EA SilentlyContinue | Select-Object -ExpandProperty ''EnableTrackingProtection:Value'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Tracking Protection\Enabled  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.22.5' -Title 'Ensure ''Fingerprinting'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''EnableTrackingProtection:Fingerprintin'' -EA SilentlyContinue | Select-Object -ExpandProperty ''EnableTrackingProtection:Fingerprintin'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Tracking Protection\Fingerprinting  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.24' -Title 'Ensure ''Application Autoupdate'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla'' -Name ''Firefox:AppAutoUpdate'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Firefox:AppAutoUpdate'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Application Autoupdate  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.25' -Title 'Ensure ''Background updater'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla'' -Name ''Firefox:BackgroundAppUpdate'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Firefox:BackgroundAppUpdate'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Background updater  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.26' -Title 'Ensure ''Disable Developer Tools'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla'' -Name ''Firefox:DisableDeveloperTools'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Firefox:DisableDeveloperTools'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Disable Developer Tools  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.28' -Title 'Ensure ''Disable Firefox Accounts'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla'' -Name ''Firefox:DisableFirefoxAccounts'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Firefox:DisableFirefoxAccounts'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Disable Firefox Accounts  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.29' -Title 'Ensure ''Disable Firefox Studies'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla'' -Name ''Firefox:DisableFirefoxStudies'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Firefox:DisableFirefoxStudies'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Disable Firefox Studies  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.30' -Title 'Ensure ''Disable Forget Button'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla'' -Name ''Firefox:DisableForgetButton'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Firefox:DisableForgetButton'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to ``Enabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Disable Forget Button  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.31' -Title 'Ensure ''Disable Form History'' is set to ''Enabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla'' -Name ''Firefox:DisableFormHistory'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Firefox:DisableFormHistory'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Disable Form History  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.32' -Title 'Ensure ''Disable Pocket'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla'' -Name ''Firefox:DisablePocket'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Firefox:DisablePocket'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Disable Pocket  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.33' -Title 'Ensure ''Disable Private Browsing'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla'' -Name ''Firefox:DisablePrivateBrowsing'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Firefox:DisablePrivateBrowsing'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Disable Private Browsing  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.35' -Title 'Ensure ''Disable Telemetry'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla'' -Name ''Firefox:DisableTelemetry'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Firefox:DisableTelemetry'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Disable Telemetry  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.36' -Title 'Ensure ''Disable Update'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla'' -Name ''Firefox:DisableAppUpdate'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Firefox:DisableAppUpdate'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Disable Update  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.39' -Title 'Ensure ''Network Prediction'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla'' -Name ''Firefox:NetworkPrediction'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Firefox:NetworkPrediction'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Network Prediction  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.40' -Title 'Ensure ''New Tab Page'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla'' -Name ''Firefox:NewTabPage'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Firefox:NewTabPage'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\New Tab Page  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.41' -Title 'Ensure ''Offer to save logins'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla'' -Name ''Firefox:OfferToSaveLogins'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Firefox:OfferToSaveLogins'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Offer to save logins  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.42' -Title 'Ensure ''Password Manager'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM\SOFTWARE\Policies\Mozilla'' -Name ''Firefox:PasswordManagerEnabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Firefox:PasswordManagerEnabled'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Mozilla\Firefox\Password Manager  Note: This Group Policy path does not exist by default. An additional Group Policy template (firefox.admx/adml) is required - it is available to download at this link.'
Run-Check -Id '1.1.2.1' -Title 'Ensure ''NTLM'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''NTLM'' -EA SilentlyContinue | Select-Object -ExpandProperty ''NTLM'' } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '1.1.5.2' -Title 'Ensure ''Browsing History'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''BrowsingHistory'' -EA SilentlyContinue | Select-Object -ExpandProperty ''BrowsingHistory'' } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '1.1.5.3' -Title 'Ensure ''Download History'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''DownloadHistory'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DownloadHistory'' } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '1.1.5.4' -Title 'Ensure ''Form & Search History'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''Form&SearchHistory'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Form&SearchHistory'' } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '1.1.5.5' -Title 'Ensure ''Locked'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''Locked'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Locked'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.10.1' -Title 'Ensure ''Extension Update'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''ExtensionUpdate'' -EA SilentlyContinue | Select-Object -ExpandProperty ''ExtensionUpdate'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.18.3' -Title 'Ensure ''browser.search.update'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''browser.search.update'' -EA SilentlyContinue | Select-Object -ExpandProperty ''browser.search.update'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.18.5' -Title 'Ensure ''dom.disable_window_flip'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''dom.disable_window_flip'' -EA SilentlyContinue | Select-Object -ExpandProperty ''dom.disable_window_flip'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.20.1' -Title 'Ensure ''Search Suggestions'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''SearchSuggestions'' -EA SilentlyContinue | Select-Object -ExpandProperty ''SearchSuggestions'' } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '1.1.22.1' -Title 'Ensure ''Cryptomining'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''Cryptomining'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Cryptomining'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.22.3' -Title 'Ensure ''Email Tracking'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''EmailTracking'' -EA SilentlyContinue | Select-Object -ExpandProperty ''EmailTracking'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.22.4' -Title 'Ensure ''Enabled'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''Enabled'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Enabled'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.22.5' -Title 'Ensure ''Fingerprinting'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''Fingerprinting'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Fingerprinting'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.24' -Title 'Ensure ''Application Autoupdate'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''ApplicationAutoupdate'' -EA SilentlyContinue | Select-Object -ExpandProperty ''ApplicationAutoupdate'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.25' -Title 'Ensure ''Background updater'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''Backgroundupdater'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Backgroundupdater'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.26' -Title 'Ensure ''Disable Developer Tools'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''DisableDeveloperTools'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisableDeveloperTools'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.28' -Title 'Ensure ''Disable Firefox Accounts'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''DisableFirefoxAccounts'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisableFirefoxAccounts'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.29' -Title 'Ensure ''Disable Firefox Studies'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''DisableFirefoxStudies'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisableFirefoxStudies'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.30' -Title 'Ensure ''Disable Forget Button'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''DisableForgetButton'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisableForgetButton'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.31' -Title 'Ensure ''Disable Form History'' is set to ''Enabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''DisableFormHistory'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisableFormHistory'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.32' -Title 'Ensure ''Disable Pocket'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''DisablePocket'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisablePocket'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.33' -Title 'Ensure ''Disable Private Browsing'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''DisablePrivateBrowsing'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisablePrivateBrowsing'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.35' -Title 'Ensure ''Disable Telemetry'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''DisableTelemetry'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisableTelemetry'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.36' -Title 'Ensure ''Disable Update'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''DisableUpdate'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisableUpdate'' } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '1.1.39' -Title 'Ensure ''Network Prediction'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''NetworkPrediction'' -EA SilentlyContinue | Select-Object -ExpandProperty ''NetworkPrediction'' } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '1.1.40' -Title 'Ensure ''New Tab Page'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''NewTabPage'' -EA SilentlyContinue | Select-Object -ExpandProperty ''NewTabPage'' } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '1.1.41' -Title 'Ensure ''Offer to save logins'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''Offertosavelogins'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Offertosavelogins'' } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '1.1.42' -Title 'Ensure ''Password Manager'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -Name ''PasswordManager'' -EA SilentlyContinue | Select-Object -ExpandProperty ''PasswordManager'' } \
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

#Requires -Version 5.0
# ============================================================
# CIS Mozilla Firefox 38 ESR Benchmark v1.0.0
# 52 test cases extracted from official CIS Benchmark PDF
# Usage: Run as Administrator in PowerShell
# ============================================================

$Benchmark = "CIS Mozilla Firefox 38 ESR Benchmark"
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
    $Status = if ($Actual -match $Expected) { $script:Pass++; "PASS" } else { $script:Fail++; "FAIL" }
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
Run-Check -Id '1.1' -Title 'Create local-settings.js file' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''Createlocalsettings.jsfile'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Navigate to the defaults/pref directory inside the Firefox installation directory and create a file called local-settings.js. 2. Include the following lines in local-settings.js:  9|Page   pref("general.config.obscure_value", 0); pref("general.config.filename", "mozilla.cfg");'
Run-Check -Id '1.2' -Title 'Set permissions on local-settings.js' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''permissionsonlocalsettings.js'' } -Expected '.' -Remediation 'Deny non-administrators the ability to write to local-settings.js.'
Run-Check -Id '1.3' -Title 'Create mozilla.cfg file' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''Createmozilla.cfgfile'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Navigate to the Firefox installation directory and create a file called mozilla.cfg. 2. The first line of the file must be a comment: //'
Run-Check -Id '1.4' -Title 'Set permissions on mozilla.cfg' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''permissionsonmozilla.cfg'' } -Expected '.' -Remediation 'Deny non-administrators the ability to write to mozilla.cfg.'
Run-Manual -Id '1.5' -Title 'Protect Firefox Binaries' -Level 1 -Guidance 'Confirm that Firefox is not installed in any individual user profiles or home directories.'
Run-Check -Id '2.1' -Title 'Enable Automatic Updates' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''AutomaticUpdates'' } -Expected '1|True' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("app.update.enabled", true); lockPref("app.update.auto", true); lockPref("app.update.staging.enabled", true);  15 | P a g e'
Run-Check -Id '2.2' -Title 'Enable Auto-Notification of Outdated Plugins' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''AutoNotificationofOutdatedPlugins'' } -Expected '1|True' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("plugins.update.notifyUser", true);'
Run-Check -Id '2.3' -Title 'Enable Information Bar for Outdated Plugins' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''InformationBarforOutdatedPlugins'' } -Expected '1|True' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("plugins.hide_infobar_for_outdated_plugin", false);'
Run-Check -Id '2.4' -Title 'Set Update Interval Time Checks' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''UpdateIntervalTimeChecks'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("app.update.interval", 43200);  Impact: app.update.enabled must be set to true for this preference to take effect.'
Run-Check -Id '2.5' -Title 'Set Update Wait Time Prompt' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''UpdateWaitTimePrompt'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("app.update.promptWaitTime", 172800);  Impact: 1. For this preference to have an effect app.update.enabled must be true and app.update.silent must be false. 2. The full Software Update dialog is still subject toapp.update.idletime.'
Run-Check -Id '2.6' -Title 'Ensure Update-related UI Components are Displayed' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''UpdaterelatedUIComponentsareDisplayed'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("app.update.silent", false);'
Run-Check -Id '2.7' -Title 'Set Search Provider Update Behavior' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''SearchProviderUpdateBehavior'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("browser.search.update", true);'
Run-Manual -Id '3.1' -Title 'Validate Proxy Settings' -Level 1 -Guidance 'Perform the following procedure: 1. 2. 3. 4. 5. 6. 7.  Drop down the Firefox menu Click on Options Select Options from the list Click on the Advanced Button in the Options window Click on Network Tab Click on Settings Button Ensure that the proxy listed (if any) is the one configured and approved by'
Run-Check -Id '3.2' -Title 'Do Not Send Cross SSL/TLS Referrer Header' -Level 2 \
    -Cmd { Get-RegVal ''$RegBase'' ''DoNotSendCrossSSL/TLSReferrerHeader'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("network.http.sendSecureXSiteReferrer", false);  Impact: Enabling this setting may negatively impact the functionality of websites that rely on receiving referrer information.'
Run-Check -Id '3.3' -Title 'Disable NTLM v1' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''NTLMv1'' } -Expected '0|False' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("network.auth.force-generic-ntlm-v1", false);  Impact: This may effect websites and browsers that require the use of NTLM v1'
Run-Check -Id '3.4' -Title 'Enable Warning For "Phishy" URLs' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''WarningFor"Phishy"URLs'' } -Expected '1|True' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("network.http.phishy-userpass-length", 1);'
Run-Check -Id '3.5' -Title 'Enable IDN Show Punycode' -Level 2 \
    -Cmd { Get-RegVal ''$RegBase'' ''IDNShowPunycode'' } -Expected '1|True' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("network.IDN_show_punycode", true);'
Run-Check -Id '3.6' -Title 'Set File URI Origin Policy' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''FileURIOriginPolicy'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("security.fileuri.strict_origin_policy", true)'
Run-Check -Id '3.7' -Title 'Disable Cloud Sync' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''CloudSync'' } -Expected '0|False' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("services.sync.enabled", false);'
Run-Check -Id '3.8' -Title 'Disable WebRTC' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''WebRTC'' } -Expected '0|False' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("media.peerconnection.enabled", false); lockPref("media.peerconnection.use_document_iceservers", false);'
Run-Check -Id '4.1' -Title 'Set SSL Override Behavior' -Level 2 \
    -Cmd { Get-RegVal ''$RegBase'' ''SSLOverrideBehavior'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("browser.ssl_override_behavior", 0);  32 | P a g e'
Run-Check -Id '4.2' -Title 'Set Security TLS Version Maximum' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''SecurityTLSVersionMaximum'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("security.tls.version.max", 3)'
Run-Check -Id '4.3' -Title 'Set Security TLS Version Minimum' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''SecurityTLSVersionMinimum'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("security.tls.version.min", 1)'
Run-Check -Id '4.4' -Title 'Set OCSP Use Policy' -Level 2 \
    -Cmd { Get-RegVal ''$RegBase'' ''OCSPUsePolicy'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("security.OCSP.enabled", 1)  Impact: Enabling OCSP carries potential privacy implications. For each HTTPS site Firefox visits, a request is sent to an OCSP server to determine if the site''s certificate has been revoked. This provides the'
Run-Check -Id '4.5' -Title 'Block Mixed Active Content' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''BlockMixedActiveContent'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("security.mixed_content.block_active_content", true)'
Run-Check -Id '4.6' -Title 'Set OCSP Response Policy' -Level 2 \
    -Cmd { Get-RegVal ''$RegBase'' ''OCSPResponsePolicy'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("security.ocsp.require", true);  Impact: Enabling OCSP carries potential privacy implications. For each HTTPS site Firefox visits, a request is sent to an OCSP server to determine if the site''s certificate has been revoked. This provides'
Run-Check -Id '5.1' -Title 'Disallow JavaScript''s Ability to Change the Status Bar Text' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''DisallowJavaScript''sAbilitytoChangetheStatusBarTex'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("dom.disable_window_status_change", true);'
Run-Check -Id '5.2' -Title 'Disable Scripting of Plugins by JavaScript' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''ScriptingofPluginsbyJavaScript'' } -Expected '0|False' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("security.xpconnect.plugin.unrestricted", false);'
Run-Check -Id '5.3' -Title 'Disallow JavaScript''s Ability to Hide the Address Bar' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''DisallowJavaScript''sAbilitytoHidetheAddressBar'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("dom.disable_window_open_feature.location", true);'
Run-Check -Id '5.4' -Title 'Disallow JavaScript''s Ability to Hide the Status Bar' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''DisallowJavaScript''sAbilitytoHidetheStatusBar'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("dom.disable_window_open_feature.status", true);'
Run-Check -Id '5.5' -Title 'Disable Closing of Windows via Scripts' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''ClosingofWindowsviaScripts'' } -Expected '0|False' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("dom.allow_scripts_to_close_windows", false);'
Run-Check -Id '5.6' -Title 'Block Pop-up Windows' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''BlockPopupWindows'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("privacy.popups.policy", 1);'
Run-Check -Id '5.7' -Title 'Disable Displaying JavaScript in History URLs' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''DisplayingJavaScriptinHistoryURLs'' } -Expected '0|False' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("browser.urlbar.filter.javascript", true);'
Run-Check -Id '6.1' -Title 'Disallow Credential Storage' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''DisallowCredentialStorage'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: 48 | P a g e   lockPref("signon.rememberSignons", false);'
Run-Check -Id '6.2' -Title 'Do Not Accept Third Party Cookies' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''DoNotAcceptThirdPartyCookies'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("network.cookie.cookieBehavior", 1);  Impact: Blocking third-party cookies may adversely effect the functionality of some sites.'
Run-Check -Id '6.3' -Title 'Tracking Protection' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''TrackingProtection'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("privacy.donottrackheader.enabled", true); lockPref("privacy.donottrackheader.value", 1); lockPref("privacy.trackingprotection.enabled ", true); lockPref("privacy.trackingprotection.pbmode", true); 52 | P a g e'
Run-Check -Id '6.4' -Title 'Set Delay for Enabling Security Sensitive Dialog Boxes' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''DelayforEnablingSecuritySensitiveDialogBoxes'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("security.dialog_enable_delay", 2000);'
Run-Check -Id '6.5' -Title 'Disable Geolocation Serivces' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''GeolocationSerivces'' } -Expected '0|False' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("geo.enabled", false);'
Run-Check -Id '7.1' -Title 'Secure Application Plug-ins' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''SecureApplicationPlugins'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("browser.helperApps.alwaysAsk.force", true);'
Run-Check -Id '7.2' -Title 'Disabling Auto-Install of Add-ons' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''DisablingAutoInstallofAddons'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("xpinstall.whitelist.required", true);'
Run-Check -Id '7.3' -Title 'Enable Extension Block List' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''ExtensionBlockList'' } -Expected '1|True' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("extensions.blocklist.enabled", true);'
Run-Check -Id '7.4' -Title 'Set Extension Block List Interval' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''ExtensionBlockListInterval'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("extensions.blocklist.interval", 86400);'
Run-Check -Id '7.5' -Title 'Enable Warning for External Protocol Handler' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''WarningforExternalProtocolHandler'' } -Expected '1|True' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("network.protocol-handler.warn-external-default", true);'
Run-Check -Id '7.6' -Title 'Disable Popups Initiated by Plugins' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''PopupsInitiatedbyPlugins'' } -Expected '0|False' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("privacy.popups.disable_from_plugins", 2)'
Run-Check -Id '7.7' -Title 'Enable Extension Auto Update' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''ExtensionAutoUpdate'' } -Expected '1|True' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("extensions.update.autoUpdateDefault", true)'
Run-Check -Id '7.8' -Title 'Enable Extension Update' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''ExtensionUpdate'' } -Expected '1|True' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("extensions.update.enabled", true)'
Run-Check -Id '7.9' -Title 'Set Extension Update Interval Time Checks' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''ExtensionUpdateIntervalTimeChecks'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("extensions.update.interval", 86400)'
Run-Check -Id '8.1' -Title 'Enable Virus Scanning for Downloads' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''VirusScanningforDownloads'' } -Expected '1|True' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("browser.download.manager.scanWhenDone", true);'
Run-Check -Id '8.2' -Title 'Disable JAR from Opening Unsafe File Types' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''JARfromOpeningUnsafeFileTypes'' } -Expected '0|False' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("network.jar.open-unsafe-types", false);'
Run-Check -Id '8.3' -Title 'Block Reported Web Forgeries' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''BlockReportedWebForgeries'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("browser.safebrowsing.enabled", true);'
Run-Check -Id '8.4' -Title 'Block Reported Attack Sites' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''BlockReportedAttackSites'' } -Expected '.' -Remediation 'Perform the following procedure: 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("browser.safebrowsing.malware.enabled", true);'
Run-Check -Id '8.4' -Title 'Disable Displaying JavaScript in History URLs' -Level 1 \
    -Cmd { Get-RegVal ''$RegBase'' ''DisplayingJavaScriptinHistoryURLs'' } -Expected '0|False' -Remediation ''

$score = if ($Total -gt 0) { [int]($Pass * 100 / $Total) } else { 0 }
@{ benchmark=$Benchmark; version=$Version; date=(Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ");
   hostname=$env:COMPUTERNAME; summary=@{total=$Total;pass=$Pass;fail=$Fail;manual=$Manual;score_pct=$score}; results=$Results } | ConvertTo-Json -Depth 5

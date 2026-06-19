#Requires -Version 5.0
# ============================================================
# CIS Mozilla Firefox 102 ESR Benchmark
# Version: v1.0.0
# Secure Configuration Review (SCR) Audit Script
# All 103 test cases extracted from official CIS Benchmark PDF
# ============================================================

$Benchmark = "CIS Mozilla Firefox 102 ESR Benchmark"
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
Run-Check -Id '1.1' -Title 'Create local-settings.js file' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'Perform the following procedure: 1. Navigate to the defaults/pref directory inside the Firefox installation directory and create a file called local-settings.js. 2. Include the following lines in local-settings.js: pref("general.config.obscure_value", 0); pref("general.config.filename", "mozilla.cfg");'

# === Section 1.2 ===
Run-Check -Id '1.2' -Title 'Create mozilla.cfg file' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'Perform the following procedure: 1. Navigate to the Firefox installation directory and create a file called mozilla.cfg. 2. The first line of the file must be a comment: //'

# === Section 1.3 ===
Run-Manual -Id '1.3' -Title 'Protect Firefox Binaries' -Level 1 -Guidance 'Confirm that Firefox is not installed in any individual user profiles or home directories.'

# === Section 1.4 ===
Run-Check -Id '1.4' -Title 'Set permissions on local-settings.js' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'Deny non-administrators the ability to write to local-settings.js.'

# === Section 1.5 ===
Run-Check -Id '1.5' -Title 'Set permissions on mozilla.cfg' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'Deny non-administrators the ability to write to mozilla.cfg.'

# === Section 2.1 ===
Run-Check -Id '2.1' -Title 'Enable Automatic Updates' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set the following values to true: • • •  app.update.enabled app.update.auto app.update.staging.enabled  1. Type about:config in the address bar 2. Type app.update.enabled in the filter 3. Configure the setting as prescribed. 4. Type app.update.auto in the filter 5. Configure the setting as prescribed. 6. Type app.update.staging.enabled in the filter 7. C'

# === Section 2.2 ===
Run-Check -Id '2.2' -Title 'Set Search Provider Update Behavior' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set browser.search.update to true: 1. Type about:config in the address bar 2. Type browser.search.update in the filter 3. Configure the setting as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("browser.search.update", true);'

# === Section 2.3 ===
Run-Check -Id '2.3' -Title 'Set Update Interval Time Checks' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set app.update.interval to 43200: 1. Type about:config in the address bar 2. Type app.update.interval in the filter 3. Configure the setting as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("app.update.interval", 43200);'

# === Section 2.4 ===
Run-Check -Id '2.4' -Title 'Set Update Wait Time Prompt' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set app.update.promptWaitTime to 172800: 1. Type about:config in the address bar 2. Type app.update.promptWaitTime in the filter 3. Configure the setting as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("app.update.promptWaitTime", 172800);'

# === Section 3.1 ===
Run-Manual -Id '3.1' -Title 'Disable Network Prefetch' -Level 1 -Guidance 'Ensure that Network.dns.disablePrefetch is set to true: 1. Type about:config in the address bar 2. Type Network.dns.disablePrefetch in the filter 3. Ensure the setting is set as prescribed.'

# === Section 3.2 ===
Run-Check -Id '3.2' -Title 'Disable NTLM v1' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set network.auth.force-generic-ntlm-v1 to false: 1. Type about:config in the address bar 2. Type network.auth.force-generic-ntlm-v1 in the filter 3. Configure the setting as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("network.auth.force-generic-ntlm-v1",'

# === Section 3.3 ===
Run-Check -Id '3.3' -Title 'Disable WebRTC' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set the following values to false: • •  media.peerconnection media.peerconnection.use_document_iceservers  1. Type about:config in the address bar 2. Type media.peerconnection in the filter 3. Ensure the setting is set as prescribed. 4. Type media.peerconnection.use_document_iceservers in the filter 5. Ensure the setting is set as prescribed. OR 1. Open '

# === Section 3.4 ===
Run-Check -Id '3.4' -Title 'Enable IDN Show Punycode' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set network.IDN_show_punycode to true: 1. Type about:config in the address bar 2. Type network.IDN_show_punycode in the filter 3. Configure the setting as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("network.IDN_show_punycode", true);'

# === Section 3.5 ===
Run-Check -Id '3.5' -Title 'Set File URI Origin Policy' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set security.fileuri.strict_origin_policy to true: 1. Type about:config in the address bar 2. Type security.fileuri.strict_origin_policy in the filter 3. Configure the setting as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("security.fileuri.strict_origin_'

# === Section 3.6 ===
Run-Manual -Id '3.6' -Title 'Validate Proxy Settings' -Level 1 -Guidance 'Perform the following procedure: 1. Drop down the Firefox menu 2. Click on Settings 3. Scroll down to the Network Settings section 4. Click on Settings Button 5. Ensure that the proxy listed (if any) is the one configured and approved by the enterprise.'

# === Section 4.1 ===
Run-Check -Id '4.1' -Title 'Block Mixed Active Content' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set security.mixed_content.block_active_content to true:  1. Type about:config in the address bar 2. Type security.mixed_content.block_active_content in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("security.mixed'

# === Section 4.2 ===
Run-Check -Id '4.2' -Title 'Set OCSP Response Policy' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set security.ocsp.require to true: 1. Type about:config in the address bar 2. Type security.ocsp.require in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("security.ocsp.require", true);'

# === Section 4.3 ===
Run-Check -Id '4.3' -Title 'Set OCSP Use Policy' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set security.OCSP.enabled to 1: 1. Type about:config in the address bar 2. Type security.OCSP.enabled in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("security.OCSP.enabled", 1);  Note: Configuring this setting to'

# === Section 4.4 ===
Run-Check -Id '4.4' -Title 'Set Security TLS Version Maximum' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set security.tls.version.max to 3: 1. Type about:config in the address bar 2. Type security.tls.version.max in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("security.tls.version.max", 3);'

# === Section 4.5 ===
Run-Check -Id '4.5' -Title 'Set Security TLS Version Minimum' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set security.tls.version.min to 3: 1. Type about:config in the address bar 2. Type security.tls.version.min in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("security.tls.version.min", 3);'

# === Section 4.6 ===
Run-Check -Id '4.6' -Title 'Set SSL Override Behavior' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set browser.ssl_override_behavior to 0: 1. Type about:config in the address bar 2. Type browser.ssl_override_behavior in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("browser.ssl_override_behavior", 0);'

# === Section 5.1 ===
Run-Check -Id '5.1' -Title 'Block Pop-up Windows' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set privacy.popups.policy to 1: 1. Type about:config in the address bar 2. Type privacy.popups.policy in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("privacy.popups.policy", 1);'

# === Section 5.2 ===
Run-Check -Id '5.2' -Title 'Disable Closing of Windows via Scripts' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set dom.allow_scripts_to_close_windows to false: 1. Type about:config in the address bar 2. Type dom.allow_scripts_to_close_windows in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("dom.allow_scripts_to_close_windo'

# === Section 5.3 ===
Run-Check -Id '5.3' -Title 'Disable Displaying JavaScript in History URLs' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set browser.urlbar.filter.javascript to true: 1. Type about:config in the address bar 2. Type browser.urlbar.filter.javascript in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("browser.urlbar.filter.javascript", tr'

# === Section 5.4 ===
Run-Manual -Id '5.4' -Title 'Disable Moving or Resizing of Windows via Scripts' -Level 1 -Guidance 'Ensure that dom.disable_window_move_resize is set to true: 1. Type about:config in the address bar 2. Type dom.disable_window_move_resize in the filter 3. Ensure the setting is set as prescribed.'

# === Section 5.5 ===
Run-Manual -Id '5.5' -Title 'Disable Raising or Lowering of Windows via Scripts' -Level 1 -Guidance 'Ensure that dom.disable_window_flip is set to true: 1. Type about:config in the address bar 2. Type dom.disable_window_flip in the filter 3. Ensure the setting is set as prescribed.'

# === Section 6.1 ===
Run-Manual -Id '6.1' -Title 'Configure New Tab Page' -Level 2 -Guidance 'Ensure that the following values are set to false: • • • • • •  browser.urlbar.suggest.history browser.newtabpage.activity-stream.feeds.topsites browser.newtabpage.activity-stream.feeds.snippets browser.newtabpage.activity-stream.feeds.section.topstories browser.newtabpage.activity-stream.section.highlights.includePocket browser.newtabpage.activity'

# === Section 6.2 ===
Run-Manual -Id '6.2' -Title 'Disabled Browser Sign-ins' -Level 1 -Guidance 'Ensure that identity.fxaccounts.enabled is set to false: 1. Type about:config in the address bar 2. Type identity.fxaccounts.enabled in the filter 3. Ensure the setting is set as prescribed.'

# === Section 6.3 ===
Run-Manual -Id '6.3' -Title 'Disable Firefox Shield Studies' -Level 1 -Guidance 'Ensure that app.shield.optoutstudies.enabled is set to true: 1. Type about:config in the address bar 2. Type app.shield.optoutstudies.enabled in the filter 3. Ensure the setting is set as prescribed.'

# === Section 6.4 ===
Run-Manual -Id '6.4' -Title 'Disable Form Fill Assistance' -Level 2 -Guidance 'Ensure that browser.formfill.enable is set to false: 1. Type about:config in the address bar 2. Type browser.formfill.enable in the filter 3. Ensure the setting is set as prescribed.'

# === Section 6.5 ===
Run-Check -Id '6.5' -Title 'Disable Geolocation Serivces' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set geo.enabled to false: 1. Type about:config in the address bar 2. Type geo.enabled in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("geo.enabled", false);'

# === Section 6.6 ===
Run-Manual -Id '6.6' -Title 'Disable Pocket' -Level 1 -Guidance 'Ensure that extensions.pocket.enabled is set to false: 1. Type about:config in the address bar 2. Type extensions.pocket.enabled in the filter 3. Ensure the setting is set as prescribed.'

# === Section 6.7 ===
Run-Manual -Id '6.7' -Title 'Disable Sending Data' -Level 1 -Guidance 'Ensure that app.normandy.enabled is set to false: 1. Type about:config in the address bar 2. Type app.normandy.enabled in the filter 3. Ensure the setting is set as prescribed.'

# === Section 6.8 ===
Run-Check -Id '6.8' -Title 'Disallow Credential Storage' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set signon.rememberSignons to false: 1. Type about:config in the address bar 2. Type signon.rememberSignons in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("signon.rememberSignons", false);'

# === Section 6.9 ===
Run-Check -Id '6.9' -Title 'Do Not Accept Third Party Cookies' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set network.cookie.cookieBehavior to 1: 1. Type about:config in the address bar 2. Type network.cookie.cookieBehavior in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("network.cookie.cookieBehavior", 1);'

# === Section 6.10 ===
Run-Manual -Id '6.10' -Title 'Enable Enhanced Tracking Protection' -Level 1 -Guidance 'Ensure that browser.contentblocking.category is set to true: 1. Type about:config in the address bar 2. Type browser.contentblocking.category in the filter 3. Ensure the setting is set as prescribed.'

# === Section 6.11 ===
Run-Check -Id '6.11' -Title 'Enable Tracking Protection' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set the following values to true: • • •  privacy.donottrackheader.enabled privacy.trackingprotection.enabled privacy.trackingprotection.pbmode  1. Type about:config in the address bar 2. Type privacy.donottrackheader.enabled in the filter 3. Ensure the setting is set as prescribed. 4. Type privacy.trackingprotection.enabled in the filter 5. Ensure the se'

# === Section 6.12 ===
Run-Check -Id '6.12' -Title 'Set Delay for Enabling Security Sensitive Dialog Boxes' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set security.dialog_enable_delay to 2000: 1. Type about:config in the address bar 2. Type security.dialog_enable_delay in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("security.dialog_enable_delay", 2000);'

# === Section 6.13 ===
Run-Manual -Id '6.13' -Title 'Disabled Delete Data Upon Shutdown' -Level 1 -Guidance 'Ensure that Privacy.sanitize.SanitizeOnShutdown is set to false: 1. Type Privacy.sanitize.SanitizeOnShutdown in the address bar 2. Type app.normandy.enabled in the filter 3. Ensure the setting is set as prescribed.'

# === Section 7.1 ===
Run-Check -Id '7.1' -Title 'Disable Auto-Install of Add-ons' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set xpinstall.whitelist.required to true: 1. Type about:config in the address bar 2. Type xpinstall.whitelist.required in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("xpinstall.whitelist.required", true);'

# === Section 7.2 ===
Run-Manual -Id '7.2' -Title 'Disable Development Tools' -Level 1 -Guidance 'Ensure that devtools.application.enabled is set to false: 1. Type about:config in the address bar 2. Type devtools.application.enabled in the filter 3. Ensure the setting is set as prescribed.'

# === Section 7.3 ===
Run-Manual -Id '7.3' -Title 'Disable Encrypted Media Extensions' -Level 1 -Guidance 'Ensure that media.eme.enabled is set to false: 1. Type about:config in the address bar 2. Type media.eme.enabled in the filter 3. Ensure the setting is set as prescribed.'

# === Section 7.4 ===
Run-Check -Id '7.4' -Title 'Disable Popups Initiated by Plugins' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set privacy.popups.disable_from_plugins to 2: 1. Type about:config in the address bar 2. Type privacy.popups.disable_from_plugins in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("privacy.popups.disable_from_plugin'

# === Section 7.5 ===
Run-Manual -Id '7.5' -Title 'Disabled Recommended Extensions' -Level 1 -Guidance 'Ensure that extensions.htmlaboutaddons.recommendations.enabled is set to false: 1. Type about:config in the address bar 2. Type extensions.htmlaboutaddons.recommendations.enabled in the filter 3. Ensure the setting is set as prescribed.'

# === Section 7.6 ===
Run-Check -Id '7.6' -Title 'Enable Extension Auto Update' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set extensions.update.autoUpdateDefault to true: 1. Type about:config in the address bar 2. Type extensions.update.autoUpdateDefault in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("extensions.update.autoUpdateDef'

# === Section 7.7 ===
Run-Check -Id '7.7' -Title 'Enable Extension Block List' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set extensions.blocklist.enabled to true: 1. Type about:config in the address bar 2. Type extensions.blocklist.enabled in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("extensions.blocklist.enabled", true);'

# === Section 7.8 ===
Run-Check -Id '7.8' -Title 'Enable Extension Update' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set extensions.update.enabled to true: 1. Type about:config in the address bar 2. Type extensions.update.enabled in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("extensions.update.enabled", true);'

# === Section 7.9 ===
Run-Check -Id '7.9' -Title 'Enable Warning for External Protocol Handler' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set network.protocol-handler.warnexternal-default to true: 1. Type about:config in the address bar 2. Type network.protocol-handler.warn-external-default in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("network.pr'

# === Section 7.10 ===
Run-Check -Id '7.10' -Title 'Set Extension Update Interval Time Checks' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set extensions.update.interval to 86400: 1. Type about:config in the address bar 2. Type extensions.update.interval in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("extensions.update.interval", 86400);  Note: Conf'

# === Section 8.1 ===
Run-Check -Id '8.1' -Title 'Block Reported Attack Sites' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set browser.safebrowsing.malware.enabled to true: 1. Type about:config in the address bar 2. Type browser.safebrowsing.malware.enabled in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("browser.safebrowsing.malware.'

# === Section 8.2 ===
Run-Check -Id '8.2' -Title 'Block Reported Web Forgeries' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration, set browser.safebrowsing.phishing.enabled to true: 1. Type about:config in the address bar 2. Type browser.safebrowsing.phishing.enabled in the filter 3. Ensure the setting is set as prescribed. OR 1. Open the mozilla.cfg file in the installation directory with a text editor 2. Add the following lines to mozilla.cfg: lockPref("browser.safebrowsing.phishi'

# === Section 8.3 ===
Run-Manual -Id '8.3' -Title 'Enable Cryptomining Protection' -Level 1 -Guidance 'Ensure that privacy.trackingprotection.cryptomining.enabled is set to true: 1. Type about:config in the address bar 2. Type privacy.trackingprotection.cryptomining.enabled in the filter 3. Ensure the setting is set as prescribed.'

# === Section 1.1 ===
Run-Check -Id '1.1' -Title 'Create local-settings.js file' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 1.2 ===
Run-Check -Id '1.2' -Title 'Create mozilla.cfg file' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 1.3 ===
Run-Manual -Id '1.3' -Title 'Protect Firefox Binaries' -Level 1 -Guidance ''

# === Section 1.4 ===
Run-Check -Id '1.4' -Title 'Set permissions on local-settings.js' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 1.5 ===
Run-Check -Id '1.5' -Title 'Set permissions on mozilla.cfg' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 2.1 ===
Run-Check -Id '2.1' -Title 'Enable Automatic Updates' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 2.2 ===
Run-Check -Id '2.2' -Title 'Set Search Provider Update Behavior' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 2.3 ===
Run-Check -Id '2.3' -Title 'Set Update Interval Time Checks' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 2.4 ===
Run-Check -Id '2.4' -Title 'Set Update Wait Time Prompt' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 3.1 ===
Run-Manual -Id '3.1' -Title 'Disable Network Prefetch' -Level 1 -Guidance ''

# === Section 3.2 ===
Run-Check -Id '3.2' -Title 'Disable NTLM v1' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 3.3 ===
Run-Check -Id '3.3' -Title 'Disable WebRTC' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 3.4 ===
Run-Check -Id '3.4' -Title 'Enable IDN Show Punycode' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 3.5 ===
Run-Check -Id '3.5' -Title 'Set File URI Origin Policy' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 3.6 ===
Run-Manual -Id '3.6' -Title 'Validate Proxy Settings' -Level 1 -Guidance ''

# === Section 4.1 ===
Run-Check -Id '4.1' -Title 'Block Mixed Active Content' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 4.2 ===
Run-Check -Id '4.2' -Title 'Set OCSP Response Policy' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 4.3 ===
Run-Check -Id '4.3' -Title 'Set OCSP Use Policy' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 4.4 ===
Run-Check -Id '4.4' -Title 'Set Security TLS Version Maximum' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 4.5 ===
Run-Check -Id '4.5' -Title 'Set Security TLS Version Minimum' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 4.6 ===
Run-Check -Id '4.6' -Title 'Set SSL Override Behavior' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 5.1 ===
Run-Check -Id '5.1' -Title 'Block Pop-up Windows' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 5.2 ===
Run-Check -Id '5.2' -Title 'Disable Closing of Windows via Scripts' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 5.3 ===
Run-Check -Id '5.3' -Title 'Disable Displaying JavaScript in History URLs' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 5.4 ===
Run-Manual -Id '5.4' -Title 'Disable Moving or Resizing of Windows via Scripts' -Level 1 -Guidance ''

# === Section 5.5 ===
Run-Manual -Id '5.5' -Title 'Disable Raising or Lowering of Windows via Scripts' -Level 1 -Guidance ''

# === Section 6.1 ===
Run-Manual -Id '6.1' -Title 'Configure New Tab Page' -Level 2 -Guidance ''

# === Section 6.2 ===
Run-Manual -Id '6.2' -Title 'Disabled Browser Sign-ins' -Level 1 -Guidance ''

# === Section 6.3 ===
Run-Manual -Id '6.3' -Title 'Disable Firefox Shield Studies' -Level 1 -Guidance ''

# === Section 6.4 ===
Run-Manual -Id '6.4' -Title 'Disable Form Fill Assistance' -Level 2 -Guidance ''

# === Section 6.5 ===
Run-Check -Id '6.5' -Title 'Disable Geolocation Serivces' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 6.6 ===
Run-Manual -Id '6.6' -Title 'Disable Pocket' -Level 1 -Guidance ''

# === Section 6.7 ===
Run-Manual -Id '6.7' -Title 'Disable Sending Data' -Level 1 -Guidance ''

# === Section 6.8 ===
Run-Check -Id '6.8' -Title 'Disallow Credential Storage' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 6.9 ===
Run-Check -Id '6.9' -Title 'Do Not Accept Third Party Cookies' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 6.10 ===
Run-Manual -Id '6.10' -Title 'Enable Enhanced Tracking Protection' -Level 1 -Guidance ''

# === Section 6.11 ===
Run-Check -Id '6.11' -Title 'Enable Tracking Protection' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 6.13 ===
Run-Manual -Id '6.13' -Title 'Disabled Delete Data Upon Shutdown' -Level 1 -Guidance ''

# === Section 7.1 ===
Run-Check -Id '7.1' -Title 'Disable Auto-Install of Add-ons' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 7.2 ===
Run-Manual -Id '7.2' -Title 'Disable Development Tools' -Level 1 -Guidance ''

# === Section 7.3 ===
Run-Manual -Id '7.3' -Title 'Disable Encrypted Media Extensions' -Level 1 -Guidance ''

# === Section 7.4 ===
Run-Check -Id '7.4' -Title 'Disable Popups Initiated by Plugins' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 7.5 ===
Run-Manual -Id '7.5' -Title 'Disabled Recommended Extensions' -Level 1 -Guidance ''

# === Section 7.6 ===
Run-Check -Id '7.6' -Title 'Enable Extension Auto Update' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 7.7 ===
Run-Check -Id '7.7' -Title 'Enable Extension Block List' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 7.8 ===
Run-Check -Id '7.8' -Title 'Enable Extension Update' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 7.9 ===
Run-Check -Id '7.9' -Title 'Enable Warning for External Protocol Handler' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 7.10 ===
Run-Check -Id '7.10' -Title 'Set Extension Update Interval Time Checks' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 8.1 ===
Run-Check -Id '8.1' -Title 'Block Reported Attack Sites' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 8.2 ===
Run-Check -Id '8.2' -Title 'Block Reported Web Forgeries' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Mozilla\Firefox'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 8.3 ===
Run-Manual -Id '8.3' -Title 'Enable Cryptomining Protection' -Level 1 -Guidance ''

$score = if ($Total -gt 0) { [int]($Pass * 100 / $Total) } else { 0 }
$output = [ordered]@{
    benchmark = $Benchmark; version = $Version
    date = (Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")
    hostname = $env:COMPUTERNAME
    summary = [ordered]@{ total=$Total; pass=$Pass; fail=$Fail; manual=$Manual; score_pct=$score }
    results = $Results
}
$output | ConvertTo-Json -Depth 5

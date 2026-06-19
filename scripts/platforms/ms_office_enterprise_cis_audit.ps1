#Requires -Version 5.0
# ============================================================
# CIS Microsoft Office Enterprise Benchmark
# Version: v1.2.0
# Secure Configuration Review (SCR) Audit Script
# All 69 test cases extracted from official CIS Benchmark PDF
# ============================================================

$Benchmark = "CIS Microsoft Office Enterprise Benchmark"
$Version = "v1.2.0"
$RegBase = "HKCU:\SOFTWARE\Policies\Microsoft\Office"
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
Run-Check -Id '1.1.4.1.6' -Title 'Ensure ''Local Machine Zone Lockdown Security'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''LocalMachineZoneLockdownSecurity'' -EA SilentlyContinue | Select-Object -ExpandProperty ''LocalMachineZoneLockdownSecurity'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.4.1.14' -Title 'Ensure ''Scripted Window Security Restrictions'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''ScriptedWindowSecurityRestrictions'' -EA SilentlyContinue | Select-Object -ExpandProperty ''ScriptedWindowSecurityRestrictions'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.5.2' -Title 'Ensure ''Hide option to enable or disable updates'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Hideoptiontoenableordisableupdates'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Hideoptiontoenableordisableupdates'' } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 1.3 ===
Run-Check -Id '1.3.2' -Title 'Ensure ''Restrict legacy JScript execution for Office'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''RestrictlegacyJScriptexecutionforOffice'' -EA SilentlyContinue | Select-Object -ExpandProperty ''RestrictlegacyJScriptexecutionforOffice'' } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 2.1 ===
Run-Check -Id '2.1.4.2' -Title 'Ensure ''Do not prompt to convert older databases'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Donotprompttoconvertolderdatabases'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Donotprompttoconvertolderdatabases'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 2.2 ===
Run-Check -Id '2.2.4.7.2.13' -Title 'Ensure ''Trust access to Visual Basic Project'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''TrustaccesstoVisualBasicProject'' -EA SilentlyContinue | Select-Object -ExpandProperty ''TrustaccesstoVisualBasicProject'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 2.3 ===
Run-Check -Id '2.3.22.3' -Title 'Ensure ''Control Blogging'' is set to ''Enabled: All Blogging Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''ControlBlogging'' -EA SilentlyContinue | Select-Object -ExpandProperty ''ControlBlogging'' } \
    -Expected 'Enabled: All Blogging Disabled' \
    -Remediation ''
Run-Check -Id '2.3.27.3.4' -Title 'Ensure ''Allow mix of policy and user locations'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Allowmixofpolicyanduserlocations'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Allowmixofpolicyanduserlocations'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 2.5 ===
Run-Check -Id '2.5.1.5.1' -Title 'Ensure ''Automatically download attachments'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Automaticallydownloadattachments'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Automaticallydownloadattachments'' } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '2.5.10.8.1.2.2' -Title 'Ensure ''Prevent publishing to a DAV server'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''PreventpublishingtoaDAVserver'' -EA SilentlyContinue | Select-Object -ExpandProperty ''PreventpublishingtoaDAVserver'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '2.5.10.8.1.2.3' -Title 'Ensure ''Prevent publishing to Office.com'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''PreventpublishingtoOffice.com'' -EA SilentlyContinue | Select-Object -ExpandProperty ''PreventpublishingtoOffice.com'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '2.5.10.8.4.3' -Title 'Ensure ''Junk E-mail protection level'' is set to ''Enabled: High''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''JunkE-mailprotectionlevel'' -EA SilentlyContinue | Select-Object -ExpandProperty ''JunkE-mailprotectionlevel'' } \
    -Expected 'Enabled: High' \
    -Remediation ''
Run-Check -Id '2.5.14.2.2' -Title 'Ensure ''Do not display ''Publish to GAL'' button'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Donotdisplay'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Donotdisplay'' } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 2.6 ===
Run-Check -Id '2.6.6.6.2.7' -Title 'Ensure ''Trust Access to Visual Basic Project'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''TrustAccesstoVisualBasicProject'' -EA SilentlyContinue | Select-Object -ExpandProperty ''TrustAccesstoVisualBasicProject'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 2.11 ===
Run-Check -Id '2.11.8.7.2.9' -Title 'Ensure ''Trust access to Visual Basic Project'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''TrustaccesstoVisualBasicProject'' -EA SilentlyContinue | Select-Object -ExpandProperty ''TrustaccesstoVisualBasicProject'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 1.1 ===
Run-Check -Id '1.1.4.1.1' -Title 'Ensure ''Add-on Management'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft'' -Name ''Internet'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Internet'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to ``Enabled: check all applications'': Computer Configuration\Administrative Templates\Microsoft Office 2016 (Machine)\Security Settings\IE Security\Add-on Management'
Run-Check -Id '1.1.4.1.2' -Title 'Ensure ''Bind to object'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft'' -Name ''Internet'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Internet'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: check all applications: Computer Configuration\Administrative Templates\Microsoft Office 2016 (Machine)\Security Settings\IE Security\Bind to Object'
Run-Check -Id '1.1.4.1.5' -Title 'Ensure ''Information Bar'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft'' -Name ''Internet'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Internet'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: check all applications: Computer Configuration\Administrative Templates\Microsoft Office 2016 (Machine)\Security Settings\IE Security\Information Bar'
Run-Check -Id '1.1.4.1.8' -Title 'Ensure ''Navigate URL'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft'' -Name ''Internet'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Internet'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: check all applications: Computer Configuration\Administrative Templates\Microsoft Office 2016 (Machine)\Security Settings\IE Security\Navigate URL'
Run-Check -Id '1.1.4.1.11' -Title 'Ensure ''Restrict ActiveX Install'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft'' -Name ''Internet'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Internet'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Check all applications: Computer Configuration\Administrative Templates\Microsoft Office 2016 (Machine)\Security Settings\IE Security\Restrict ActiveX Install'
Run-Check -Id '1.1.4.1.12' -Title 'Ensure ''Restrict File Download'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft'' -Name ''Internet'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Internet'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Check all applications: Computer Configuration\Administrative Templates\Microsoft Office 2016 (Machine)\Security Settings\IE Security\Restrict File Download'
Run-Check -Id '1.1.4.1.13' -Title 'Ensure ''Saved from URL'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft'' -Name ''Internet'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Internet'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Check all applications: Computer Configuration\Administrative Templates\Microsoft Office 2016 (Machine)\Security Settings\IE Security\Saved from URL'
Run-Check -Id '1.1.5.1' -Title 'Ensure ''Enable Automatic Updates'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Policies\Microsoft\office\16.0\common'' -Name ''officeupdat'' -EA SilentlyContinue | Select-Object -ExpandProperty ''officeupdat'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled. Computer Configuration\Administrative Templates\Microsoft Office 2016 (Machine)\Updates\Enable Automatic Updates'

# === Section 2.1 ===
Run-Check -Id '2.1.1.4.1.1' -Title 'Ensure ''Underline hyperlinks'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Underlinehyperlinks'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Underlinehyperlinks'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled. User Configuration\Administrative Templates\Microsoft Access 2016\Application Settings\Web Options...\General\Underline hyperlinks'
Run-Check -Id '2.1.5.1' -Title 'Ensure ''Modal Trust Decision Only'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''ModalTrustDecisionOnly'' -EA SilentlyContinue | Select-Object -ExpandProperty ''ModalTrustDecisionOnly'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled. User Configuration\Administrative Templates\Microsoft Access 2016\Tools | Security\Modal Trust Decision Only'

# === Section 2.2 ===
Run-Check -Id '2.2.4.6.2' -Title 'Ensure ''Disable AutoRepublish'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''DisableAutoRepublish'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisableAutoRepublish'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: User Configuration\Administrative Templates\Microsoft Excel 2016\Excel Options\Save\Disable AutoRepublish'
Run-Check -Id '2.2.4.7.5' -Title 'Ensure ''Turn off file validation'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Turnofffilevalidation'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Turnofffilevalidation'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled. User Configuration\Administrative Templates\Microsoft Excel 2016\Excel Options\Security\Turn Off File Validation'

# === Section 2.3 ===
Run-Check -Id '2.3.38.1.1' -Title 'Ensure ''Improve Proofing Tools'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''ImproveProofingTools'' -EA SilentlyContinue | Select-Object -ExpandProperty ''ImproveProofingTools'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: User Configuration\Administrative Templates\Microsoft Office 2016\Tools | Options | Spelling\Proofing Data Collection\Improve Proofing Tools'

# === Section 2.5 ===
Run-Check -Id '2.5.1.2.3' -Title 'Ensure ''Enable RPC encryption'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''EnableRPCencryption'' -EA SilentlyContinue | Select-Object -ExpandProperty ''EnableRPCencryption'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: User Configuration\Administrative Templates\Microsoft Outlook 2016\Account Settings\Exchange\Enable RPC encryption'
Run-Check -Id '2.5.1.6.3' -Title 'Ensure ''Turn off RSS feature'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''TurnoffRSSfeature'' -EA SilentlyContinue | Select-Object -ExpandProperty ''TurnoffRSSfeature'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: User Configuration\Administrative Templates\Microsoft Outlook 2016\Account Settings\RSS Feeds\Turn Off RSS Feature'
Run-Check -Id '2.5.9.2.1' -Title 'Ensure ''PST Null Data on Delete'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''PSTNullDataonDelete'' -EA SilentlyContinue | Select-Object -ExpandProperty ''PSTNullDataonDelete'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: User Configuration\Administrative Templates\Microsoft Outlook 2016\Miscellaneous\PST Settings\PST Null Data on Delete'
Run-Check -Id '2.5.10.4.2.2' -Title 'Ensure ''Plain Text Options'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''PlainTextOptions'' -EA SilentlyContinue | Select-Object -ExpandProperty ''PlainTextOptions'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: User Configuration\Administrative Templates\Microsoft Outlook 2016\Outlook Options\Mail Format\Internet Formatting\Plain text options'
Run-Check -Id '2.5.10.6.1.5' -Title 'Ensure ''Use Unicode format when dragging email message to file system'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''UseUnicodeformatwhendraggingemailmessagetofilesystem'' -EA SilentlyContinue | Select-Object -ExpandProperty ''UseUnicodeformatwhendraggingemailmessagetofilesystem'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: User Configuration\Administrative Templates\Microsoft Outlook 2016\Outlook Options\Other\Advanced\Use Unicode format when dragging e-mail message to file system'
Run-Check -Id '2.5.10.6.3' -Title 'Ensure ''Make Outlook the default program for Email, Contacts, and Calendar'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''MakeOutlookthedefaultprogramforEmail,Contacts,andCalendar'' -EA SilentlyContinue | Select-Object -ExpandProperty ''MakeOutlookthedefaultprogramforEmail,Contacts,andCalendar'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: User Configuration\Administrative Templates\Microsoft Outlook 2016\Outlook Options\Other\Make Outlook the default program for E-mail, Contacts, and Calendar'
Run-Check -Id '2.5.10.8.4.2' -Title 'Ensure ''Hide Junk Mail UI'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''HideJunkMailUI'' -EA SilentlyContinue | Select-Object -ExpandProperty ''HideJunkMailUI'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: User Configuration\Administrative Templates\Microsoft Outlook 2016\Outlook Options\Preferences\Junk E-mail\Hide Junk Mail UI'
Run-Check -Id '2.5.14.1.2' -Title 'Ensure ''Block Trusted Zones'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''BlockTrustedZones'' -EA SilentlyContinue | Select-Object -ExpandProperty ''BlockTrustedZones'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: User Configuration\Administrative Templates\Microsoft Outlook 2016\Security\Automatic Picture Download Settings\Block Trusted Zones'
Run-Check -Id '2.5.14.2.1.2' -Title 'Ensure ''Missing CRLs'' is set to ''Enabled: Error''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''MissingCRLs'' -EA SilentlyContinue | Select-Object -ExpandProperty ''MissingCRLs'' } \
    -Expected 'Enabled: Error' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Error. User Configuration\Administrative Templates\Microsoft Outlook 2016\Security\Cryptography\Signature Status dialog box\Missing CRLs'
Run-Check -Id '2.5.14.4.1' -Title 'Ensure ''Allow hyperlinks in suspected phishing email messages'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Allowhyperlinksinsuspectedphishingemailmessages'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Allowhyperlinksinsuspectedphishingemailmessages'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: User Configuration\Administrative Templates\Microsoft Outlook 2016\Security\Trust Center\Allow hyperlinks in suspected phishing e-mail messages'

# === Section 2.6 ===
Run-Check -Id '2.6.5.2' -Title 'Ensure ''Disable Slide Update'' is set to ''Enabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''DisableSlideUpdate'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisableSlideUpdate'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: User Configuration\Administrative Templates\Microsoft PowerPoint 2016\Miscellaneous\Disable Slide Update'
Run-Check -Id '2.6.6.6.6' -Title 'Ensure ''Turn off file validation'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Turnofffilevalidation'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Turnofffilevalidation'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled. User Configuration\Administrative Templates\Microsoft PowerPoint 2016\PowerPoint Options\Security\Turn off file validation'

# === Section 2.11 ===
Run-Check -Id '2.11.8.3.1' -Title 'Ensure ''Hidden text'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Hiddentext'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Hiddentext'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled. User Configuration\Administrative Templates\Microsoft Word 2016\Word Options\Display\Hidden text'
Run-Check -Id '2.11.8.7.4' -Title 'Ensure ''Turn off file validation'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Turnofffilevalidation'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Turnofffilevalidation'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled. User Configuration\Administrative Templates\Microsoft Word 2016\Word Options\Security\Turn off file validation'

# === Section 1.1 ===
Run-Check -Id '1.1.4.1.1' -Title 'Ensure ''Add-on Management'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Add-onManagement'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Add-onManagement'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.4.1.2' -Title 'Ensure ''Bind to object'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Bindtoobject'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Bindtoobject'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.4.1.5' -Title 'Ensure ''Information Bar'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''InformationBar'' -EA SilentlyContinue | Select-Object -ExpandProperty ''InformationBar'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.4.1.8' -Title 'Ensure ''Navigate URL'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''NavigateURL'' -EA SilentlyContinue | Select-Object -ExpandProperty ''NavigateURL'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.4.1.11' -Title 'Ensure ''Restrict ActiveX Install'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''RestrictActiveXInstall'' -EA SilentlyContinue | Select-Object -ExpandProperty ''RestrictActiveXInstall'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.4.1.12' -Title 'Ensure ''Restrict File Download'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''RestrictFileDownload'' -EA SilentlyContinue | Select-Object -ExpandProperty ''RestrictFileDownload'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '1.1.4.1.13' -Title 'Ensure ''Saved from URL'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''SavedfromURL'' -EA SilentlyContinue | Select-Object -ExpandProperty ''SavedfromURL'' } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 2.1 ===
Run-Check -Id '2.1.1.4.1.1' -Title 'Ensure ''Underline hyperlinks'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Underlinehyperlinks'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Underlinehyperlinks'' } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 2.2 ===
Run-Check -Id '2.2.4.6.2' -Title 'Ensure ''Disable AutoRepublish'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''DisableAutoRepublish'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisableAutoRepublish'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '2.2.4.7.5' -Title 'Ensure ''Turn off file validation'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Turnofffilevalidation'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Turnofffilevalidation'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 2.3 ===
Run-Check -Id '2.3.38.1.1' -Title 'Ensure ''Improve Proofing Tools'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''ImproveProofingTools'' -EA SilentlyContinue | Select-Object -ExpandProperty ''ImproveProofingTools'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 2.5 ===
Run-Check -Id '2.5.1.2.3' -Title 'Ensure ''Enable RPC encryption'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''EnableRPCencryption'' -EA SilentlyContinue | Select-Object -ExpandProperty ''EnableRPCencryption'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '2.5.1.6.3' -Title 'Ensure ''Turn off RSS feature'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''TurnoffRSSfeature'' -EA SilentlyContinue | Select-Object -ExpandProperty ''TurnoffRSSfeature'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '2.5.9.2.1' -Title 'Ensure ''PST Null Data on Delete'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''PSTNullDataonDelete'' -EA SilentlyContinue | Select-Object -ExpandProperty ''PSTNullDataonDelete'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '2.5.10.4.2.2' -Title 'Ensure ''Plain Text Options'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''PlainTextOptions'' -EA SilentlyContinue | Select-Object -ExpandProperty ''PlainTextOptions'' } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '2.5.10.6.3' -Title 'Ensure ''Make Outlook the default program for Email, Contacts, and Calendar'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''MakeOutlookthedefaultprogramforEmail,Contacts,andCalendar'' -EA SilentlyContinue | Select-Object -ExpandProperty ''MakeOutlookthedefaultprogramforEmail,Contacts,andCalendar'' } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 5 ===
Run-Check -Id '5' -Title 'Ensure ''Restrict upload method'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Restrictuploadmethod'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Restrictuploadmethod'' } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 2.5 ===
Run-Check -Id '2.5.10.8.3.1' -Title 'Ensure ''Read e-mail as plain text'' is set to ''Enabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Reade-mailasplaintext'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Reade-mailasplaintext'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '2.5.10.8.4.2' -Title 'Ensure ''Hide Junk Mail UI'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''HideJunkMailUI'' -EA SilentlyContinue | Select-Object -ExpandProperty ''HideJunkMailUI'' } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '2.5.14.1.2' -Title 'Ensure ''Block Trusted Zones'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''BlockTrustedZones'' -EA SilentlyContinue | Select-Object -ExpandProperty ''BlockTrustedZones'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '2.5.14.2.1.2' -Title 'Ensure ''Missing CRLs'' is set to ''Enabled: Error''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''MissingCRLs'' -EA SilentlyContinue | Select-Object -ExpandProperty ''MissingCRLs'' } \
    -Expected 'Enabled: Error' \
    -Remediation ''
Run-Check -Id '2.5.14.4.1' -Title 'Ensure ''Allow hyperlinks in suspected phishing email messages'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Allowhyperlinksinsuspectedphishingemailmessages'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Allowhyperlinksinsuspectedphishingemailmessages'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 2.6 ===
Run-Check -Id '2.6.5.2' -Title 'Ensure ''Disable Slide Update'' is set to ''Enabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''DisableSlideUpdate'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DisableSlideUpdate'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '2.6.6.6.6' -Title 'Ensure ''Turn off file validation'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Turnofffilevalidation'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Turnofffilevalidation'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 2.11 ===
Run-Check -Id '2.11.8.3.1' -Title 'Ensure ''Hidden text'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Hiddentext'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Hiddentext'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '2.11.8.7.2.6' -Title 'Ensure ''Dynamic Data Exchange'' is set to ''Disabled'' ' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''DynamicDataExchange'' -EA SilentlyContinue | Select-Object -ExpandProperty ''DynamicDataExchange'' } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '2.11.8.7.4' -Title 'Ensure ''Turn off file validation'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKCU:\SOFTWARE\Policies\Microsoft\Office'' -Name ''Turnofffilevalidation'' -EA SilentlyContinue | Select-Object -ExpandProperty ''Turnofffilevalidation'' } \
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

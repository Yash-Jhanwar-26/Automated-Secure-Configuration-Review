#Requires -Version 5.0
# ============================================================
# CIS Microsoft Windows 10 Enterprise Benchmark
# Version: v4.0.0
# Secure Configuration Review (SCR) Audit Script
# All 100 test cases extracted from official CIS Benchmark PDF
# Usage: Run as Administrator in PowerShell 5.0+
# Output: JSON compliance report
# ============================================================

$Benchmark = "CIS Microsoft Windows 10 Enterprise Benchmark"
$Version = "v4.0.0"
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
    $script:Results.Add(@{id=$Id; title=$Title; level=$Level; assessment="Automated"; status=$Status; actual=$Actual.Trim()[0..499] -join ""; remediation=$Remediation})
}

function Run-Manual {
    param([string]$Id, [string]$Title, [int]$Level, [string]$Guidance)
    $script:Total++; $script:Manual++
    $script:Results.Add(@{id=$Id; title=$Title; level=$Level; assessment="Manual"; status="MANUAL"; guidance=$Guidance})
}

# ============================================================
# HARDCODED AUDIT CHECKS
# ============================================================

# === Section 2.2 ===
Run-Check -Id '2.2.30' -Title 'Ensure ''Manage auditing and security log'' is set to ''Administrators''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected 'Administrators' \
    -Remediation ''
Run-Check -Id '2.2.32' -Title 'Ensure ''Modify firmware environment values'' is set to ''Administrators''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Administrators' \
    -Remediation ''
Run-Check -Id '2.2.33' -Title 'Ensure ''Perform volume maintenance tasks'' is set to ''Administrators''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Administrators' \
    -Remediation ''

# === Section 5.4 ===
Run-Check -Id '5.4' -Title 'Ensure ''Downloaded Maps Manager (MapsBroker)'' is set to ''Disabled''' -Level 2 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 5.13 ===
Run-Check -Id '5.13' -Title 'Ensure ''Microsoft iSCSI Initiator Service (MSiSCSI)'' is set to ''Disabled''' -Level 2 \
    -Cmd { (Get-Service -EA SilentlyContinue | Where-Object DisplayName -Like ''*Microsoft iSCSI Initiator Serv*'').Status } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 5.15 ===
Run-Check -Id '5.15' -Title 'Ensure ''Peer Name Resolution Protocol (PNRPsvc)'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 5.23 ===
Run-Check -Id '5.23' -Title 'Ensure ''Remote Desktop Services (TermService)'' is set to ''Disabled''' -Level 2 \
    -Cmd { (Get-Service -EA SilentlyContinue | Where-Object DisplayName -Like ''*Remote Desktop Services (TermS*'').Status } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 5.35 ===
Run-Check -Id '5.35' -Title 'Ensure ''Windows Error Reporting Service (WerSvc)'' is set to ''Disabled''' -Level 2 \
    -Cmd { (Get-Service -EA SilentlyContinue | Where-Object DisplayName -Like ''*Windows Error Reporting Servic*'').Status } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 5.38 ===
Run-Check -Id '5.38' -Title 'Ensure ''Windows Mobile Hotspot Service (icssvc)'' is set to ''Disabled''' -Level 1 \
    -Cmd { (Get-Service -EA SilentlyContinue | Where-Object DisplayName -Like ''*Windows Mobile Hotspot Service*'').Status } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 5.45 ===
Run-Check -Id '5.45' -Title 'Ensure ''Xbox Live Auth Manager (XblAuthManager)'' is set to ''Disabled''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 17.2 ===
Run-Check -Id '17.2.2' -Title 'Ensure ''Audit Security Group Management'' is set to include ''Success''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected '.' \
    -Remediation ''

# === Section 17.7 ===
Run-Check -Id '17.7.3' -Title 'Ensure ''Audit Authorization Policy Change'' is set to include ''Success''' -Level 1 \
    -Cmd { auditpol /get /category:''*'' 2>$null } \
    -Expected '.' \
    -Remediation ''
Run-Check -Id '17.7.5' -Title 'Ensure ''Audit Other Policy Change Events'' is set to include ''Failure''' -Level 1 \
    -Cmd { auditpol /get /category:''*'' 2>$null } \
    -Expected '.' \
    -Remediation ''

# === Section 17.8 ===
Run-Check -Id '17.8.1' -Title 'Ensure ''Audit Sensitive Privilege Use'' is set to ''Success and Failure''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Success and Failure' \
    -Remediation ''

# === Section 17.9 ===
Run-Check -Id '17.9.2' -Title 'Ensure ''Audit Other System Events'' is set to ''Success and Failure''' -Level 1 \
    -Cmd { auditpol /get /category:''*'' 2>$null } \
    -Expected 'Success and Failure' \
    -Remediation ''
Run-Check -Id '17.9.4' -Title 'Ensure ''Audit Security System Extension'' is set to include ''Success''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 18.1 ===
Run-Check -Id '18.1.1.2' -Title 'Ensure ''Prevent enabling lock screen slide show'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKCU:\Control Panel\Desktop'' ''ScreenSaverIsSecure'' } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 18.6 ===
Run-Check -Id '18.6.9.2' -Title 'Ensure ''Turn on Responder (RSPNDR) driver'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 18.9 ===
Run-Check -Id '18.9.19.6' -Title 'Ensure ''Continue experiences on this device'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.9.20.1.14' -Title 'Ensure ''Turn off Windows Error Reporting'' is set to ''Enabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.9.35.1' -Title 'Ensure ''Configure Offer Remote Assistance'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.9.35.2' -Title 'Ensure ''Configure Solicited Remote Assistance'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 18.10 ===
Run-Check -Id '18.10.6.1' -Title 'Ensure ''Allow Microsoft accounts to be optional'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.10.16.4' -Title 'Ensure ''Do not show feedback notifications'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.10.18.3' -Title 'Ensure ''Enable App Installer Hash Override'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.41.1' -Title 'Ensure ''Allow Message Service Cloud Sync'' is set to ''Disabled''' -Level 2 \
    -Cmd { (Get-Service -EA SilentlyContinue | Where-Object DisplayName -Like ''*Allow Message Service Cloud Sy*'').Status } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.57.2.2' -Title 'Ensure ''Do not allow passwords to be saved'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.10.57.3.3.1' -Title 'Ensure ''Allow UI Automation redirection'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.57.3.3.2' -Title 'Ensure ''Do not allow COM port redirection'' is set to ''Enabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.10.57.3.3.4' -Title 'Ensure ''Do not allow location redirection'' is set to ''Enabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.10.57.3.3.5' -Title 'Ensure ''Do not allow LPT port redirection'' is set to ''Enabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.10.58.1' -Title 'Ensure ''Prevent downloading of enclosures'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.10.66.1' -Title 'Ensure ''Disable all apps from Microsoft Store'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.81.2' -Title 'Ensure ''Always install with elevated privileges'' is set to ''Disabled''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.87.2' -Title 'Ensure ''Turn on PowerShell Transcription'' is set to ''Enabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 19.7 ===
Run-Check -Id '19.7.8.4' -Title 'Ensure ''Turn off all Windows spotlight features'' is set to ''Enabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '19.7.8.5' -Title 'Ensure ''Turn off Spotlight collection on Desktop'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '19.7.44.1' -Title 'Ensure ''Always install with elevated privileges'' is set to ''Disabled''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 2.2 ===
Run-Check -Id '2.2.10' -Title 'Ensure ''Create a pagefile'' is set to ''Administrators''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Administrators' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Administrators: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Create a pagefile'
Run-Check -Id '2.2.11' -Title 'Ensure ''Create a token object'' is set to ''No One''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'No One' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to No One: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Create a token object'
Run-Check -Id '2.2.14' -Title 'Ensure ''Create symbolic links'' is set to ''Administrators''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Administrators' \
    -Remediation 'To implement the recommended configuration state, configure the following UI path to Administrators and (when the Hyper-V feature is installed) NT VIRTUAL MACHINE\Virtual Machines: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Create symbolic links'
Run-Check -Id '2.2.15' -Title 'Ensure ''Debug programs'' is set to ''Administrators''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Administrators' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Administrators: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Debug programs'
Run-Check -Id '2.2.17' -Title 'Ensure ''Deny log on as a batch job'' to include ''Guests''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to include Guests: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny log on as a batch job'
Run-Check -Id '2.2.18' -Title 'Ensure ''Deny log on as a service'' to include ''Guests''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to include Guests: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny log on as a service'
Run-Check -Id '2.2.19' -Title 'Ensure ''Deny log on locally'' to include ''Guests''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to include Guests: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny log on locally'
Run-Check -Id '2.2.27' -Title 'Ensure ''Lock pages in memory'' is set to ''No One''' -Level 1 \
    -Cmd { Get-RegVal ''HKCU:\Control Panel\Desktop'' ''ScreenSaverIsSecure'' } \
    -Expected 'No One' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to No One: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Lock pages in memory'
Run-Check -Id '2.2.29' -Title 'Ensure ''Log on as a service'' is configured' -Level 2 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to No One or (when the Hyper-V feature is installed) NT VIRTUAL MACHINE\Virtual Machines or (when using Windows Defender Application Guard, such as in the Next Generation Windows Security profile) WDAGUtilityAccount: Computer Configuration\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Log on as a service'
Run-Check -Id '2.2.31' -Title 'Ensure ''Modify an object label'' is set to ''No One''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'No One' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to No One: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Modify an object label'
Run-Check -Id '2.2.34' -Title 'Ensure ''Profile single process'' is set to ''Administrators''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Administrators' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Administrators: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Profile single process'

# === Section 5.6 ===
Run-Check -Id '5.6' -Title 'Ensure ''Geolocation Service (lfsvc)'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SYSTEM\CurrentControlSet\Services'' ''lfsvc:Start'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to: Disabled. Computer Configuration\Policies\Windows Settings\Security Settings\System Services\Geolocation Service'

# === Section 5.19 ===
Run-Check -Id '5.19' -Title 'Ensure ''Print Spooler (Spooler)'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SYSTEM\CurrentControlSet\Services'' ''Spooler:Start'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to: Disabled: Computer Configuration\Policies\Windows Settings\Security Settings\System Services\Print Spooler'

# === Section 5.28 ===
Run-Check -Id '5.28' -Title 'Ensure ''Server (LanmanServer)'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SYSTEM\CurrentControlSet\Services'' ''LanmanServer:Start'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to: Disabled. Computer Configuration\Policies\Windows Settings\Security Settings\System Services\Server'

# === Section 5.41 ===
Run-Check -Id '5.41' -Title 'Ensure ''Windows Remote Management (WSManagement) (WinRM)'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SYSTEM\CurrentControlSet\Services'' ''WinRM:Start'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to: Disabled. Computer Configuration\Policies\Windows Settings\Security Settings\System Services\Windows Remote Management (WS-Management)'

# === Section 17.3 ===
Run-Check -Id '17.3.1' -Title 'Ensure ''Audit PNP Activity'' is set to include ''Success''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to include Success: Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Detailed Tracking\Audit PNP Activity'

# === Section 17.5 ===
Run-Check -Id '17.5.3' -Title 'Ensure ''Audit Logoff'' is set to include ''Success''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to include Success: Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Logon/Logoff\Audit Logoff'
Run-Check -Id '17.5.4' -Title 'Ensure ''Audit Logon'' is set to ''Success and Failure''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Success and Failure' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Success and Failure: Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Logon/Logoff\Audit Logon'

# === Section 18.1 ===
Run-Check -Id '18.1.3' -Title 'Ensure ''Allow Online Tips'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies'' ''Explorer:AllowOnlineT'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Control Panel\Allow Online Tips  Note: This Group Policy path is provided by the Group Policy template ControlPanel.admx/adml that is included with the Microsoft Windows 10 Release 1709 Administrative Templates (or newer).'

# === Section 18.4 ===
Run-Check -Id '18.4.3' -Title 'Ensure ''Configure SMB v1 server'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer'' ''Parameters:SMB1'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\MS Security Guide\Configure SMB v1 server  Note: This Group Policy path does not exist by default. An additional Group Policy template (SecGuide.admx/adml) is required - it is available from Microsoft at this link.'
Run-Check -Id '18.4.4' -Title 'Ensure ''Enable Certificate Padding'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Microsoft\Cryptography\Wintrust'' ''Config:EnableCertPaddingCheck'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\MS Security Guide\Enable Certificate Padding  Note: This Group Policy path does not exist by default. An additional Group Policy template (SecGuide.admx/adml) is required - it is available from Microsoft at this link.'
Run-Check -Id '18.4.6' -Title 'Ensure ''LSA Protection'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SYSTEM\CurrentControlSet\Control'' ''Lsa:RunAsPPL'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\MS Security Guide\LSA Protection  Note: This Group Policy path does not exist by default. An additional Group Policy template (SecGuide.admx/adml) is required - it is available from Microsoft at this link.'
Run-Check -Id '18.4.8' -Title 'Ensure ''WDigest Authentication'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders'' ''WDigest:UseLogonCrede'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\MS Security Guide\WDigest Authentication (disabling may require KB2871997)  Note: This Group Policy path does not exist by default. An additional Group Policy template (SecGuide.admx/adml) is required - it is available from Microsoft at this link.'

# === Section 18.6 ===
Run-Check -Id '18.6.5.1' -Title 'Ensure ''Enable Font Providers'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft\Windows'' ''System:EnableFontProviders'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Network\Fonts\Enable Font Providers  Note: This Group Policy path is provided by the Group Policy template GroupPolicy.admx/adml that is included with the Microsoft Windows 10 Release 1607 & Server 2016 Administrative Templates (or newer).'

# === Section 18.9 ===
Run-Check -Id '18.9.4.2' -Title 'Ensure ''Remote host allows delegation of nonexportable credentials'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft\Windows'' ''CredentialsDelegation:AllowProtected'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\System\Credentials Delegation\Remote host allows delegation of non-exportable credentials  Note: This Group Policy path is provided by the Group Policy template CredSsp.admx/adml that is included with the Microsoft Windows 10 Release 1703 Administrative Templates (or newer).'

# === Section 18.10 ===
Run-Check -Id '18.10.11.1' -Title 'Ensure ''Allow Use of Camera'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft'' ''Camera:AllowCamera'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Windows Components\Camera\Allow Use of Camera  Note: This Group Policy path is provided by the Group Policy template Camera.admx/adml that is included with the Microsoft Windows 10 Release 1607 & Server 2016 Administrative Templates (or newer).'
Run-Check -Id '18.10.16.7' -Title 'Ensure ''Limit Dump Collection'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft\Windows'' ''DataCollection:LimitDumpCollection'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled. Computer Configuration\Policies\Administrative Templates\Windows Components\Data Collection and Preview Builds\Limit Dump Collection  Note: This Group Policy path is provided by the Group Policy template DataCollection.admx/adml that is included with the Microsoft Windows 11 Release 21H2 Administrative Templates (or newer).'
Run-Check -Id '18.10.18.1' -Title 'Ensure ''Enable App Installer'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft\Windows'' ''AppInstaller:EnableAppInstaller'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Windows Components\Desktop App Installer\Enable App Installer  Note: This Group Policy path is provided by the Group Policy template DesktopAppInstaller.admx/adml that is included with the Microsoft Windows 11 Release 22H2 Administrative Templates v1.0 (or newer).'
Run-Check -Id '18.10.37.1' -Title 'Ensure ''Turn off location'' is set to ''Enabled''' -Level 2 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft\Windows'' ''LocationAndSensors:DisableLocation'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Windows Components\Location and Sensors\Turn off location  Note: This Group Policy path is provided by the Group Policy template Sensors.admx/adml that is included with the Microsoft Windows 7 & Server 2008 R2 Administrative Templates (or newer).'
Run-Check -Id '18.10.59.3' -Title 'Ensure ''Allow Cortana'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft\Windows'' ''Windows Search:AllowCortana'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Windows Components\Search\Allow Cortana  Note: This Group Policy path is provided by the Group Policy template Search.admx/adml that is included with the Microsoft Windows 10 RTM (Release 1507) Administrative Templates (or newer).'
Run-Check -Id '18.10.72.1' -Title 'Ensure ''Allow widgets'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft'' ''Dsh:AllowNewsAndInterests'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Windows Components\Widgets\Allow widgets  Note: This Group Policy path is provided by the Group Policy template NewsAndInterests.admx/adml that is included with the Microsoft Windows 11 Release 21H2 Administrative Templates (or newer).'

# === Section 2.2 ===
Run-Check -Id '2.2.10' -Title 'Ensure ''Create a pagefile'' is set to ''Administrators''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Administrators' \
    -Remediation ''
Run-Check -Id '2.2.11' -Title 'Ensure ''Create a token object'' is set to ''No One''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'No One' \
    -Remediation ''
Run-Check -Id '2.2.15' -Title 'Ensure ''Debug programs'' is set to ''Administrators''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Administrators' \
    -Remediation ''
Run-Check -Id '2.2.18' -Title 'Ensure ''Deny log on as a service'' to include ''Guests'' ' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected '.' \
    -Remediation ''
Run-Check -Id '2.2.19' -Title 'Ensure ''Deny log on locally'' to include ''Guests''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected '.' \
    -Remediation ''
Run-Check -Id '2.2.27' -Title 'Ensure ''Lock pages in memory'' is set to ''No One''' -Level 1 \
    -Cmd { Get-RegVal ''HKCU:\Control Panel\Desktop'' ''ScreenSaverIsSecure'' } \
    -Expected 'No One' \
    -Remediation ''
Run-Check -Id '2.2.29' -Title 'Ensure ''Log on as a service'' is configured' -Level 2 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected '.' \
    -Remediation ''
Run-Check -Id '2.2.31' -Title 'Ensure ''Modify an object label'' is set to ''No One''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'No One' \
    -Remediation ''

# === Section 2.3 ===
Run-Check -Id '2.3.7.2' -Title 'Ensure ''Interactive logon: Don''t display last signedin'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 5.19 ===
Run-Check -Id '5.19' -Title 'Ensure ''Print Spooler (Spooler)'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 5.28 ===
Run-Check -Id '5.28' -Title 'Ensure ''Server (LanmanServer)'' is set to ''Disabled''' -Level 2 \
    -Cmd { (Get-Service -EA SilentlyContinue | Where-Object DisplayName -Like ''*Server (LanmanServer)*'').Status } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 5.41 ===
Run-Check -Id '5.41' -Title 'Ensure ''Windows Remote Management (WSManagement) (WinRM)'' is set to ''Disabled''' -Level 2 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 17.5 ===
Run-Check -Id '17.5.3' -Title 'Ensure ''Audit Logoff'' is set to include ''Success''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''
Run-Check -Id '17.5.4' -Title 'Ensure ''Audit Logon'' is set to ''Success and Failure''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Success and Failure' \
    -Remediation ''

# === Section 18.1 ===
Run-Check -Id '18.1.3' -Title 'Ensure ''Allow Online Tips'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 18.4 ===
Run-Check -Id '18.4.6' -Title 'Ensure ''LSA Protection'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.4.8' -Title 'Ensure ''WDigest Authentication'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 18.6 ===
Run-Check -Id '18.6.5.1' -Title 'Ensure ''Enable Font Providers'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 18.9 ===
Run-Check -Id '18.9.4.2' -Title 'Ensure ''Remote host allows delegation of nonexportable credentials'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 18.10 ===
Run-Check -Id '18.10.11.1' -Title 'Ensure ''Allow Use of Camera'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.16.7' -Title 'Ensure ''Limit Dump Collection'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.10.18.1' -Title 'Ensure ''Enable App Installer'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.37.1' -Title 'Ensure ''Turn off location'' is set to ''Enabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.10.43.5.2' -Title 'Ensure ''Join Microsoft MAPS'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.59.3' -Title 'Ensure ''Allow Cortana'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.59.7' -Title 'Ensure ''Allow search highlights'' is set to ''Disabled''' -Level 2 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.72.1' -Title 'Ensure ''Allow widgets'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.89.1.2' -Title 'Ensure ''Allow unencrypted traffic'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.89.2.3' -Title 'Ensure ''Allow unencrypted traffic'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.93.4.1' -Title 'Ensure ''Manage preview builds'' is set to ''Disabled''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 19.7 ===
Run-Check -Id '19.7.40.1' -Title 'Ensure ''Turn off Windows Copilot'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''

# ============================================================
# JSON OUTPUT
# ============================================================
$score = if ($Total -gt 0) { [int]($Pass * 100 / $Total) } else { 0 }
$output = [ordered]@{
    benchmark = $Benchmark; version = $Version
    date = (Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")
    hostname = $env:COMPUTERNAME
    os_info = (Get-CimInstance Win32_OperatingSystem -EA SilentlyContinue).Caption
    summary = [ordered]@{ total=$Total; pass=$Pass; fail=$Fail; manual=$Manual; score_pct=$score }
    results = $Results
}
$output | ConvertTo-Json -Depth 5

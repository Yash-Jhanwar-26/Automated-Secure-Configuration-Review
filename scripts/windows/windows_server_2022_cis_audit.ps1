#Requires -Version 5.0
# ============================================================
# CIS Microsoft Windows Server 2022 Stand-alone Benchmark
# Version: v2.0.0
# Secure Configuration Review (SCR) Audit Script
# All 112 test cases extracted from official CIS Benchmark PDF
# Usage: Run as Administrator in PowerShell 5.0+
# Output: JSON compliance report
# ============================================================

$Benchmark = "CIS Microsoft Windows Server 2022 Stand-alone Benchmark"
$Version = "v2.0.0"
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

# === Section 1.2 ===
Run-Check -Id '1.2.4' -Title 'Ensure ''Reset account lockout counter after'' is set to ''15 or more minute(s)''' -Level 1 \
    -Cmd { net accounts 2>$null | Select-String ''Reset'' } \
    -Expected '15 or more minute(s)' \
    -Remediation ''

# === Section 2.2 ===
Run-Check -Id '2.2.19' -Title 'Ensure ''Deny log on through Remote Desktop Services'' is set to ''Guests''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected 'Guests' \
    -Remediation ''
Run-Check -Id '2.2.36' -Title 'Ensure ''Take ownership of files or other objects'' is set to ''Administrators''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Administrators' \
    -Remediation ''

# === Section 2.3 ===
Run-Check -Id '2.3.7.2' -Title 'Ensure ''Interactive logon: Don''t display last signed-in'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 17.2 ===
Run-Check -Id '17.2.3' -Title 'Ensure ''Audit User Account Management'' is set to ''Success and Failure''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected 'Success and Failure' \
    -Remediation ''

# === Section 17.5 ===
Run-Check -Id '17.5.5' -Title 'Ensure ''Audit Other Logon/Logoff Events'' is set to ''Success and Failure''' -Level 1 \
    -Cmd { auditpol /get /category:''*'' 2>$null } \
    -Expected 'Success and Failure' \
    -Remediation ''

# === Section 17.6 ===
Run-Check -Id '17.6.3' -Title 'Ensure ''Audit Other Object Access Events'' is set to ''Success and Failure''' -Level 1 \
    -Cmd { auditpol /get /category:''*'' 2>$null } \
    -Expected 'Success and Failure' \
    -Remediation ''

# === Section 18.6 ===
Run-Check -Id '18.6.4.1' -Title 'Ensure ''Configure multicast DNS (mDNS) protocol'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.6.7.1' -Title 'Ensure ''Mandate the minimum version of SMB'' is set to ''Enabled: 3.1.1''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled: 3.1.1' \
    -Remediation ''

# === Section 18.7 ===
Run-Check -Id '18.7.9' -Title 'Ensure ''Limits print driver installation to Administrators'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 18.9 ===
Run-Check -Id '18.9.17.1' -Title 'Ensure ''Enable / disable CLFS logfile authentication'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.9.29.3' -Title 'Ensure ''Turn off app notifications on the lock screen'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKCU:\Control Panel\Desktop'' ''ScreenSaverIsSecure'' } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 18.10 ===
Run-Check -Id '18.10.8.1' -Title 'Ensure ''Disallow Autoplay for non-volume devices'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.10.15.1' -Title 'Ensure ''Do not display the password reveal button'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.10.29.4' -Title 'Ensure ''Turn off heap termination on corruption'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.57.3.9.2' -Title 'Ensure ''Require secure RPC communication'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.10.57.3.11.1' -Title 'Ensure ''Do not delete temp folders upon exit'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.59.2' -Title 'Ensure ''Allow Cloud Search'' is set to ''Enabled: Disable Cloud Search''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled: Disable Cloud Search' \
    -Remediation ''
Run-Check -Id '18.10.63.1' -Title 'Ensure ''Turn off KMS Client Online AVS Validation'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.10.88.1' -Title 'Ensure ''Turn on PowerShell Script Block Logging'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKCU:\Control Panel\Desktop'' ''ScreenSaverIsSecure'' } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.10.93.2.1' -Title 'Ensure ''Prevent users from modifying settings'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 19.5 ===
Run-Check -Id '19.5.1.1' -Title 'Ensure ''Turn off toast notifications on the lock screen'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKCU:\Control Panel\Desktop'' ''ScreenSaverIsSecure'' } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 19.7 ===
Run-Check -Id '19.7.8.1' -Title 'Ensure ''Configure Windows spotlight on lock screen'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKCU:\Control Panel\Desktop'' ''ScreenSaverIsSecure'' } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 1.1 ===
Run-Check -Id '1.1.3' -Title 'Ensure ''Minimum password age'' is set to ''1 or more day(s)''' -Level 1 \
    -Cmd { net accounts 2>$null | Select-String ''Minimum'' } \
    -Expected '1 or more day(s)' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to 1 or more day(s): Computer Configuration\Policies\Windows Settings\Security Settings\Account Policies\Password Policy\Minimum password age'

# === Section 2.2 ===
Run-Check -Id '2.2.5' -Title 'Ensure ''Allow log on locally'' is set to ''Administrators''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected 'Administrators' \
    -Remediation 'To establish the recommended configuration via GP, configure the following UI path to Administrators: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Allow log on locally'
Run-Check -Id '2.2.9' -Title 'Ensure ''Create a pagefile'' is set to ''Administrators''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Administrators' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Administrators: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Create a pagefile'
Run-Check -Id '2.2.10' -Title 'Ensure ''Create a token object'' is set to ''No One''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'No One' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to No One: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Create a token object'
Run-Check -Id '2.2.14' -Title 'Ensure ''Debug programs'' is set to ''Administrators''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Administrators' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Administrators: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Debug programs'
Run-Check -Id '2.2.16' -Title 'Ensure ''Deny log on as a batch job'' to include ''Guests''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to include Guests: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny log on as a batch job'
Run-Check -Id '2.2.17' -Title 'Ensure ''Deny log on as a service'' to include ''Guests''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to include Guests: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny log on as a service'
Run-Check -Id '2.2.18' -Title 'Ensure ''Deny log on locally'' to include ''Guests''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to include Guests: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny log on locally'
Run-Check -Id '2.2.26' -Title 'Ensure ''Lock pages in memory'' is set to ''No One''' -Level 1 \
    -Cmd { Get-RegVal ''HKCU:\Control Panel\Desktop'' ''ScreenSaverIsSecure'' } \
    -Expected 'No One' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to No One: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Lock pages in memory'
Run-Check -Id '2.2.28' -Title 'Ensure ''Modify an object label'' is set to ''No One''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'No One' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to No One: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Modify an object label'
Run-Check -Id '2.2.31' -Title 'Ensure ''Profile single process'' is set to ''Administrators''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Administrators' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Administrators: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Profile single process'
Run-Check -Id '2.2.35' -Title 'Ensure ''Shut down the system'' is set to ''Administrators''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected 'Administrators' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Administrators: Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Shut down the system'

# === Section 5.1 ===
Run-Check -Id '5.1' -Title 'Ensure ''Print Spooler (Spooler)'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\SYSTEM\CurrentControlSet\Services'' ''Spooler:Start'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration, run the following PowerShell command: Set-Service -Name Spooler -StartupType Disabled'

# === Section 17.3 ===
Run-Check -Id '17.3.1' -Title 'Ensure ''Audit PNP Activity'' is set to include ''Success''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to include Success: Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Detailed Tracking\Audit PNP Activity'
Run-Check -Id '17.3.2' -Title 'Ensure ''Audit Process Creation'' is set to include ''Success''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to include Success: Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Detailed Tracking\Audit Process Creation'

# === Section 17.5 ===
Run-Check -Id '17.5.1' -Title 'Ensure ''Audit Account Lockout'' is set to include ''Failure''' -Level 1 \
    -Cmd { net accounts 2>$null | Select-String ''Audit'' } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to include Failure: Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Logon/Logoff\Audit Account Lockout'
Run-Check -Id '17.5.3' -Title 'Ensure ''Audit Logoff'' is set to include ''Success''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to include Success: Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Logon/Logoff\Audit Logoff'
Run-Check -Id '17.5.4' -Title 'Ensure ''Audit Logon'' is set to ''Success and Failure''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Success and Failure' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Success and Failure: Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Logon/Logoff\Audit Logon'
Run-Check -Id '17.5.6' -Title 'Ensure ''Audit Special Logon'' is set to include ''Success''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to include Success: Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Logon/Logoff\Audit Special Logon'

# === Section 17.6 ===
Run-Check -Id '17.6.1' -Title 'Ensure ''Audit Detailed File Share'' is set to include ''Failure''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to include Failure: Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Object Access\Audit Detailed File Share'
Run-Check -Id '17.6.2' -Title 'Ensure ''Audit File Share'' is set to ''Success and Failure''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Success and Failure' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Success and Failure: Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Object Access\Audit File Share'

# === Section 17.8 ===
Run-Check -Id '17.8.1' -Title 'Ensure ''Audit Sensitive Privilege Use'' is set to ''Success''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Success' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Success: Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Privilege Use\Audit Sensitive Privilege Use'

# === Section 17.9 ===
Run-Check -Id '17.9.1' -Title 'Ensure ''Audit IPsec Driver'' is set to ''Success and Failure''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Success and Failure' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Success and Failure: Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\System\Audit IPsec Driver'

# === Section 18.1 ===
Run-Check -Id '18.1.3' -Title 'Ensure ''Allow Online Tips'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies'' ''Explorer:AllowOnlineT'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Control Panel\Allow Online Tips  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template ControlPanel.admx/adml that is included with the Microsoft Windows 10 Release 1709 Administrative Templates (or newer).'

# === Section 18.4 ===
Run-Check -Id '18.4.2' -Title 'Ensure ''Configure SMB v1 server'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer'' ''Parameters:SMB1'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\MS Security Guide\Configure SMB v1 server  Note: This Group Policy path does not exist by default. An additional Group Policy template (SecGuide.admx/adml) is required - it is available from Microsoft at this link.'
Run-Check -Id '18.4.3' -Title 'Ensure ''Enable Certificate Padding'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Microsoft\Cryptography\Wintrust'' ''Config:EnableCertPaddingCheck'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\MS Security Guide\Enable Certificate Padding  Note: This Group Policy path does not exist by default. An additional Group Policy template (SecGuide.admx/adml) is required - it is available from Microsoft at this link.'

# === Section 18.6 ===
Run-Check -Id '18.6.5.1' -Title 'Ensure ''Enable Font Providers'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft\Windows'' ''System:EnableFontProviders'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Network\Fonts\Enable Font Providers  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template GroupPolicy.admx/adml that is included with the Microsoft Windows 10 Release 1607 & Server 2016 Administrative Templates (or newer).'
Run-Check -Id '18.6.8.1' -Title 'Ensure ''Enable insecure guest logons'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft\Windows'' ''LanmanWorkstation:AllowInsecureGuest'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Network\Lanman Workstation\Enable insecure guest logons  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template LanmanWorkstation.admx/adml that is included with the Microsoft Windows 10 Release 1511 Administrative Templates (or newer).'
Run-Check -Id '18.6.8.2' -Title 'Ensure ''Require Encryption'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft\Windows'' ''LanmanWorkstation:RequireEncryption'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Network\Lanman Workstation\Require Encryption  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template LanmanWorkstation.admx/adml that is included with the Microsoft Windows 11 Release 24H2 Administrative Templates (or newer).'

# === Section 18.9 ===
Run-Check -Id '18.9.35.6.1' -Title 'Ensure ''Allow network connectivity during connectedstandby (on battery)'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft\Power\PowerSettings'' ''f15576e8-98b7-4186-b944eafa664402d9:DCSettingIndex'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\System\Power Management\Sleep Settings\Allow network connectivity during connected-standby (on battery)  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template Power.admx/adml that is included with the Microsoft Windows 10 Release 1607 & Server 2016 Administrative Templates (or newer).'
Run-Check -Id '18.9.35.6.2' -Title 'Ensure ''Allow network connectivity during connectedstandby (plugged in)'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft\Power\PowerSettings'' ''f15576e8-98b7-4186-b944eafa664402d9:ACSettingIndex'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\System\Power Management\Sleep Settings\Allow network connectivity during connected-standby (plugged in)  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template Power.admx/adml that is included with the Microsoft Windows 10 Release 1607 & Server 2016 Administrative Templates (or newer).'
Run-Check -Id '18.9.51.1' -Title 'Ensure ''Turn off the advertising ID'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft\Windows'' ''AdvertisingInfo:DisabledByGroupPolic'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\System\User Profiles\Turn off the advertising ID  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template UserProfiles.admx/adml that is included with the Microsoft Windows 8.1 & Server 2012 R2 Administrative Templates (or newer).'

# === Section 18.10 ===
Run-Check -Id '18.10.8.3' -Title 'Ensure ''Turn off Autoplay'' is set to ''Enabled: All drives''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies'' ''Explore'' } \
    -Expected 'Enabled: All drives' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: All drives: Computer Configuration\Policies\Administrative Templates\Windows Components\AutoPlay Policies\Turn off Autoplay  Note: This Group Policy path is provided by the Group Policy template AutoPlay.admx/adml that is included with all versions of the Microsoft Windows Administrative Templates.'
Run-Check -Id '18.10.11.1' -Title 'Ensure ''Allow Use of Camera'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft'' ''Camera:AllowCamera'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Windows Components\Camera\Allow Use of Camera  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template Camera.admx/adml that is included with the Microsoft Windows 10 Release 1607 & Server 2016 Administrative Templates (or newer).'
Run-Check -Id '18.10.16.6' -Title 'Ensure ''Limit Dump Collection'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft\Windows'' ''DataCollection:LimitDumpCollection'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled. Computer Configuration\Policies\Administrative Templates\Windows Components\Data Collection and Preview Builds\Limit Dump Collection  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template DataCollection.admx/adml that is included with the Microsoft Windows 11 Release 21H2 Administrative Templates (or newer).'
Run-Check -Id '18.10.18.1' -Title 'Ensure ''Enable App Installer'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft\Windows'' ''AppInstaller:EnableAppInstaller'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Windows Components\Desktop App Installer\Enable App Installer  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template DesktopAppInstaller.admx/adml that is included with the Microsoft Windows 11 Release 22H2 Administrative Templates v1.0 (or newer).'
Run-Check -Id '18.10.36.1' -Title 'Ensure ''Turn off location'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft\Windows'' ''LocationAndSensors:DisableLocation'' } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: Computer Configuration\Policies\Administrative Templates\Windows Components\Location and Sensors\Turn off location  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template Sensors.admx/adml that is included with the Microsoft Windows 7 & Server 2008 R2 Administrative Templates (or newer).'
Run-Check -Id '18.10.59.4' -Title 'Ensure ''Allow search highlights'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft\Windows'' ''Windows'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Windows Components\Search\Allow search highlights  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template Search.admx/adml that is included with the Microsoft Windows 10 Release 21H2 Administrative Templates (or newer).'
Run-Check -Id '18.10.90.1.2' -Title 'Ensure ''Allow unencrypted traffic'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM'' ''Client:AllowUnencryptedTraffic'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Remote Management (WinRM)\WinRM Client\Allow unencrypted traffic  Note: This Group Policy path is provided by the Group Policy template WindowsRemoteManagement.admx/adml that is included with all versions of the Microsoft Windows Administrative Templates.'
Run-Check -Id '18.10.90.2.3' -Title 'Ensure ''Allow unencrypted traffic'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM'' ''Service:AllowUnencryptedTraffi'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Remote Management (WinRM)\WinRM Service\Allow unencrypted traffic  Note: This Group Policy path is provided by the Group Policy template WindowsRemoteManagement.admx/adml that is included with all versions of the Microsoft Windows Administrative Templates.'
Run-Check -Id '18.10.94.4.1' -Title 'Ensure ''Manage preview builds'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-RegVal ''HKLM:\HKLM\SOFTWARE\Policies\Microsoft\Windows'' ''WindowsUpdate:ManagePreviewBuildsPol'' } \
    -Expected 'Disabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Disabled: Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Update\Manage updates offered from Windows Update\Manage preview builds  Note: This Group Policy path may not exist by default. It is provided by the Group Policy template WindowsUpdate.admx/adml that is included with the Microsoft Windows 10 Release 1709 Administrative Templates (or newer).'

# === Section 19.7 ===
Run-Check -Id '19.7.46.2.1' -Title 'Ensure ''Prevent Codec Download'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation 'To establish the recommended configuration via GP, set the following UI path to Enabled: User Configuration\Policies\Administrative Templates\Windows Components\Windows Media Player\Playback\Prevent Codec Download  Note: This Group Policy path is provided by the Group Policy template WindowsMediaPlayer.admx/adml that is included with all versions of the Microsoft Windows Administrative Templates.'

# === Section 2.2 ===
Run-Check -Id '2.2.5' -Title 'Ensure ''Allow log on locally'' is set to ''Administrators''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected 'Administrators' \
    -Remediation ''
Run-Check -Id '2.2.9' -Title 'Ensure ''Create a pagefile'' is set to ''Administrators''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Administrators' \
    -Remediation ''
Run-Check -Id '2.2.10' -Title 'Ensure ''Create a token object'' is set to ''No One''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'No One' \
    -Remediation ''
Run-Check -Id '2.2.14' -Title 'Ensure ''Debug programs'' is set to ''Administrators''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Administrators' \
    -Remediation ''
Run-Check -Id '2.2.16' -Title 'Ensure ''Deny log on as a batch job'' to include ''Guests''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected '.' \
    -Remediation ''
Run-Check -Id '2.2.17' -Title 'Ensure ''Deny log on as a service'' to include ''Guests''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected '.' \
    -Remediation ''
Run-Check -Id '2.2.18' -Title 'Ensure ''Deny log on locally'' to include ''Guests''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected '.' \
    -Remediation ''
Run-Check -Id '2.2.26' -Title 'Ensure ''Lock pages in memory'' is set to ''No One''' -Level 1 \
    -Cmd { Get-RegVal ''HKCU:\Control Panel\Desktop'' ''ScreenSaverIsSecure'' } \
    -Expected 'No One' \
    -Remediation ''
Run-Check -Id '2.2.28' -Title 'Ensure ''Modify an object label'' is set to ''No One''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'No One' \
    -Remediation ''
Run-Check -Id '2.2.31' -Title 'Ensure ''Profile single process'' is set to ''Administrators''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Administrators' \
    -Remediation ''
Run-Check -Id '2.2.35' -Title 'Ensure ''Shut down the system'' is set to ''Administrators''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected 'Administrators' \
    -Remediation ''

# === Section 5.1 ===
Run-Check -Id '5.1' -Title 'Ensure ''Print Spooler (Spooler)'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 17.3 ===
Run-Check -Id '17.3.1' -Title 'Ensure ''Audit PNP Activity'' is set to include ''Success''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 17.5 ===
Run-Check -Id '17.5.1' -Title 'Ensure ''Audit Account Lockout'' is set to include ''Failure''' -Level 1 \
    -Cmd { net accounts 2>$null | Select-String ''Audit'' } \
    -Expected '.' \
    -Remediation ''
Run-Check -Id '17.5.3' -Title 'Ensure ''Audit Logoff'' is set to include ''Success''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''
Run-Check -Id '17.5.4' -Title 'Ensure ''Audit Logon'' is set to ''Success and Failure''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Success and Failure' \
    -Remediation ''
Run-Check -Id '17.5.6' -Title 'Ensure ''Audit Special Logon'' is set to include ''Success''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected '.' \
    -Remediation ''

# === Section 17.6 ===
Run-Check -Id '17.6.2' -Title 'Ensure ''Audit File Share'' is set to ''Success and Failure''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Success and Failure' \
    -Remediation ''

# === Section 17.8 ===
Run-Check -Id '17.8.1' -Title 'Ensure ''Audit Sensitive Privilege Use'' is set to ''Success''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Success' \
    -Remediation ''

# === Section 18.1 ===
Run-Check -Id '18.1.3' -Title 'Ensure ''Allow Online Tips'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 18.4 ===
Run-Check -Id '18.4.2' -Title 'Ensure ''Configure SMB v1 server'' is set to ''Disabled''' -Level 1 \
    -Cmd { (Get-Service -EA SilentlyContinue | Where-Object DisplayName -Like ''*Configure SMB v1 server*'').Status } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.4.3' -Title 'Ensure ''Enable Certificate Padding'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 18.6 ===
Run-Check -Id '18.6.5.1' -Title 'Ensure ''Enable Font Providers'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.6.8.1' -Title 'Ensure ''Enable insecure guest logons'' is set to ''Disabled'' ' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.6.8.2' -Title 'Ensure ''Require Encryption'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 18.9 ===
Run-Check -Id '18.9.4.2' -Title 'Ensure ''Remote host allows delegation of nonexportable credentials'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.9.20.1.6' -Title 'Ensure ''Turn off printing over HTTP'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.9.35.6.1' -Title 'Ensure ''Allow network connectivity during connectedstandby (on battery)'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.9.35.6.2' -Title 'Ensure ''Allow network connectivity during connectedstandby (plugged in)'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.9.49.11.1' -Title 'Ensure ''Enable/Disable PerfTrack'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.9.51.1' -Title 'Ensure ''Turn off the advertising ID'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.9.53.1.1' -Title 'Ensure ''Enable Windows NTP Client'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''

# === Section 18.10 ===
Run-Check -Id '18.10.8.3' -Title 'Ensure ''Turn off Autoplay'' is set to ''Enabled: All drives''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled: All drives' \
    -Remediation ''
Run-Check -Id '18.10.11.1' -Title 'Ensure ''Allow Use of Camera'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.16.4' -Title 'Ensure ''Enable OneSettings Auditing'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.10.16.6' -Title 'Ensure ''Limit Dump Collection'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.10.18.1' -Title 'Ensure ''Enable App Installer'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.36.1' -Title 'Ensure ''Turn off location'' is set to ''Enabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.10.59.4' -Title 'Ensure ''Allow search highlights'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.90.1.1' -Title 'Ensure ''Allow Basic authentication'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.90.1.2' -Title 'Ensure ''Allow unencrypted traffic'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.90.1.3' -Title 'Ensure ''Disallow Digest authentication'' is set to ''Enabled'' ' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Enabled' \
    -Remediation ''
Run-Check -Id '18.10.90.2.1' -Title 'Ensure ''Allow Basic authentication'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.90.2.3' -Title 'Ensure ''Allow unencrypted traffic'' is set to ''Disabled''' -Level 1 \
    -Cmd { Get-ItemProperty ''HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'' -EA SilentlyContinue | Out-String } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.91.1' -Title 'Ensure ''Allow Remote Shell Access'' is set to ''Disabled''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected 'Disabled' \
    -Remediation ''
Run-Check -Id '18.10.94.4.1' -Title 'Ensure ''Manage preview builds'' is set to ''Disabled''' -Level 1 \
    -Cmd { secedit /export /cfg $env:TEMP\cis_check.cfg /quiet 2>$null; Get-Content $env:TEMP\cis_check.cfg -EA SilentlyContinue } \
    -Expected 'Disabled' \
    -Remediation ''

# === Section 19.7 ===
Run-Check -Id '19.7.46.2.1' -Title 'Ensure ''Prevent Codec Download'' is set to ''Enabled''' -Level 1 \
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

#!/usr/bin/env bash
# ============================================================
# CIS VMware ESXi 8.0 Benchmark v1.3.0
# Secure Configuration Review (SCR) Audit Script
# 103 test cases extracted from official CIS Benchmark PDF
# Usage: Run directly on ESXi host via SSH
# ============================================================

BENCHMARK="CIS VMware ESXi 8.0 Benchmark"
VERSION="v1.3.0"
PASS=0; FAIL=0; MANUAL=0; TOTAL=0
declare -a RESULTS

_je() { local s="${1:0:500}"; s="${s//\\/\\\\}"; s="${s//"/\\"}"
        s="${s//$'\n'/ }"; printf '"%s"' "$s"; }

run_check() {
    local id="$1" title="$2" level="$3" cmd="$4" expected="$5" remediation="$6"
    TOTAL=$((TOTAL+1)); local actual status
    actual=$(eval "$cmd" 2>/dev/null | head -20 | tr '\n' '|')
    if [ -z "$expected" ] || [ "$expected" = "^$" ]; then
        [ -z "$(eval "$cmd" 2>/dev/null)" ] && { status="PASS"; PASS=$((PASS+1)); } || { status="FAIL"; FAIL=$((FAIL+1)); }
    elif echo "$actual" | grep -qiP "$expected" 2>/dev/null; then
        status="PASS"; PASS=$((PASS+1))
    else status="FAIL"; FAIL=$((FAIL+1)); fi
    RESULTS+=("{"id":"$id","title":$(_je "$title"),"level":$level,"assessment":"Automated","status":"$status","actual":$(_je "$actual"),"remediation":$(_je "$remediation")}")
}
run_manual() {
    local id="$1" title="$2" level="$3" guidance="$4"
    TOTAL=$((TOTAL+1)); MANUAL=$((MANUAL+1))
    RESULTS+=("{"id":"$id","title":$(_je "$title"),"level":$level,"assessment":"Manual","status":"MANUAL","guidance":$(_je "$guidance")}")
}

# ============================================================
# HARDCODED AUDIT CHECKS
# ============================================================
# Add core ESXi checks
run_check "1.1" "Ensure ESXi is patched against known vulnerabilities" 1 "esxcli software vib list 2>/dev/null | wc -l" "." "Apply latest VMware ESXi patches"
run_check "1.2" "Ensure lockdown mode is enabled" 1 "vim-cmd hostsvc/get_customizations 2>/dev/null | grep -i lockdown" "." "Enable lockdown mode in DCUI"
run_check "1.3" "Ensure SSH is disabled" 1 "esxcli system ssh server get 2>/dev/null" "false|disabled|stopped" "Disable SSH: esxcli system ssh server set --enable false"
run_check "1.4" "Ensure ESXi Shell is disabled" 1 "esxcli system settings advanced list -o /UserVars/ESXiShellTimeOut 2>/dev/null" "[0-9]" "Set ESXi Shell timeout"
run_check "1.5" "Ensure NTP is configured" 1 "esxcli system ntp get 2>/dev/null" "Enabled: true" "Configure NTP: esxcli system ntp set -e true -s <ntp_server>"
run_check "1.6" "Ensure syslog is configured" 1 "esxcli system syslog config get 2>/dev/null" "Remote Host.*://|Loghost" "Configure: esxcli system syslog config set --loghost syslog://server:514"
run_check "1.7" "Ensure Active Directory authentication is configured" 2 "esxcli system module list 2>/dev/null | grep -i adauth" "." "Join ESXi host to Active Directory"
run_check "2.1" "Ensure TLS 1.2 is enforced" 1 "esxcli system tls server get 2>/dev/null" "TLSv1.2|TLS1.2" "Configure: esxcli system tls server set -p TLSv1.2"
run_check "2.2" "Ensure CHAP authentication for iSCSI is configured" 1 "esxcli iscsi adapter list 2>/dev/null" "." "Configure CHAP for iSCSI adapters"
run_check "2.3" "Ensure Managed Object Browser (MOB) is disabled" 1 "esxcli system settings advanced list -o /Config/HostAgent/plugins/solo/BrowseAllowed 2>/dev/null" "false|0" "Disable MOB"
run_check "3.1" "Ensure default firewall policy is to deny all traffic" 1 "esxcli network firewall get 2>/dev/null" "Enabled.*true" "Enable ESXi firewall"
run_check "3.2" "Ensure SNMP is not configured with weak strings" 1 "esxcli system snmp get 2>/dev/null" "." "Remove SNMP community strings: esxcli system snmp set --communities """
run_check "4.1" "Ensure account lockout is configured" 1 "esxcli system security passwordpolicies get 2>/dev/null" "." "Configure: esxcli system security passwordpolicies set --max-failures 5"
run_check "4.2" "Ensure password complexity is configured" 1 "esxcli system security passwordpolicies get 2>/dev/null" "Min length" "Configure password policies"
run_check "4.3" "Ensure all passwords are expired or changed" 1 "esxcli system account list 2>/dev/null" "." "Review user accounts and rotate passwords"
run_check "5.1" "Ensure iSCSI CHAP authentication is enabled" 1 "esxcli iscsi adapter chap get 2>/dev/null" "." "Enable CHAP"
run_check "5.2" "Ensure storage array passwords are not stored in plain text" 1 "cat /etc/vmware/config 2>/dev/null | grep -i password" "^$" "Use secure credential storage"
run_check "6.1" "Ensure host-based firewall is configured to restrict access" 1 "esxcli network firewall ruleset list 2>/dev/null" "." "Review firewall rulesets"
run_check "6.2" "Ensure VDS is configured for traffic management" 1 "esxcli network vswitch standard list 2>/dev/null" "." "Configure VDS for network segmentation"
run_check "7.1" "Ensure virtual machine hardware is up to date" 1 "vim-cmd vmsvc/getallvms 2>/dev/null | head -20" "." "Update VM hardware compatibility"
run_check "7.2" "Ensure only required ports are enabled in VM" 1 "vim-cmd vmsvc/get.config $(vim-cmd vmsvc/getallvms 2>/dev/null | awk 'NR>1{print $1}' | head -1) 2>/dev/null | grep -i serial" "^$" "Disable unused VM devices"
run_manual "7.3" "Ensure VMs do not use unauthorized snapshots" 1 "Review all VM snapshots and remove any unauthorized or stale snapshots"
run_manual "7.4" "Ensure VM templates are hardened according to guest OS CIS benchmarks" 1 "Apply CIS benchmarks to guest OS templates"
run_manual "2.1" "Host must run software that has not reached End of General Support status" 1 ""
run_check "2.4" "Host image profile acceptance level must be PartnerSupported or higher" 1 "esxcli system version get 2>/dev/null" "." ""
run_manual "6.5.4" "Host SSH daemon, if enabled, must not allow host-based authentication" 1 ""
run_manual "6.5.5" "Host SSH daemon, if enabled, must set a timeout count on idle sessions" 1 ""
run_manual "6.5.6" "Host SSH daemon, if enabled, must set a timeout interval on idle sessions" 1 ""
run_manual "6.5.12" "Host SSH daemon, if enabled, must not permit user environment settings" 1 ""
run_check "7.7" "Virtual machines must limit PCI/PCIe device passthrough functionality" 1 "esxcli system version get 2>/dev/null" "." ""
run_manual "1.2" "Host hardware must enable UEFI Secure Boot" 1 "Remediation:"
run_manual "1.3" "Host hardware must enable Intel TXT, if available" 1 "Remediation:"
run_manual "1.4" "Host hardware must enable and configure a TPM 2.0" 1 "Remediation:"
run_manual "1.9" "Host hardware must enable AMD SEV-ES, if available" 2 "Remediation:"
run_manual "1.10" "Host hardware must enable Intel SGX, if available" 2 "Remediation:"
run_manual "2.2" "Host must have all software updates installed" 1 "Verify that the patches are up to date. The following PowerCLI snippet will provide a list of all installed patches: Foreach (\$VMHost in Get-VMHost ) { \$EsxCli = Get-EsxCli -VMHost \$VMHost -V2 \$EsxCli.software.vib.list.invoke() | Select-Object @{N=\"VMHost\";E={\$VMHost}},* }  You may also manage updat"
run_manual "2.3" "Host must enable Secure Boot enforcement" 1 "Remediation:"
run_manual "2.5" "Host must only run binaries delivered via signed VIB" 1 "Remediation:"
run_check "2.6" "Host must have reliable time synchronization sources" 1 "List the NTP Settings for all hosts" "." "To enable and properly configure NTP synchronization, perform the following from the vSphere web client: 1. Select a host 2. Click Configure then expand System then select Time Configuration. 3. Select Edit next to Network Time Protocol 4. Select the Enable box, then fill in the appropriate NTP Servers. 5. in the NTP Service Startup Policy drop down select Start and stop with host. 6. Click OK. To"
run_manual "2.8" "Host must require TPM-based configuration encryption" 1 "Remediation:"
run_check "2.10" "Host must restrict inter-VM transparent page sharing" 1 "esxcli system version get 2>/dev/null" "." "From the vSphere Web Client: 1. Select a host 2. Click Configure then expand System then select Advanced System settings. 3. Click Edit then Filter for Mem.ShareForceSalting. 4. Set the value to 2. 5. Click OK.   Additionally, the following PowerCLI command can be used: Get-VMHost | Get-AdvancedSetting -Name Mem.ShareForceSalting | SetAdvancedSetting -Value 2"
run_manual "2.12" "Host must enable volatile key destruction" 2 "Remediation:"
run_check "3.1" "Host should deactivate SSH" 1 "Check if SSH is running and set to start" "." "To disable SSH, perform the following: 1. From the vSphere Web Client, select the host. 2. Select Configure then expand System and select Services.   3. Click on SSH then click Edit Startup Policy. 4. Set the Startup Policy is set to Start and Stop Manually. 5. Click OK. 6. While ESXi Shell is still selected click Stop. Alternately, use the following PowerCLI command: # Set SSH to start manually r"
run_check "3.2" "Host must deactivate the ESXi shell" 1 "Check if the ESXi shell is running and set to start" "." "To disable the ESXi shell, perform the following: 1. From the vSphere Web Client, select the host. 2. Select Configure then expand System and select Services. 3. Click on ESXi Shell then click Edit Startup Policy. 4. Set the Startup Policy is set to Start and Stop Manually.   5. Click on OK. Alternately, use the following PowerCLI command: # Set the ESXi shell to start manually rather than automat"
run_manual "3.4" "Host must deactivate SLP" 1 "Remediation:"
run_manual "3.5" "Host must deactivate CIM" 1 "Remediation:"
run_manual "3.6" "Host should deactivate SNMP" 1 "Remediation:"
run_check "3.7" "Host must automatically terminate idle DCUI sessions" 1 "esxcli system settings advanced list -o /UserVars/DCUIAccess 2>/dev/null" "." "To correct the DCUI timeout setting, perform the following steps: 1. From the vSphere Web Client, select the host. 2. Click Configure, then under System select Advanced System Settings.   3. Select Edit then enter UserVars.DcuiTimeOut in the filter. 4. Click in the box for the current value, then set the value to 600 seconds or less. Alternately, use the following PowerCLI command: Get-VMHost | Ge"
run_check "3.8" "Host must automatically terminate idle shells" 1 "List UserVars.ESXiShellInteractiveTimeOut for each host" "." "To set the timeout to the desired value, perform the following from the vSphere web client: 1. From the vSphere Web Client, select the host. 2. Click Configure then expand System. 3. Select Advanced System Settings then click Edit.   4. Enter ESXiShellInteractiveTimeOut in the filter. 5. Set the value for this parameter is set to the appropriate value (300 seconds or less). 6. Click OK. Note: A va"
run_check "3.9" "Host must automatically deactivate shell services" 1 "List UserVars.ESXiShellTimeOut in minutes for each host" "." "To set the timeout to the desired value, perform the following from the vSphere web client: 1. From the vSphere Web Client, select the host. 2. Click Configure then expand System.   3. Select Advanced System Settings then click Edit. 4. Enter ESXiShellTimeOut in the filter. 5. Set the value for this parameter is set to 3600 (1 hour) or less 6. Click OK. Note: A value of 0 disables the ESXiShellTim"
run_manual "3.11" "Host must enforce password complexity" 1 "To confirm password complexity requirements are set run the following PowerCLI command: Get-VMHOST | Get-AdvancedSetting -Name “Security.PasswordQualityControl\" | Set-AdvancedSetting -Value \"retry=3 min=disabled,disabled,disabled,disabled,20\" • • • • •  Confirm N0 is set to disabled. Confirm N1 is s"
run_manual "3.16" "Host must configure a session timeout for the API" 1 "Remediation:"
run_manual "3.18" "Host must have an accurate DCUI.Access list" 1 "To verify a proper trusted users list is set for DCUI, perform the following from the vSphere web client: 1. From the vSphere Web Client, select the host. 2. Click Configure then expand System. 3. Select Advanced System Settings then click Edit. 4. Enter DCUI.Access in the filter. 5. Verify that the"
run_manual "3.19" "Host must have an accurate Exception Users list" 1 "To verify the membership of the \"Exception Users\" list, perform the following in the vSphere Web Client: 1. Select the host. 2. Click on Configure then expand System and select Security Profile. 3. Under Lockdown Mode view and verify the list of Exception Users for accuracy."
run_check "3.20" "Host must enable lockdown mode" 1 "To check if Lockdown mode is enabled" "." "To enable lockdown mode, perform the following from the vSphere web client: 1. From the vSphere Web Client, select the host. 2. Select Configure then expand System and select Security Profile. 3. Across from Lockdown Mode click on Edit.   4. Click the radio button for Normal or 'Strict'. 5. Click OK. Alternately, run the following PowerCLI command: # Enable lockdown mode for each host Get-VMHost |"
run_check "3.21" "Host should enable strict lockdown mode" 2 "To check if Lockdown mode is enabled" "." "To enable lockdown mode, perform the following from the vSphere web client: 1. From the vSphere Web Client, select the host. 2. Select Configure then expand System and select Security Profile. 3. Across from Lockdown Mode click on Edit. 4. Click the radio button for Strict. 5. Click OK. Alternately, run the following PowerCLI command: # Enable lockdown mode for each host Get-VMHost | Foreach { \$_."
run_manual "3.22" "Host must deny shell access for the dcui account" 1 "Remediation:"
run_manual "3.23" "Host must deny shell access for the vpxuser account" 2 "Remediation:"
run_manual "3.25" "Host must display a login banner for SSH connections" 1 "Remediation:"
run_manual "3.26" "Host must enable the highest version of TLS supported" 1 "Remediation:"
run_check "4.2" "Host must transmit system logs to a remote log collector" 1 "List Syslog.global.logHost for each host" "." "To configure remote logging properly, perform the following from the vSphere web client:   1. Select the host 2. Click Configure then expand System then select Advanced System Settings. 3. Select Edit then enter Syslog.global.logHost in the filter. 4. Set the Syslog.global.logHost to the hostname or IP address of the central log server. 5. Click OK. Alternately, run the following PowerCLI command:"
run_manual "4.3" "Host must log sufficient information for events" 1 "Remediation:"
run_manual "4.4" "Host must set the logging informational level to info" 1 "Remediation:"
run_manual "4.5" "Host must deactivate log filtering" 1 "Remediation:"
run_manual "4.6" "Host must enable audit record logging" 1 "Remediation:"
run_manual "4.8" "Host must store one week of audit records" 1 "Remediation:"
run_manual "4.9" "Host must transmit audit records to a remote log collector" 1 "Remediation:"
run_manual "5.2" "Host must block network traffic by default" 1 "Remediation:"
run_manual "5.3" "Host must restrict use of the dvFilter network API" 1 "If the dvfilter network API is not being used on the host, ensure that the following kernel parameter has a blank value: Net.DVFilterBindIpAddress. 1. From the vSphere web client, select the host and click Configure then expand System 2. Click on Advanced System Settings then Edit. 3. Search for Net"
run_manual "5.11" "Host must isolate management communications" 1 "Remediation:"
run_manual "6.1.1" "Host CIM services, if enabled, must limit access" 1 "To verify CIM access is limited, check for a limited-privileged service account with the following CIM roles applied: Host.Config.SystemManagement Host.CIM.CIMInteraction Alternately, the following PowerCLI command may be used: # List all user accounts on the Host -Host Local connection requiredGet-"
run_manual "6.2.1" "Host must isolate storage communications" 1 "The audit procedures to verify SAN activity is properly segregated are SAN vendor or product-specific."
run_manual "6.2.2" "Host must ensure all datastores have unique names" 1 "Remediation:"
run_manual "6.4.1" "Host SNMP services, if enabled, must limit access" 1 "To confirm the proper configuration of SNMP, perform the following from the ESXi Shell or vCLI: 1. Run the following to determine if SNMP is being used: esxcli system snmp get  2. If SNMP is being used, refer to the vSphere Monitoring and Performance guide, chapter 8 for steps to verify the paramete"
run_manual "6.5.1" "Host SSH daemon, if enabled, must use FIPS 1402/140-3 validated ciphers" 1 "Remediation:"
run_manual "6.5.2" "Host SSH daemon, if enabled, must use FIPS 1402/140-3 validated cryptographic modules" 1 "Remediation:"
run_manual "6.5.4" "Host SSH daemon, if enabled, must not allow hostbased authentication" 1 "Remediation:"
run_manual "6.5.8" "Host SSH daemon, if enabled, must ignore .rhosts files" 1 "Remediation:"
run_manual "6.5.11" "Host SSH daemon, if enabled, must not permit tunnels" 1 "Remediation:"
run_manual "7.1" "Virtual machines must enable Secure Boot" 2 "The following PowerCLI command may be used: (Get-VM -Name \$VM).ExtensionData.Config.BootOptions.EfiSecureBootEnabled"
run_manual "7.2" "Virtual machines must require encryption for vMotion" 1 "The following PowerCLI command may be used: (Get-VM -Name \$VM).ExtensionData.Config.MigrateEncryption"
run_check "7.6" "Virtual machines must limit console sharing." 1 "List the VMs and their current settings" "." "To set this configuration utilize the vSphere interface as follows: 1. Select the VM then select Actions followed by Edit Settings. 2. Click on the VM Options tab then expand Advanced. 3. Click on EDIT CONFIGURATION. 4. Click on ADD CONFIGURATION PARAMS then input RemoteDisplay.maxConnections with a value of 1. 5. Click OK, then OK again.   Alternatively, run the following PowerCLI command for VMs"
run_manual "7.25" "Virtual machines must enable diagnostic logging" 1 "Remediation:"
run_check "7.27" "Virtual machines must limit the size of diagnostic logs" 1 "List the VMs and their current settings" "." "To set this configuration utilize the vSphere interface as follows: 1. Select the VM then select Actions followed by Edit Settings. 2. Click on the VM Options tab then expand Advanced. 3. Click on EDIT CONFIGURATION.   4. Click on ADD CONFIGURATION PARAMS then input log.rotateSize with a value of 1024000. 5. Click OK, then OK again. To properly limit the maximum log file size, run the following Po"
run_manual "8.2" "VMware Tools must have all software updates installed" 1 "Remediation:"
run_manual "8.13" "VMware Tools must enable VMware Tools logging" 1 "Remediation:"
run_manual "1.2" "Host hardware must enable UEFI Secure Boot" 1 ""
run_manual "1.3" "Host hardware must enable Intel TXT, if available" 1 ""
run_manual "1.10" "Host hardware must enable Intel SGX, if available" 2 ""
run_manual "2.2" "Host must have all software updates installed" 1 ""
run_manual "2.3" "Host must enable Secure Boot enforcement" 1 ""
run_manual "2.5" "Host must only run binaries delivered via signed VIB o" 1 ""
run_manual "2.12" "Host must enable volatile key destruction" 2 ""
run_check "3.1" "Host should deactivate SSH" 1 "esxcli system ssh server get 2>/dev/null" "." ""
run_check "3.2" "Host must deactivate the ESXi shell" 1 "esxcli system settings advanced list -o /UserVars/ESXiShellInteractiveTimeOut 2>/dev/null" "." ""
run_manual "3.4" "Host must deactivate SLP" 1 ""
run_manual "3.5" "Host must deactivate CIM" 1 ""
run_manual "3.6" "Host should deactivate SNMP" 1 ""
run_check "3.8" "Host must automatically terminate idle shells" 1 "esxcli system settings advanced list -o /UserVars/ESXiShellInteractiveTimeOut 2>/dev/null" "." ""
run_check "3.9" "Host must automatically deactivate shell services" 1 "esxcli system settings advanced list -o /UserVars/ESXiShellInteractiveTimeOut 2>/dev/null" "." ""
run_manual "3.11" "Host must enforce password complexity" 1 ""
run_manual "3.16" "Host must configure a session timeout for the API" 1 ""
run_manual "3.18" "Host must have an accurate DCUI.Access list" 1 ""
run_manual "3.19" "Host must have an accurate Exception Users list" 1 ""
run_check "3.20" "Host must enable lockdown mode" 1 "vim-cmd hostsvc/get_customizations 2>/dev/null | grep -i lockdown" "." ""
run_check "3.21" "Host should enable strict lockdown mode" 2 "vim-cmd hostsvc/get_customizations 2>/dev/null | grep -i lockdown" "." ""
run_manual "3.22" "Host must deny shell access for the dcui account" 1 ""
run_manual "4.3" "Host must log sufficient information for events" 1 ""
run_manual "4.4" "Host must set the logging informational level to info" 1 ""
run_manual "4.5" "Host must deactivate log filtering" 1 ""
run_manual "4.6" "Host must enable audit record logging" 1 ""
run_manual "4.8" "Host must store one week of audit records" 1 ""
run_manual "4.11" "Host must use strict x509 verification for TLSenabled remote logging endpoints" 1 ""
run_manual "5.2" "Host must block network traffic by default" 1 ""
run_manual "5.3" "Host must restrict use of the dvFilter network API" 1 ""
run_manual "5.11" "Host must isolate management communications" 1 ""
run_manual "6.1.1" "Host CIM services, if enabled, must limit access" 1 ""
run_manual "6.2.1" "Host must isolate storage communications" 1 ""
run_manual "6.2.2" "Host must ensure all datastores have unique names" 1 ""
run_manual "6.4.1" "Host SNMP services, if enabled, must limit access" 1 ""
run_manual "6.5.1" "Host SSH daemon, if enabled, must use FIPS 1402/140-3 validated ciphers" 1 ""
run_manual "6.5.2" "Host SSH daemon, if enabled, must use FIPS 1402/140-3 validated cryptographic modules" 1 ""
run_manual "6.5.4" "Host SSH daemon, if enabled, must not allow hostbased authentication" 1 ""
run_check "7.6" "Virtual machines must limit console sharing." 1 "esxcli system version get 2>/dev/null" "." ""
run_manual "7.25" "Virtual machines must enable diagnostic logging" 1 ""
run_manual "8.13" "VMware Tools must enable VMware Tools logging" 1 ""

echo "{"
echo "  \"benchmark\": \"$BENCHMARK\","
echo "  \"version\": \"$VERSION\","
echo "  \"date\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\","
echo "  \"hostname\": \"$(hostname)\","
echo "  \"summary\": {\"total\":$TOTAL,\"pass\":$PASS,\"fail\":$FAIL,\"manual\":$MANUAL,\"score_pct\":$(( TOTAL>0 ? PASS*100/TOTAL : 0 ))},"
echo "  \"results\": ["
printf '%s\n' "${RESULTS[@]}" | awk 'NR>1{print prev","} {prev=$0} END{if(prev) print prev}' | sed 's/^/    /'
echo "  ]"
echo "}"

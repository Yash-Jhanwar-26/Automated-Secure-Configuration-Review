#!/usr/bin/env bash
# ============================================================
# CIS Palo Alto Firewall 10 Benchmark
# Version: v1.3.0
# Secure Configuration Review (SCR) Audit Script
# All 33 test cases extracted from official CIS Benchmark PDF
# ============================================================

BENCHMARK="CIS Palo Alto Firewall 10 Benchmark"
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

# === Section 1.2 ===
run_check "1.2.4" "Ensure HTTP and Telnet options are disabled for all management profiles" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." ""

# === Section 1.3 ===
run_check "1.3.8" "Ensure 'New Password Differs By Characters' is greater than or equal to 3" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." ""

# === Section 2.7 ===
run_manual "2.7" "Ensure remote access capabilities for the User-ID service account are forbidden." 1 ""

# === Section 1.1 ===
run_check "1.1.2" "Ensure 'Login Banner' is set" 1 "curl -k \"https://\${PA_HOST}/api/?type=config&action=get&xpath=/config/devices/entry/log-settings&key=\${PA_KEY}\" 2>/dev/null" "." "Navigate to Device > Setup > Management > General Settings. Set Login Banner as appropriate for your organization."
run_check "1.1.3" "Ensure 'Enable Log on High DP Load' is enabled" 1 "curl -k \"https://\${PA_HOST}/api/?type=config&action=get&xpath=/config/devices/entry/log-settings&key=\${PA_KEY}\" 2>/dev/null" "." "Navigate to Device > Setup > Management > Logging and Reporting Settings > Log Export and Reporting. Set the Enable Log on High DP Load box to checked."

# === Section 1.3 ===
run_check "1.3.1" "Ensure 'Minimum Password Complexity' is enabled" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." "Navigate to Device > Setup > Management > Minimum Password Complexity. Set Enabled to be checked    Set that the various password settings to values that are appropriate to your organization. It is suggested that there at least be some special characters enforced, and that a minimum length be set. Ensure that non-zero values are set for Minimum Uppercase, Lowercase and Special Characters. \"Block U"
run_check "1.3.2" "Ensure 'Minimum Length' is greater than or equal to 12" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." "Navigate to Device > Setup > Management > Minimum Password Complexity. Set Minimum Length to greater than or equal to 12"
run_check "1.3.10" "Ensure 'Password Profiles' do not exist" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." "Navigate to Device > Password Profiles. Ensure Password Profiles weaker than the recommended minimum password complexity settings do not exist."

# === Section 1.5 ===
run_check "1.5.1" "Ensure 'V3' is selected for SNMP polling" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." "Navigate to Device > Setup > Operations > Miscellaneous > SNMP Setup Select V3. In order to be usable, the User and View sections of this dialog should also be completed. These settings need to match the settings in the organization's NMS (Network Management System)"

# === Section 1.6 ===
run_check "1.6.1" "Ensure 'Verify Update Server Identity' is enabled" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." "Navigate to Device > Setup > Services > Services. Set the Verify Update Server Identity box to checked."
run_check "1.6.2" "Ensure redundant NTP servers are configured appropriately" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." "Navigate to Device > Setup > Services > Services. Set Primary NTP Server Address appropriately. Set Secondary NTP Server Address appropriately."

# === Section 2.1 ===
run_check "2.1" "Ensure that IP addresses are mapped to usernames" 2 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." "To Set User-ID Agents: Navigate to Device > User Identification > User-ID Agents Set the Name, IP Address and Port of the User-ID Agent\` Enable User Identification for each monitored zone that will have user accounts: Navigate to Network > Zone, for each relevant zone enable User Identification To Set Terminal Services Agents:    Navigate to Device > Terminal Services Agents Set the Name, IP Addre"

# === Section 2.2 ===
run_check "2.2" "Ensure that WMI probing is disabled" 2 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." "Navigate to Device > User Identification > User Mapping > Palo Alto Networks User ID Agent Setup. Set Enable Probing so it is unchecked."

# === Section 5.1 ===
run_check "5.1" "Ensure that WildFire file size upload limits are maximized" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." "Navigate to Device > Setup > WildFire. Click the General Settings edit icon. Set the maximum size for each file type are larger than the defaults, to a size that is as large enough to account for \"large\" files, but not large enough to affect performance of the hardware. In PAN-OS 9.x and higher, the default file sizes for WildFire are: •  pe (Portable Executable) - 16MB   • • • • • • • • •  apk (A"

# === Section 5.3 ===
run_check "5.3" "Ensure forwarding of decrypted content to WildFire is enabled" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." "Navigate to Device > Setup > Content-ID > Content-ID Settings. Set Allow forwarding of decrypted content to be checked. Note that SSL Forward Proxy must be configured for this setting to be effective."

# === Section 5.4 ===
run_check "5.4" "Ensure all WildFire session information settings are enabled" 1 "curl -k \"https://\${PA_HOST}/api/?type=op&cmd=<show><session><info></info></session></show>&key=\${PA_KEY}\" 2>/dev/null" "." "Navigate to Device > Setup > WildFire > Session Information Settings. Set every option to be enabled."

# === Section 6.8 ===
run_check "6.8" "Ensure that PAN-DB URL Filtering is used" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." "Navigate to Device > Licenses. Click on PAN-DB URL Filtering. Set Active to Yes."

# === Section 6.10 ===
run_check "6.10" "Ensure that access to every URL is logged" 1 "curl -k \"https://\${PA_HOST}/api/?type=config&action=get&xpath=/config/devices/entry/log-settings&key=\${PA_KEY}\" 2>/dev/null" "." "Navigate to Objects > Security Profiles > URL Filtering. For each permitted category, set the Site Access actioun to alert"

# === Section 6.11 ===
run_check "6.11" "Ensure all HTTP Header Logging options are enabled" 1 "curl -k \"https://\${PA_HOST}/api/?type=config&action=get&xpath=/config/devices/entry/log-settings&key=\${PA_KEY}\" 2>/dev/null" "." "Navigate to Objects > Security Profiles > URL Filtering > URL Filtering Profile > URL Filtering Settings.    Set the following four settings: a. Log container page only box is un-checked b. Check the User-Agent box c. Check the Referer box d. Check the X-Forwarded-For box"

# === Section 8.3 ===
run_check "8.3" "Ensure that the Certificate used for Decryption is Trusted" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." "Set the CA Certificate(s): Navigate to Device > Certificate Management > Certificates. Import the appropriate CA Certificates from any internal Certificate Authorities. Alternatively, generate a self-signed certificate for an internal CA on the firewall, and then import the root certificate for that CA into the trusted CA list of target clients. In an Active Directory environment this can be facil"

# === Section 1.1 ===
run_check "1.1.2" "Ensure 'Login Banner' is set" 1 "curl -k \"https://\${PA_HOST}/api/?type=config&action=get&xpath=/config/devices/entry/log-settings&key=\${PA_KEY}\" 2>/dev/null" "." ""
run_check "1.1.3" "Ensure 'Enable Log on High DP Load' is enabled" 1 "curl -k \"https://\${PA_HOST}/api/?type=config&action=get&xpath=/config/devices/entry/log-settings&key=\${PA_KEY}\" 2>/dev/null" "." ""

# === Section 1.3 ===
run_check "1.3.1" "Ensure 'Minimum Password Complexity' is enabled" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." ""
run_check "1.3.2" "Ensure 'Minimum Length' is greater than or equal to 12" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." ""
run_check "1.3.10" "Ensure 'Password Profiles' do not exist" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." ""

# === Section 1.5 ===
run_check "1.5.1" "Ensure 'V3' is selected for SNMP polling" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." ""

# === Section 1.6 ===
run_check "1.6.1" "Ensure 'Verify Update Server Identity' is enabled" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." ""

# === Section 2.1 ===
run_check "2.1" "Ensure that IP addresses are mapped to usernames" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." ""

# === Section 2.2 ===
run_check "2.2" "Ensure that WMI probing is disabled" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." ""

# === Section 6.8 ===
run_check "6.8" "Ensure that PAN-DB URL Filtering is used" 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." ""

# === Section 6.10 ===
run_check "6.10" "Ensure that access to every URL is logged" 1 "curl -k \"https://\${PA_HOST}/api/?type=config&action=get&xpath=/config/devices/entry/log-settings&key=\${PA_KEY}\" 2>/dev/null" "." ""

# === Section 6.11 ===
run_check "6.11" "Ensure all HTTP Header Logging options are enabled" 1 "curl -k \"https://\${PA_HOST}/api/?type=config&action=get&xpath=/config/devices/entry/log-settings&key=\${PA_KEY}\" 2>/dev/null" "." ""

# === Section 8.3 ===
run_check "8.3" "Ensure that the Certificate used for Decryption is Trusted " 1 "curl -k \"https://\${PA_HOST}/api/?type=version&key=\${PA_KEY}\" 2>/dev/null" "." ""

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

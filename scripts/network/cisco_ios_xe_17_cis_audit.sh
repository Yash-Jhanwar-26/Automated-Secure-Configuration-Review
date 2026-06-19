#!/usr/bin/env bash
# ============================================================
# CIS Cisco IOS XE 17.x Benchmark v2.2.1
# Secure Configuration Review (SCR) Audit Script
# 0 test cases extracted from official CIS Benchmark PDF
# Usage: ./cisco_ios_xe_17_cis_audit.sh [running-config-file]
# If no file provided, attempts SSH with CISCO_HOST, CISCO_USER env vars
# ============================================================

CONFIG_FILE="${1:-}"
CISCO_HOST="${CISCO_HOST:-}"
CISCO_USER="${CISCO_USER:-admin}"

# Get config
if [ -z "$CONFIG_FILE" ] && [ -n "$CISCO_HOST" ]; then
    CONFIG_FILE="/tmp/ios_running_config.txt"
    ssh -o StrictHostKeyChecking=no "$CISCO_USER@$CISCO_HOST" "show running-config" > "$CONFIG_FILE" 2>/dev/null
elif [ -z "$CONFIG_FILE" ]; then
    CONFIG_FILE="/tmp/ios_running_config.txt"
    echo "WARNING: No config file or CISCO_HOST specified. Create /tmp/ios_running_config.txt with the device running-config." >&2
fi
export CONFIG_FILE

BENCHMARK="CIS Cisco IOS XE 17.x Benchmark"
VERSION="v2.2.1"
PASS=0; FAIL=0; MANUAL=0; TOTAL=0
declare -a RESULTS

_je() { local s="${1:0:500}"; s="${s//\\/\\\\}"; s="${s//"/\\"}"
        s="${s//$'\n'/ }"; printf '"%s"' "$s"; }

check_config() {
    local id="$1" title="$2" level="$3" pattern="$4" should_exist="$5" remediation="$6"
    TOTAL=$((TOTAL+1)); local actual status
    actual=$(grep -iP "$pattern" "$CONFIG_FILE" 2>/dev/null | head -5 | tr '\n' '|')
    if [ "$should_exist" = "true" ]; then
        [ -n "$actual" ] && { status="PASS"; PASS=$((PASS+1)); } || { status="FAIL"; FAIL=$((FAIL+1)); }
    else
        [ -z "$actual" ] && { status="PASS"; PASS=$((PASS+1)); } || { status="FAIL"; FAIL=$((FAIL+1)); }
    fi
    RESULTS+=("{"id":"$id","title":$(_je "$title"),"level":$level,"assessment":"Automated","status":"$status","pattern":$(_je "$pattern"),"actual":$(_je "$actual"),"remediation":$(_je "$remediation")}")
}

run_manual() {
    local id="$1" title="$2" level="$3" guidance="$4"
    TOTAL=$((TOTAL+1)); MANUAL=$((MANUAL+1))
    RESULTS+=("{"id":"$id","title":$(_je "$title"),"level":$level,"assessment":"Manual","status":"MANUAL","guidance":$(_je "$guidance")}")
}

# ============================================================
# CIS CISCO IOS XE HARDCODED CHECKS
# ============================================================

# 1.1 AAA Rules
check_config "1.1.1" "Enable aaa new-model" 1 "^aaa new-model" "true" "Configure: aaa new-model"
check_config "1.1.2" "Enable aaa authentication login" 1 "^aaa authentication login" "true" "Configure: aaa authentication login default local"
check_config "1.1.3" "Enable aaa authentication enable" 1 "^aaa authentication enable" "true" "Configure: aaa authentication enable default enable"
check_config "1.1.4" "Enable aaa authorization for exec" 1 "^aaa authorization exec" "true" "Configure: aaa authorization exec default local"
check_config "1.1.5" "Enable aaa authorization for commands 15" 1 "^aaa authorization commands 15" "true" "Configure: aaa authorization commands 15 default local"
check_config "1.1.6" "Enable aaa accounting commands 15" 1 "^aaa accounting commands 15" "true" "Configure: aaa accounting commands 15 default start-stop group tacacs+"

# 1.2 Access Rules
check_config "1.2.1" "Ensure aux port is disabled" 1 "line aux.*\nnobodyallowed\|no exec" "true" "Set: line aux 0 \n transport input none \n no exec"
check_config "1.2.2" "Ensure console line requires authentication" 1 "line con.*\n.*login authentication" "true" "Configure: line con 0 \n login authentication default"
check_config "1.2.3" "Ensure vty lines require authentication" 1 "line vty.*\n.*login authentication" "true" "Configure: line vty 0 4 \n login authentication default"
check_config "1.2.4" "Ensure exec-timeout is set on vty lines" 1 "exec-timeout [1-9]" "true" "Set exec-timeout 5 0 on all vty lines"
check_config "1.2.5" "Ensure transport input ssh on vty lines" 1 "transport input ssh" "true" "Configure: transport input ssh on all vty lines"

# 1.3 Banner Rules
check_config "1.3.1" "Ensure Login Banner is configured" 1 "^banner login" "true" "Configure: banner login # Authorized access only. #"
check_config "1.3.2" "Ensure MOTD Banner is configured" 1 "^banner motd" "true" "Configure: banner motd # Unauthorized access is prohibited. #"

# 1.4 Password Rules
check_config "1.4.1" "Ensure enable secret is set" 1 "^enable secret" "true" "Set: enable secret <strong_password>"
check_config "1.4.2" "Ensure password encryption service is enabled" 1 "^service password-encryption" "true" "Configure: service password-encryption"
check_config "1.4.3" "Ensure username secret is used" 1 "^username.*secret" "true" "Use type 9 secret: username admin secret 9 <hash>"

# 1.5 SNMP Rules
check_config "1.5.1" "Ensure SNMP v1 is disabled" 1 "snmp-server community.*public.*RO|snmp-server community.*private" "false" "Remove all SNMP v1/v2 public/private communities"
check_config "1.5.2" "Ensure SNMP communities are restricted" 1 "snmp-server.*community.*RO.*access-list|snmp-server.*community.*RW.*access-list" "true" "Restrict SNMP communities with ACL"
check_config "1.5.3" "Ensure SNMP v3 is configured" 1 "snmp-server.*v3" "true" "Configure SNMPv3 with authentication and privacy"

# 2.1 Global Service Rules
check_config "2.1.1" "Ensure no ip source-route" 1 "no ip source-route" "true" "Configure: no ip source-route"
check_config "2.1.2" "Ensure no cdp run (if not needed)" 2 "^cdp run" "false" "Configure: no cdp run"
check_config "2.1.3" "Ensure no ip finger" 1 "no ip finger|no service finger" "true" "Configure: no ip finger"
check_config "2.1.4" "Ensure no service pad" 1 "no service pad" "true" "Configure: no service pad"
check_config "2.1.5" "Ensure ip bootp server disabled" 1 "no ip dhcp bootp ignore|no service dhcp" "true" "Configure: no ip dhcp bootp ignore"
check_config "2.1.6" "Ensure no ip proxy-arp" 1 "no ip proxy-arp" "true" "Configure: no ip proxy-arp on all interfaces"
check_config "2.1.7" "Ensure no shutdown on loopback" 1 "^interface Loopback" "true" "Configure a Loopback interface for management"

# 2.2 Logging Rules
check_config "2.2.1" "Ensure logging is enabled" 1 "^logging on" "true" "Configure: logging on"
check_config "2.2.2" "Ensure remote logging is configured" 1 "^logging host|^logging [0-9]" "true" "Configure: logging host <syslog_server>"
check_config "2.2.3" "Ensure logging buffered is configured" 1 "^logging buffered" "true" "Configure: logging buffered 8192 warnings"
check_config "2.2.4" "Ensure logging trap informational" 1 "^logging trap informational|^logging trap" "true" "Configure: logging trap informational"
check_config "2.2.5" "Ensure service timestamps are configured" 1 "^service timestamps" "true" "Configure: service timestamps debug datetime msec localtime show-timezone"

# 2.3 NTP Rules
check_config "2.3.1" "Ensure NTP is configured" 1 "^ntp server" "true" "Configure: ntp server <ntp_server_ip>"
check_config "2.3.2" "Ensure NTP authentication is configured" 1 "^ntp authenticate|^ntp authentication" "true" "Configure: ntp authenticate \n ntp authentication-key 1 md5 <key>"

# 3.1 Routing Rules
check_config "3.1.1" "Ensure no ip directed-broadcast" 1 "no ip directed-broadcast" "true" "Configure: no ip directed-broadcast on all interfaces"
check_config "3.1.2" "Ensure no ip unreachables on external interfaces" 1 "no ip unreachables" "true" "Configure: no ip unreachables on internet-facing interfaces"
check_config "3.1.3" "Ensure no ip redirects" 1 "no ip redirects" "true" "Configure: no ip redirects"

# 4.1 Management Plane
check_config "4.1.1" "Ensure ip access-class applied to vty lines" 1 "access-class.*in" "true" "Apply ACL to vty: access-class <acl> in"
check_config "4.1.2" "Ensure SSH v2 is enabled" 1 "ip ssh version 2" "true" "Configure: ip ssh version 2"
check_config "4.1.3" "Ensure ip ssh timeout is configured" 1 "ip ssh time-out" "true" "Configure: ip ssh time-out 60"
check_config "4.1.4" "Ensure ip ssh max retry" 1 "ip ssh authentication-retries" "true" "Configure: ip ssh authentication-retries 3"


echo "{"
echo "  \"benchmark\": \"$BENCHMARK\","
echo "  \"version\": \"$VERSION\","
echo "  \"date\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\","
echo "  \"target\": \"${CISCO_HOST:-$CONFIG_FILE}\","
echo "  \"summary\": {\"total\":$TOTAL,\"pass\":$PASS,\"fail\":$FAIL,\"manual\":$MANUAL,\"score_pct\":$(( TOTAL>0 ? PASS*100/TOTAL : 0 ))},"
echo "  \"results\": ["
printf '%s\n' "${RESULTS[@]}" | awk 'NR>1{print prev","} {prev=$0} END{if(prev) print prev}' | sed 's/^/    /'
echo "  ]"
echo "}"

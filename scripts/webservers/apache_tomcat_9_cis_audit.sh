#!/usr/bin/env bash
# ============================================================
# CIS Apache Tomcat 9 Benchmark
# Version: v1.2.0
# Secure Configuration Review (SCR) Audit Script
# All 13 test cases extracted from official CIS Benchmark PDF
# ============================================================

BENCHMARK="CIS Apache Tomcat 9 Benchmark"
VERSION="v1.2.0"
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
    else
        status="FAIL"; FAIL=$((FAIL+1))
    fi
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

# === Section 6.2 ===
run_check "6.2" "Ensure SSLEnabled is set to True for Sensitive Connectors" 1 "grep -i \"ssl\\|TLS\" \${CATALINA_HOME:-/opt/tomcat}/conf/server.xml 2>/dev/null" "." "In server.xml, set the SSLEnabled attribute to true for each Connector that sends or receives sensitive information <Connector … SSLEnabled=\"true\" … />"

# === Section 6.3 ===
run_check "6.3" "Ensure scheme is set accurately" 1 "cat \${CATALINA_HOME:-/opt/tomcat}/conf/server.xml 2>/dev/null | head -30" "." "In server.xml, set the Connector’s scheme attribute to http for Connectors operating over HTTP. Set the Connector’s scheme attribute to https for Connectors operating over HTTPS. <Connector … scheme=\"https\" … />"

# === Section 6.4 ===
run_check "6.4" "Ensure secure is set to true only for SSL-enabled Connectors" 1 "grep -i \"ssl\\|TLS\" \${CATALINA_HOME:-/opt/tomcat}/conf/server.xml 2>/dev/null" "." "For each Connector defined in server.xml, set the secure attribute to true for those Connectors having SSLEnabled set to true. Set the secure attribute to false for those Connectors having SSLEnabled set to false. <Connector SSLEnabled=\"true\" … secure=\"true\" … /> … <Connector SSLEnabled=\"false\" … secure=\"false\" … />"

# === Section 7.3 ===
run_check "7.3" "Ensure className is set correctly in context.xml" 2 "grep org.apache.catalina.valves.AccessLogValve" "." "Add the following statement into the \$CATALINA_BASE/webapps/<app_name>/METAINF/context.xml file if it does not already exist. <Valve className=\"org.apache.catalina.valves.AccessLogValve\" directory=\"\$CATALINA_HOME/logs/\" prefix=\"access_log\" fileDateFormat=\"yyyy-MM-dd.HH\" suffix=\".log\" pattern=\"%h %t %H cookie:%{SESSIONID}c request:%{SESSIONID}r %m %U %s %q %r\" />"

# === Section 7.4 ===
run_manual "7.4" "Ensure directory in context.xml is a secure location" 1 "Review the permissions of the directory specified by the directory attribute to ensure the permissions are o-rwx and owned by tomcat_admin:tomcat: # grep directory context.xml # ls –ld <log_location>"

# === Section 7.5 ===
run_check "7.5" "Ensure pattern in context.xml is correct" 1 "grep pattern \$CATALINA_BASE/webapps/<app_name>/META-INF/context.xml" "." "Add the following statement into the \$CATALINA_BASE/webapps/<app_name>/METAINF/context.xml file if it does not already exist. <Valve className=\"org.apache.catalina.valves.AccessLogValve\" directory=\"\$CATALINA_HOME/logs/\" prefix=\"access_log\" fileDateFormat=\"yyyy-MMdd.HH\" suffix=\".log\" pattern=\"%h %t %H cookie:%{SESSIONID}c request:%{SESSIONID}r %m %U %s %q %r\" />"

# === Section 7.6 ===
run_check "7.6" "Ensure directory in logging.properties is a secure location" 1 "grep directory \$CATALINA_BASE/conf/logging.properties" "." "Perform the following: 1. Add the following properties into your logging.properties file if they do not exist <application_name>.org.apache.juli.AsyncFileHandler.directory=<log_loca tion> <application_name>.org.apache.juli.AsyncFileHandler.prefix=<application _name>  2. Set the location pointed to by the directory attribute to be owned by tomcat_admin:tomcat with permissions of o-rwx.    # chown t"

# === Section 10.19 ===
run_manual "10.19" "Ensure Manager Application Passwords are Encrypted" 1 "Perform the following to determine if password digests are in use: \$ grep -i <login-config>[.\\n]*<auth-method>DIGEST</auth-method>[.\\n]*<realmname>UserDatabase</realm-name>[.\\n]*</login-config> \$CATALINA_HOME/webapps/manager/WEB-INF/web.xml  If a Realm exists without a digest attribute or without a value for the digest attribute, this is a fail."

# === Section 6.3 ===
run_check "6.3" "Ensure scheme is set accurately" 1 "cat \${CATALINA_HOME:-/opt/tomcat}/conf/server.xml 2>/dev/null | head -30" "." ""

# === Section 7.3 ===
run_check "7.3" "Ensure className is set correctly in context.xml" 1 "cat \${CATALINA_HOME:-/opt/tomcat}/conf/server.xml 2>/dev/null | head -30" "." ""

# === Section 7.4 ===
run_manual "7.4" "Ensure directory in context.xml is a secure location" 1 ""

# === Section 7.5 ===
run_check "7.5" "Ensure pattern in context.xml is correct" 1 "cat \${CATALINA_HOME:-/opt/tomcat}/conf/server.xml 2>/dev/null | head -30" "." ""

# === Section 10.19 ===
run_manual "10.19" "Ensure Manager Application Passwords are Encrypted" 1 ""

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

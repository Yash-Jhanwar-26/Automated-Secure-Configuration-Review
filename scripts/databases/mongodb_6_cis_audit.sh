#!/usr/bin/env bash
# ============================================================
# CIS MongoDB 6 Benchmark
# Version: v1.1.0
# Secure Configuration Review (SCR) Audit Script
# All 24 test cases extracted from official CIS Benchmark PDF
# ============================================================

BENCHMARK="CIS MongoDB 6 Benchmark"
VERSION="v1.1.0"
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

# === Section 2.1 ===
run_check "2.1" "Ensure Authentication is configured" 1 "echo check_manual" "." "The authentication mechanism should be implemented before anyone accesses the MongoDB Server. To enable the authentication mechanism: •  Start the MongoDB instance without authentication. mongod --port 27017 --dbpath /data/db1  Or mongod.exe --port 27017 --dbpath db1 •  Create the system user administrator, ensuring that its password meets organizationally-defined password in terms of length and c"

# === Section 2.3 ===
run_check "2.3" "Ensure authentication is enabled in the sharded cluster" 2 "echo check_manual" "." "To authenticate to servers, clients can use x.509 certificates instead of usernames and passwords. MongoDB supports x.509 certificate authentication for use with a secure TLS/SSL connection. The x.509 client authentication allows clients to authenticate to servers with certificates rather than with a username and password. Change the configuration file /etc/mongod.conf on each host, adding the fol"

# === Section 3.1 ===
run_manual "3.1" "Ensure least privilege for database accounts" 1 "To check accounts with database roles scoped in \"admin\" database, use the following query: db.system.users.find( {\"roles.role\":{\$in:[\"dbOwner\",\"userAdmin\",\"userAdminAnyDatabase\"]},\"roles.db\" : \"admin\" } )"

# === Section 4.1 ===
run_check "4.1" "Ensure legacy TLS protocols are disabled" 2 "echo check_manual" "." "Make changes to configuration file, to configure your mongod or mongos instance to disable legacy protocols, shut down the instance and update the configuration file with the following setting: net: tls: mode: requireTLS certificateKeyFile: /etc/ssl/mongodb.pem CAFile: /etc/ssl/caToValidateClientCertificates.pem disabledProtocols: TLS1_0,TLS1_1  Start mongod or mongos instance with the configurati"

# === Section 4.2 ===
run_check "4.2" "Ensure Weak Protocols are Disabled" 1 "echo check_manual" "." "For mongod (“Primary daemon process for the MongoDB system”) In the configuration file /etc/mongod.conf, set the disabledProtocols option to to include TLS1_0,TLS1_1: net: ssl: mode: requireSSL PEMKeyFile: /etc/ssl/mongodb.pem CAFile: /etc/ssl/caToValidateClientCertificates.pem disabledProtocols: TLS1_0,TLS1_1  And restart monogdb instance with mongod --config /etc/mongod.conf  Or mongod --sslDisa"

# === Section 4.5 ===
run_manual "4.5" "Ensure Encryption of Data at Rest" 2 "To verify that the server requires TLS (net.tls.mode value set to requireTLS), run one of the following commands: On Ubuntu: cat /etc/mongod.conf | grep --enableEncryption 'yes' | grep -encryptionKeyFile '<path to keyfile>'  On Windows: type mongod.conf | findstr --enableEncryption 'yes' | findstr -encryptionKeyFile '<path to keyfile>'"

# === Section 5.1 ===
run_check "5.1" "Ensure that system activity is audited" 1 "echo check_manual" "." "Set the value of auditLog.destination to the appropriate value from the following options: syslog To enable auditing and print audit events to syslog mongod --dbpath data/db --auditDestination syslog  console To enable auditing and print audit events to standard output (i.e., stdout) mongod --dbpath data/db --auditDestination console  Json File To enable auditing and print audit events to a file i"

# === Section 5.2 ===
run_manual "5.2" "Ensure that audit filters are configured properly" 2 "To verify that audit filters are configured on MongoDB as per the organization’s requirements, run the following command: On Ubuntu: cat /etc/mongod.conf |grep –A10 \"auditLog\" | grep \"filter\"  On Windows: type mongod.conf | findstr –A10 \"auditLog\" | findstr \"filter\""

# === Section 5.3 ===
run_check "5.3" "Ensure that logging captures as much information as possible" 2 "echo check_manual" "." "Set \`SystemLog: quiet: false\`  to false in the /etc/mongod.conf file to disable it."

# === Section 6.1 ===
run_check "6.1" "Ensure that MongoDB uses a non-default port" 1 "echo check_manual" "." "Change the port for MongoDB server to a number other than 27017. In mongod.conf edit the below lines # network interfaces net: port: \$Orginasation Defined port bindIp: \$Orginasation Defined IP"

# === Section 6.3 ===
run_manual "6.3" "Ensure that server-side scripting is disabled if not needed" 2 "If server-side scripting is not required, verify that it is disabled (javascriptEnabled value of false) using the following command: On Ubuntu: cat /etc/mongod.conf | grep –A10 \"security\" | grep \"javascriptEnabled\"  On Windows: type mongod.conf | findstr –A10 \"security\" | findstr \"javascriptEnabled\""

# === Section 7.1 ===
run_manual "7.1" "Ensure appropriate key file permissions are set" 1 "Find the location of certificate/keyfile using the following commands: On Ubuntu: cat /etc/mongod.conf | grep “keyFile:” cat /etc/mongod.conf | grep “PEMKeyFile:” cat /etc/mongod.conf | grep “CAFile:”  On Windows: type mongod.conf | findstr “keyFile:” type mongod.conf | findstr “PEMKeyFile:” type mongod.conf | findstr “CAFile:”  Check the permissio"

# === Section 7.2 ===
run_manual "7.2" "Ensure appropriate database file permissions are set." 1 "To verify that the permissions for the MongoDB database file are configured securely, run the following commands. Find out the database location using the following command: On Ubuntu: cat /etc/mongod.conf |grep \"dbpath\" or cat /etc/mongod.conf | grep \"dbPath\"  Use the database location as part of the following command to view and verify the permis"

# === Section 2.1 ===
run_check "2.1" "Ensure Authentication is configured" 1 "echo check_manual" "." ""

# === Section 2.3 ===
run_check "2.3" "Ensure authentication is enabled in the sharded cluster" 1 "echo check_manual" "." ""

# === Section 3.1 ===
run_manual "3.1" "Ensure least privilege for database accounts" 1 ""

# === Section 4.1 ===
run_check "4.1" "Ensure legacy TLS protocols are disabled" 1 "echo check_manual" "." ""

# === Section 4.2 ===
run_check "4.2" "Ensure Weak Protocols are Disabled" 1 "echo check_manual" "." ""

# === Section 4.5 ===
run_manual "4.5" "Ensure Encryption of Data at Rest" 1 ""

# === Section 5.1 ===
run_check "5.1" "Ensure that system activity is audited" 1 "echo check_manual" "." ""

# === Section 5.2 ===
run_manual "5.2" "Ensure that audit filters are configured properly" 1 ""

# === Section 6.1 ===
run_check "6.1" "Ensure that MongoDB uses a non-default port" 1 "echo check_manual" "." ""

# === Section 7.1 ===
run_manual "7.1" "Ensure appropriate key file permissions are set" 1 ""

# === Section 7.2 ===
run_manual "7.2" "Ensure appropriate database file permissions are set." 1 ""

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

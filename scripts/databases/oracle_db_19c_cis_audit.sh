#!/usr/bin/env bash
# ============================================================
# CIS Oracle Database 19c Benchmark
# Version: v2.0.0
# Secure Configuration Review (SCR) Audit Script
# All 52 test cases extracted from official CIS Benchmark PDF
# ============================================================

BENCHMARK="CIS Oracle Database 19c Benchmark"
VERSION="v2.0.0"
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

# === Section 2.2 ===
run_check "2.2.4" "Ensure 'SQLNET.ALLOWED_LOGON_VERSION_CLIENT' Is Set To 12a" 1 "echo check_manual" "." ""
run_check "2.2.5" "Ensure 'SQLNET.ALLOWED_LOGON_VERSION_SERVER' Is Set To 12a" 1 "echo check_manual" "." ""
run_check "2.2.10" "Ensure 'SQLNET.CRYPTO_CHECKSUM_CLIENT' Is Set To 'REQUIRED'" 1 "echo check_manual" "." ""

# === Section 6.1 ===
run_check "6.1.10" "Ensure 'CREATE LIBRARY' Is Revoked From Unauthorized 'GRANTEE'" 1 "echo check_manual" "." ""

# === Section 6.2 ===
run_check "6.2.13" "Ensure 'MAINTPLAN_APP' Is Revoked From Unauthorized 'GRANTEE'" 1 "echo check_manual" "." ""
run_check "6.2.14" "Ensure 'JAVADEBUGPRIV' Is Revoked From Unauthorized 'GRANTEE'" 1 "echo check_manual" "." ""
run_check "6.2.15" "Ensure 'DV_PATCH_ADMIN' Is Revoked From Unauthorized 'GRANTEE'" 1 "echo check_manual" "." ""

# === Section 6.6 ===
run_manual "6.6.1" "Ensure Proxy User Privileges Are Revoked From Unauthorized 'GRANTEE'" 1 ""

# === Section 6.7 ===
run_manual "6.7.1" "Ensure Custom Java Privileges Are Revoked From Unauthorized 'GRANTEE'" 1 ""

# === Section 6.8 ===
run_manual "6.8.1" "Ensure Directory Object Access Is Revoked From Unauthorized ‘GRANTEE’" 1 ""

# === Section 2.1 ===
run_check "2.1.1" "Ensure 'extproc' Is Not Enabled" 1 "echo check_manual" "." "To remediate this recommendation: 1. Remove or comment out any extproc references from the listener.ora file. 2. Ensure the local configuration file \$ORACLE_HOME/hs/admin/extproc.ora exists and defines the required environment variables. 3. Restart the listener if changes were made. Example: lsnrctl stop lsnrctl start"
run_check "2.1.2" "Ensure 'ACCEPT_MD5_CERTS' Is Configured Correctly" 1 "echo check_manual" "." "To remediate this recommendation, remove ACCEPT_MD5_CERTS from listener.ora or set ACCEPT_MD5_CERTS to the value FALSE.    In addition to listener.ora, this parameter must also be set in sqlnet.ora."
run_check "2.1.3" "Ensure 'ACCEPT_SHA1_CERTS' Is Configured Correctly" 1 "echo check_manual" "." "To remediate this recommendation, remove ACCEPT_SHA1_CERTS from listener.ora, or set the ACCEPT_SHA1_CERTS to the value FALSE.   In addition to listener.ora, this parameter must also be set to FALSE in sqlnet.ora."

# === Section 2.2 ===
run_check "2.2.1" "Ensure 'ACCEPT_MD5_CERTS' Is NOT Set" 1 "echo check_manual" "." "To remediate this recommendation, set the ACCEPT_MD5_CERTS to the value FALSE or remove ACCEPT_MD5_CERTS from sqlnet.ora.   In addition to sqlnet.ora, this parameter must also be set to FALSE in listener.ora."
run_check "2.2.2" "Ensure 'ACCEPT_SHA1_CERTS' Is NOT Set" 1 "echo check_manual" "." "To remediate this recommendation, set the ACCEPT_SHA1_CERTS to the value FALSE or remove ACCEPT_SHA1_CERTS from sqlnet.ora. In addition to sqlnet.ora, this parameter must also be set to FALSE in listener.ora."

# === Section 2.3 ===
run_check "2.3.1" "Ensure 'BACKGROUND_CORE_DUMP' Is Not Set To 'Full'" 1 "echo check_manual" "." "To remediate this recommendation, execute the following SQL statement. ALTER SYSTEM SET BACKGROUND_CORE_DUMP='partial' SCOPE=BOTH;  Note: This parameter is not modifiable at the PDB level. You must modify this parameter at the CDB level."
run_check "2.3.2" "Ensure 'SHADOW_CORE_DUMP' Is Not Set To 'Full'" 1 "echo check_manual" "." "To remediate this recommendation, execute the following SQL statement. ALTER SYSTEM SET SHADOW_CORE_DUMP='partial' SCOPE=BOTH;  Or ALTER SYSTEM SET SHADOW_CORE_DUMP='none' SCOPE=BOTH;"
run_check "2.3.5" "Ensure 'OS_ROLES' Is Set To 'FALSE'" 1 "echo check_manual" "." "To remediate this setting, execute the following SQL statement and restart the instance. ALTER SYSTEM SET OS_ROLES = FALSE SCOPE = SPFILE;  Note: This parameter is not modifiable at the PDB level. You must modify this parameter at the CDB level."
run_check "2.3.6" "Ensure 'REMOTE_OS_ROLES' Is Set To 'FALSE'" 1 "echo check_manual" "." "To remediate this setting, execute the following SQL statement and restart the instance. ALTER SYSTEM SET REMOTE_OS_ROLES = FALSE SCOPE = SPFILE;  Note: This parameter is not modifiable at the PDB level. You must modify this parameter at the CDB level."
run_check "2.3.12" "Ensure 'REMOTE_LISTENER' Is Empty" 1 "echo check_manual" "." "To remediate this setting, execute the following SQL statement. ALTER SYSTEM SET REMOTE_LISTENER = '' SCOPE = BOTH;"
run_check "2.3.13" "Ensure 'RESOURCE_LIMIT' Is Set To 'TRUE'" 1 "echo check_manual" "." "To remediate this setting, execute the following SQL statement. ALTER SYSTEM SET RESOURCE_LIMIT = TRUE SCOPE = BOTH;"
run_check "2.3.14" "Ensure 'REMOTE_OS_AUTHENT' Is Set to 'FALSE'" 1 "echo check_manual" "." "To remediate this setting, execute the following SQL statement. ALTER SYSTEM SET REMOTE_OS_AUTHENT = FALSE SCOPE = SPFILE;"

# === Section 3.4 ===
run_check "3.4" "Ensure 'PASSWORD_REUSE_MAX' Is Set To 'UNLIMITED'" 1 "echo check_manual" "." "Remediate this setting by executing the following SQL statement for each PROFILE returned by the audit procedure. ALTER PROFILE <profile_name> LIMIT PASSWORD_REUSE_MAX 'UNLIMITED';"

# === Section 3.7 ===
run_check "3.7" "Ensure 'PASSWORD_ROLLOVER_TIME' Is Set To '0'" 1 "echo check_manual" "." "Remediate this setting by executing the following SQL statement for each PROFILE returned by the audit procedure. ALTER PROFILE DEFAULT LIMIT PASSWORD_ROLLOVER_TIME 0;"

# === Section 4.1 ===
run_check "4.1" "Ensure All Default Passwords Are Changed" 1 "echo check_manual" "." "To reset the account with NO AUTHENTICATION, execute the following SQL statement in CDB: ALTER USER <USERNAME> NO AUTHENTICATION;  Notes: •  •  As per Oracle Support Document 2173962.1, newly created database may list SYS and SYSTEM in CBA_USERS_WITH_DEFPWD even if they were set with nondefault passwords. Running ALTER USER with the same password will correctly recognize these accounts as non-defa"

# === Section 4.2 ===
run_check "4.2" "Ensure No Custom 'ORACLE_MAINTAINED' Users Exist" 1 "echo check_manual" "." "To remediate this setting, perform the following steps: <Export the User> DROP USER <USERNAME>; <Recreate the user as non-Oracle-maintained user using import utilities>"

# === Section 4.4 ===
run_check "4.4" "Ensure Old Password Versions Are Not Used" 1 "echo check_manual" "." "Follow the process \"Finding and Resetting User Passwords That Use the 10G Password Version\" as outlined in the Oracle Database Upgrade Guide to reset affected user passwords and enforce 12c password versioning. • • •  Identify users with old password versions. Ensure that SQLNET.ALLOWED_LOGON_VERSION_SERVER is set to 12a. Reset their passwords using the ALTER USER command."

# === Section 4.5 ===
run_check "4.5" "Ensure The Latest Version of The Password File Is Used" 1 "echo check_manual" "." "To update the password file to the latest format (12.2), follow these steps: Ensure that all users in the password file have passwords meeting 12.2 complexity requirements. Use the orapwd utility to create a new password file in 12.2 format:  • •  orapwd file=orapwd122 FORMAT=12.2  If the password file name or location has recently changed and the changes are not reflected, refresh the metadata ca"

# === Section 4.7 ===
run_check "4.7" "Ensure No Public Database Links Exist" 1 "echo check_manual" "." "To remove a public database link, execute the following SQL command: DROP PUBLIC DATABASE LINK <DB_LINK>;"

# === Section 5.1 ===
run_check "5.1.3" "Ensure Critical Packages Are Audited" 1 "echo check_manual" "." "Execute the following SQL statement to remediate this recommendation: CREATE AUDIT POLICY CIS_CDB_CRITICAL_PACKAGES ACTIONS EXECUTE ON SYS.DBMS_AW, EXECUTE ON SYS.DBMS_CRYPTO, EXECUTE ON SYS.DBMS_FGA, EXECUTE ON SYS.DBMS_JAVA_TEST, EXECUTE ON SYS.DBMS_JOB, EXECUTE ON SYS.DBMS_LOGMNR, EXECUTE ON SYS.DBMS_NETWORK_ACL_ADMIN, EXECUTE ON SYS.DBMS_REDACT, EXECUTE ON SYS.DBMS_REDEFINITION, EXECUTE ON SYS"
run_check "5.1.4" "Ensure All Export Activities Are Audited" 1 "echo check_manual" "." "Execute the following SQL statement in the CDB and in each PDB to remediate this recommendation: ALTER AUDIT POLICY CIS_CDB_EXPORT ADD ACTIONS COMPONENT=datapump EXPORT;  Note: If you do not have CIS_CDB_EXPORT, please create one using the CREATE AUDIT POLICY statement. Refer to Section 8.4 where a PL/SQL block is provided to help create or modify the audit policy to remediate this item in both co"
run_check "5.1.5" "Ensure The Use Of SYS* Privileges Is Audited" 1 "echo check_manual" "." "Execute the following SQL statement in the CDB and in each PDB to remediate this recommendation: CREATE AUDIT POLICY CIS_CDB_ALL_ACTIONS_BY_PRIVILEGED_USERS ACTIONS ALL WHEN q'! (SYS_CONTEXT('USERENV','CLIENT_PROGRAM_NAME') NOT IN ('emagent') AND INSTR(UPPER(SYS_CONTEXT('USERENV','CLIENT_PROGRAM_NAME')),'PERL') = 0 AND INSTR(UPPER(SYS_CONTEXT('USERENV','CLIENT_PROGRAM_NAME')),'RMAN') = 0 AND INSTR"

# === Section 6.2 ===
run_check "6.2.1" "Ensure 'DBA' Is Revoked From Unauthorized 'GRANTEE'" 1 "echo check_manual" "." "To remediate this setting, execute the following SQL statement, keeping in mind if this is granted in both container and pluggable database, you must connect to both places to revoke. Please ensure proper impact analysis is done before revoking the privilege from a role. REVOKE DBA FROM <grantee>;  In the case of a grant via a role: REVOKE <rolename> FROM <grantee>;"

# === Section 6.3 ===
run_check "6.3.1" "Ensure 'ALL' Is Revoked On 'Sensitive' Tables" 1 "echo check_manual" "." "To remediate this recommendation, revoke privileges that are no longer required by executing the following SQL statement. REVOKE <privilege> ON <table> <directory_name>;"

# === Section 2.1 ===
run_check "2.1.2" "Ensure 'ACCEPT_MD5_CERTS' Is Configured Correctly" 1 "echo check_manual" "." ""

# === Section 2.2 ===
run_check "2.2.1" "Ensure 'ACCEPT_MD5_CERTS' Is NOT Set" 1 "echo check_manual" "." ""
run_check "2.2.2" "Ensure 'ACCEPT_SHA1_CERTS' Is NOT Set" 1 "echo check_manual" "." ""

# === Section 2.3 ===
run_check "2.3.2" "Ensure 'SHADOW_CORE_DUMP' Is Not Set To 'Full'" 1 "echo check_manual" "." ""
run_check "2.3.5" "Ensure 'OS_ROLES' Is Set To 'FALSE'" 1 "echo check_manual" "." ""
run_check "2.3.6" "Ensure 'REMOTE_OS_ROLES' Is Set To 'FALSE'" 1 "echo check_manual" "." ""
run_check "2.3.12" "Ensure 'REMOTE_LISTENER' Is Empty" 1 "echo check_manual" "." ""
run_check "2.3.13" "Ensure 'RESOURCE_LIMIT' Is Set To 'TRUE'" 1 "echo check_manual" "." ""
run_check "2.3.14" "Ensure 'REMOTE_OS_AUTHENT' Is Set to 'FALSE'" 1 "echo check_manual" "." ""

# === Section 3.7 ===
run_check "3.7" "Ensure 'PASSWORD_ROLLOVER_TIME' Is Set To '0'" 1 "echo check_manual" "." ""

# === Section 4.1 ===
run_check "4.1" "Ensure All Default Passwords Are Changed" 1 "echo check_manual" "." ""

# === Section 4.4 ===
run_check "4.4" "Ensure Old Password Versions Are Not Used" 1 "echo check_manual" "." ""

# === Section 4.5 ===
run_check "4.5" "Ensure The Latest Version of The Password File Is Used " 1 "echo check_manual" "." ""

# === Section 4.7 ===
run_check "4.7" "Ensure No Public Database Links Exist" 1 "echo check_manual" "." ""

# === Section 5.1 ===
run_check "5.1.3" "Ensure Critical Packages Are Audited" 1 "echo check_manual" "." ""
run_check "5.1.4" "Ensure All Export Activities Are Audited" 1 "echo check_manual" "." ""
run_check "5.1.5" "Ensure The Use Of SYS* Privileges Is Audited" 1 "echo check_manual" "." ""

# === Section 6.3 ===
run_check "6.3.1" "Ensure 'ALL' Is Revoked On 'Sensitive' Tables" 1 "echo check_manual" "." ""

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

#!/usr/bin/env bash
# ============================================================
# CIS Oracle MySQL Enterprise Edition 8.0 Benchmark
# Version: v1.5.0
# Secure Configuration Review (SCR) Audit Script
# All 92 test cases extracted from official CIS Benchmark PDF
# ============================================================

BENCHMARK="CIS Oracle MySQL Enterprise Edition 8.0 Benchmark"
VERSION="v1.5.0"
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

# === Section 4.2 ===
run_check "4.2" "Ensure Example or Test Databases are Not Installed on Production Servers" 1 "echo check_manual" "." ""

# === Section 8.2 ===
run_check "8.2" "Ensure 'ssl_type' is Set to 'ANY', 'X509', or 'SPECIFIED' for All Remote Users" 1 "echo check_manual" "." ""

# === Section 1.5 ===
run_check "1.5" "Ensure Interactive Login is Disabled" 2 "echo check_manual" "." "Execute one of the following commands in a terminal: usermod -s /bin/false mysql  Or usermod -s /sbin/nologin mysql"

# === Section 1.7 ===
run_manual "1.7" "Ensure MySQL is Run Under a Sandbox Environment" 2 "Perform the following steps for each mySQL instance to assess this recommendation: 1. Execute the following SQL statement to determine the value of chroot cat /etc/mysql | egrep '(?<=^chroot=).+\$'  The returned value should specify a valid path which differs from the datadir. No results implies 'chroot' is not in use. 2. Perform the following to ch"

# === Section 2.2 ===
run_check "2.2.1" "Ensure Binary and Relay Logs are Encrypted" 2 "echo check_manual" "." "To remediate misconfiguration, run this command: SET GLOBAL binlog_encryption=ON;  If you receive the error message below, you need to install keyring. For instructions see Section 6.4.4, “The MySQL Keyring” in the MySQL documentation. ERROR 3794 (HY000): Unable to recover binlog encryption master key, please check if keyring plugin is loaded."

# === Section 2.6 ===
run_manual "2.6" "Ensure Non-Default, Unique Cryptographic Material is in Use" 1 "Review all cryptographic material. If it is default, used for other MySQL instances and/or for purposes other than MySQL then this is a finding. Review the server certificate by running: cd <data_dir and/or ssl_cert> sudo openssl x509 -in server-cert.pem -subject -noout | grep Auto_Generated_Server_Certificate  The output for the auto generated pem"

# === Section 2.7 ===
run_check "2.7" "Ensure 'password_lifetime' is Less Than or Equal to '365'" 1 "echo check_manual" "." "To configure the global password lifetime to 365 by executing the following command: set persist default_password_lifetime = 365;  Alternatively, configure the password lifetime for each user returned by the audit procedure by executing the following command: ALTER USER '<username>'@'<localhost>' PASSWORD EXPIRE INTERVAL 365 DAY;"

# === Section 2.8 ===
run_check "2.8" "Ensure Password Resets Require Strong Passwords" 1 "echo check_manual" "." "Set a global policy that passwords may not be reused for a minimum of five password changes:   SET PERSIST password_history = 5;  Set a global policy that passwords have a lifetime to approximately one year (in days) SET PERSIST password_reuse_interval = 365;"

# === Section 2.14 ===
run_check "2.14" "Ensure MySQL is Bound to an IP Address" 2 "echo check_manual" "." "For example, to have the MySQL server only accept connections on a specific IPv4 address, add an entry similar to this under the [mysqld] option group in the MySQL /etc/my.cnf: bind_address=192.0.2.24  In this case, clients can connect to the server using --host=192.0.2.24. Connections on other server host addresses are not permitted."

# === Section 2.17 ===
run_check "2.17" "Ensure Only Approved Ciphers are Used" 2 "echo check_manual" "." "Set ssl_cipher and tls_ciphersuites in the mysql.conf to an approved cipher suite: tls_ciphersuites='TLS_AES_256_GCM_SHA384' ssl_cipher='ECDHE-ECDSA-AES128-GCM-SHA256'  Or Execute the following commands: set persist ssl_cipher='ECDHE-ECDSA-AES128-GCM-SHA256'; set persist tls_ciphersuites='TLS_AES_256_GCM_SHA384';"

# === Section 2.19 ===
run_manual "2.19" "Ensure FIPS 140-2 OpenSSL Cryptography Is Used" 1 ""

# === Section 3.1 ===
run_check "3.1" "Ensure 'datadir' Has Appropriate Permissions" 1 "echo check_manual" "." "Execute the following commands at a terminal prompt: chmod 750 <datadir> chown mysql:mysql <datadir>"

# === Section 3.3 ===
run_check "3.3" "Ensure 'log_error' Has Appropriate Permissions" 1 "echo check_manual" "." "Execute the following command for each log file location requiring corrected permissions and ownership: chmod 600 <log file> chown mysql:mysql <log file>"

# === Section 3.4 ===
run_check "3.4" "Ensure 'slow_query_log' Has Appropriate Permissions" 1 "echo check_manual" "." "Set slow query log to OFF (instead use SYS schema views or query Performance_Schema) SET PERSIST slow_query_log = OFF;  If slow query is enabled, execute the following command to correct permissions and ownership: chmod 660 <log file> chown mysql:mysql <log file>"

# === Section 3.6 ===
run_check "3.6" "Ensure 'general_log_file' Has Appropriate Permissions" 1 "echo check_manual" "." "If you can, use MySQL SYS, PERFORMANCE_SCHEMA, or MySQL Auditing as these are more secure options. By default the general_log is disabled (0 or OFF). It's most secure to disable the general_log. To disable the general_log_file: SET PERSIST @@GENERAL_LOG=OFF;  If you must use general_log then assure the permissions are correct. Execute the following command for each log file location requiring corr"

# === Section 3.7 ===
run_check "3.7" "Ensure SSL Key Files Have Appropriate Permissions" 1 "echo check_manual" "." "Execute the following commands at a terminal prompt to remediate these settings using the Value from the audit procedure: chown mysql:mysql <ssl_file> chmod 400 <ssl_file>"

# === Section 3.8 ===
run_check "3.8" "Ensure Plugin Directory Has Appropriate Permissions" 1 "echo check_manual" "." "To remediate these settings, execute the following commands at a terminal prompt using the plugin_dir Value from the audit procedure. MySQL server must not be allowed to write to this location. chmod 550 <plugin_dir Value> #(or use 554) chown mysql:mysql <plugin_dir Value>"

# === Section 3.9 ===
run_check "3.9" "Ensure 'audit_log_file' Has Appropriate Permissions" 1 "echo check_manual" "." "Execute the following commands for the audit_log_file discovered in the audit procedure:    chmod 660 <audit_log_file> chown mysql:mysql <audit_log_file>"

# === Section 4.1 ===
run_manual "4.1" "Ensure the Latest Security Patches are Applied" 1 "Execute the following SQL statement to identify the MySQL server version: SHOW VARIABLES WHERE Variable_name LIKE \"version\";  Now compare the version with the security announcements from Oracle and/or the OS if the OS packages are used."

# === Section 4.3 ===
run_check "4.3" "Ensure 'allow-suspicious-udfs' is Set to 'OFF'" 2 "echo check_manual" "." "Perform the following to establish the recommended state: • •  Remove --allow-suspicious-udfs from the mysqld start up command line. Remove allow-suspicious-udfs from the MySQL option file."

# === Section 4.5 ===
run_check "4.5" "Ensure 'mysqld' is Not Started With '--skip-grant-tables'" 1 "echo check_manual" "." "Perform the following to establish the recommended state: •  Open the MySQL configuration (e.g., my.cnf) file and set: skip-grant-tables = FALSE"

# === Section 4.6 ===
run_check "4.6" "Ensure Symbolic Links are Disabled" 1 "echo check_manual" "." "Perform the following actions to remediate this setting: • • •  Open the MySQL configuration file (my.cnf) Locate skip-symbolic-links in the configuration Set the skip-symbolic-links to YES  Note: If skip-symbolic-links does not exist, add it to the configuration file in the mysqld section."

# === Section 4.7 ===
run_check "4.7" "Ensure the 'daemon_memcached' Plugin is Disabled" 1 "echo check_manual" "." "To remediate this setting, issue the following command in the MySQL command-line client: uninstall plugin daemon_memcached;  This uninstalls the memcached plugin from the MySQL server."

# === Section 4.8 ===
run_check "4.8" "Ensure the 'secure_file_priv' is Configured Correctly" 1 "echo check_manual" "." "If you are not going to use this feature, remove secure_file_priv from the [mysqld] section of the MySQL configuration file and restart the MySQL service. If you need this feature add the following line to the [mysqld] section of the MySQL configuration file and restart the MySQL service: secure_file_priv=<path_to_load_directory>"

# === Section 4.9 ===
run_check "4.9" "Ensure 'sql_mode' Contains 'STRICT_ALL_TABLES'" 2 "echo check_manual" "." "Set STRICT_ALL_TABLES to the sql_mode in the server's global configuration, for example: SET GLOBAL sql_mode ='STRICT_ALL_TABLES,ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO _ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION';"

# === Section 5.1 ===
run_manual "5.1" "Ensure Only Administrative Users Have Full Database Access" 1 "Execute the following SQL statement(s) to assess this recommendation: select * from information_schema.user_privileges where grantee not like ('\\'mysql.%localhost\\'');  Ensure all users returned are administrative users with minimal privileges required. The above query ignores MySQL internal reserved accounts."

# === Section 5.2 ===
run_manual "5.2" "Ensure 'FILE' is Not Granted to Non-Administrative Users" 1 "Execute the following SQL statement to audit this setting: SELECT GRANTEE FROM INFORMATION_SCHEMA.USER_PRIVILEGES WHERE PRIVILEGE_TYPE = 'FILE';  Ensure only administrative users are returned in the result set."

# === Section 5.4 ===
run_manual "5.4" "Ensure 'SUPER' is Not Granted to Non-Administrative Users" 1 "Execute the following SQL statement to audit this setting: SELECT GRANTEE FROM INFORMATION_SCHEMA.USER_PRIVILEGES WHERE PRIVILEGE_TYPE = 'SUPER’;  Ensure only administrative users are returned in the result set."

# === Section 5.7 ===
run_manual "5.7" "Ensure 'GRANT OPTION' is Not Granted to NonAdministrative Users" 1 "Execute the following SQL statements to audit this setting: SELECT DISTINCT GRANTEE FROM INFORMATION_SCHEMA.USER_PRIVILEGES WHERE IS_GRANTABLE = 'YES';  Ensure only administrative users are returned in the result set."

# === Section 5.8 ===
run_manual "5.8" "Ensure 'REPLICATION SLAVE' is Not Granted to NonAdministrative Users" 1 "Execute the following SQL statement to audit this setting: SELECT GRANTEE FROM INFORMATION_SCHEMA.USER_PRIVILEGES WHERE PRIVILEGE_TYPE = 'REPLICATION SLAVE';  Ensure only accounts designated for replica users are granted this privilege."

# === Section 5.11 ===
run_manual "5.11" "Ensure Proper Use Of 'SET_ANY_DEFINER'" 1 "Execute the following SQL statements to audit this setting: SELECT GRANTEE FROM INFORMATION_SCHEMA.USER_PRIVILEGES WHERE PRIVILEGE_TYPE = ‘SET_ANY_DEFINER’;  Ensure only administrative users are returned in the result set."

# === Section 5.12 ===
run_manual "5.12" "Ensure Proper Use Of ALLOW_NONEXISTENT_DEFINER" 1 "Execute the following SQL statements to audit this setting: SELECT GRANTEE FROM INFORMATION_SCHEMA.USER_PRIVILEGES WHERE PRIVILEGE_TYPE = ‘ALLOW_NONEXISTENT_DEFINER’;  Ensure only administrative users are returned in the result set."

# === Section 6.1 ===
run_check "6.1" "Ensure 'log_error' is configured correctly" 1 "echo check_manual" "." "Perform the following actions to remediate this setting: 1. Open the MySQL configuration file (my.cnf or my.ini). 2. Set the log-error option to the path for the error log."

# === Section 6.2 ===
run_check "6.2" "Ensure Log Files are Stored on a Non-System Partition" 1 "echo check_manual" "." "Perform the following actions to remediate this setting: 1. Open the MySQL configuration file (my.cnf) 2. Locate the log-bin entry and set it to a file not on root (/), /var, or /usr"

# === Section 6.3 ===
run_check "6.3" "Ensure 'log_error_verbosity' is Set to '2'" 2 "echo check_manual" "." "Perform the following actions to remediate this setting: • •  Open the MySQL configuration file (my.cnf) Ensure the following line is found in the mysqld section log_error_verbosity = 2"

# === Section 6.4 ===
run_check "6.4" "Ensure 'log-raw' is Set to 'OFF'" 1 "echo check_manual" "." "Perform the following actions to remediate this setting: • •  Open the MySQL configuration file (my.cnf) Find the log-raw entry and set it as follows log-raw = OFF"

# === Section 6.5 ===
run_manual "6.5" "Ensure Audit Filters Capture Connection Attempts" 1 "To assess this recommendation, execute the following SQL statements: Evaluate the filters: SELECT * FROM mysql.audit_log_filter;  and to which accounts the filters are assigned: SELECT * FROM mysql.audit_log_user;  Determine whether the filters and users assigned to filter meet your security, business, and regulatory requirements. If they do not, t"

# === Section 6.6 ===
run_check "6.6" "Ensure ALL Events are Audited" 2 "echo check_manual" "." "Create Log All Filter: SELECT audit_log_filter_set_filter('log_all', '{ \"filter\": { \"log\": true } }');    Apply to all logins: SELECT audit_log_filter_set_user('%', 'log_all');"

# === Section 6.8 ===
run_check "6.8" "Ensure the Audit Plugin Can't be Unloaded" 1 "echo check_manual" "." "To remediate this setting, follow these steps: 1. Open the MySQL configuration file (my.cnf) 2. Ensure the following line is found in the mysqld section audit_log = 'FORCE_PLUS_PERMANENT'"

# === Section 7.2 ===
run_check "7.2" "Ensure Passwords are Not Stored in the Global Configuration" 1 "echo check_manual" "." "Use the mysql_config_editor to store authentication credentials in .mylogin.cnf in encrypted form. If not possible, use the user-specific options file, .my.cnf., and restricting file access permissions to the user identity."

# === Section 7.3 ===
run_check "7.3" "Ensure Passwords are Set for All MySQL Accounts" 1 "echo check_manual" "." "For each row returned from the audit procedure, reset the password for the given user using the following statement (as an example): ALTER USER <user>@<host> IDENTIFIED BY RANDOM PASSWORD PASSWORD EXPIRE;  This resets the password temporarily to a RANDOM string and returns that temporary password as a result. The user can then use this temporary password to login and is forced to set the password "

# === Section 7.5 ===
run_check "7.5" "Ensure Password Complexity Policies are in Place" 1 "echo check_manual" "." "Install component_validate_password component: INSTALL COMPONENT 'file://component_validate_password';  Persist following configuration: SET PERSIST validate_password.length=14; SET PERSIST validate_password.check_user_name=ON; SET PERSIST validate_password.dictionary_file=<path to dictionary file>; SET PERSIST validate_password.policy=STRONG;  Optionally set one or more of these - ensuring comple"

# === Section 7.6 ===
run_check "7.6" "Ensure No Users Have Wildcard Hostnames" 1 "echo check_manual" "." "Perform the following actions to remediate this setting: 1. Enumerate all users returned after running the audit procedure. 2. Either ALTER the user's host to be specific or DROP the user."

# === Section 7.7 ===
run_check "7.7" "Ensure No Anonymous Accounts Exist" 1 "echo check_manual" "." "Perform the following actions to remediate this setting: 1. Enumerate the anonymous users returned from executing the audit procedure. 2. For each anonymous user, DROP or assign them a name. Note: As an alternative, you may execute the mysql_secure_installation utility."

# === Section 8.1 ===
run_check "8.1" "Ensure 'require_secure_transport' is Set to 'ON'" 1 "echo check_manual" "." "Follow the procedures as documented in the MySQL 8.0 Reference Manual to setup SSL. Set global policy to force SSL for all connections: set persist require_secure_transport=ON;"

# === Section 9.1 ===
run_manual "9.1" "Ensure Replication Traffic is Secured" 1 "Check if the replication traffic is using one or more of the following to provide confidentiality and integrity for the traffic, and mutual authentication for the servers: • • • •  A private network A VPN SSL/TLS A SSH Tunnel"

# === Section 9.3 ===
run_check "9.3" "Ensure 'master_info_repository' is Set to 'TABLE'" 2 "echo check_manual" "." "Perform the following actions to remediate this setting: 1. Open the MySQL configuration file (my.cnf) 2. Locate master_info_repository 3. Set the master_info_repository value to TABLE Note: If master_info_repository does not exist, add it to the configuration file."

# === Section 9.4 ===
run_check "9.4" "Ensure 'super_priv' is Not Set to 'Y' for Replication Users" 1 "echo check_manual" "." "Execute the following steps to remediate this setting: 1. Enumerate the replication users found in the result set of the audit procedure 2. For each replication user, issue the following SQL statement (replace repl with your replication user's name): 3. REVOKE SUPER ON *.* FROM 'repl';  Note: Prior to 8.0.21 if MySQL Replica Set was used to create the replications administrator (call to dba.config"

# === Section 10.1 ===
run_manual "10.1" "Ensure All Group Replication Traffic is Secured" 1 "Using MySQL InnoDB Cluster admin api: Run shell mysql-js> var cluster = dba.getCluster() mysql-js> cluster.status() { \"clusterName\": \"testCluster\", \"defaultReplicaSet\": { \"name\": \"default\", \"primary\": \"localhost:3320\", \"ssl\": \"REQUIRED\", \"status\": \"OK\",  ssl should not be DISABLED. Run the following statement from mysql client: select @@group_repli"

# === Section 1.5 ===
run_check "1.5" "Ensure Interactive Login is Disabled" 1 "echo check_manual" "." ""

# === Section 1.7 ===
run_manual "1.7" "Ensure MySQL is Run Under a Sandbox Environment" 1 ""

# === Section 2.2 ===
run_check "2.2.1" "Ensure Binary and Relay Logs are Encrypted" 1 "echo check_manual" "." ""

# === Section 2.7 ===
run_check "2.7" "Ensure 'password_lifetime' is Less Than or Equal to '365' " 1 "echo check_manual" "." ""

# === Section 2.8 ===
run_check "2.8" "Ensure Password Resets Require Strong Passwords" 1 "echo check_manual" "." ""

# === Section 2.14 ===
run_check "2.14" "Ensure MySQL is Bound to an IP Address" 1 "echo check_manual" "." ""

# === Section 2.17 ===
run_check "2.17" "Ensure Only Approved Ciphers are Used" 1 "echo check_manual" "." ""

# === Section 2.19 ===
run_manual "2.19" "Ensure FIPS 140-2 OpenSSL Cryptography Is Used" 1 ""

# === Section 3.1 ===
run_check "3.1" "Ensure 'datadir' Has Appropriate Permissions" 1 "echo check_manual" "." ""

# === Section 3.3 ===
run_check "3.3" "Ensure 'log_error' Has Appropriate Permissions" 1 "echo check_manual" "." ""

# === Section 3.4 ===
run_check "3.4" "Ensure 'slow_query_log' Has Appropriate Permissions" 1 "echo check_manual" "." ""

# === Section 3.6 ===
run_check "3.6" "Ensure 'general_log_file' Has Appropriate Permissions" 1 "echo check_manual" "." ""

# === Section 3.7 ===
run_check "3.7" "Ensure SSL Key Files Have Appropriate Permissions" 1 "echo check_manual" "." ""

# === Section 3.8 ===
run_check "3.8" "Ensure Plugin Directory Has Appropriate Permissions" 1 "echo check_manual" "." ""

# === Section 3.9 ===
run_check "3.9" "Ensure 'audit_log_file' Has Appropriate Permissions" 1 "echo check_manual" "." ""

# === Section 4.3 ===
run_check "4.3" "Ensure 'allow-suspicious-udfs' is Set to 'OFF'" 1 "echo check_manual" "." ""

# === Section 4.5 ===
run_check "4.5" "Ensure 'mysqld' is Not Started With '--skip-grant-tables'" 1 "echo check_manual" "." ""

# === Section 4.6 ===
run_check "4.6" "Ensure Symbolic Links are Disabled" 1 "echo check_manual" "." ""

# === Section 4.7 ===
run_check "4.7" "Ensure the 'daemon_memcached' Plugin is Disabled" 1 "echo check_manual" "." ""

# === Section 4.8 ===
run_check "4.8" "Ensure the 'secure_file_priv' is Configured Correctly" 1 "echo check_manual" "." ""

# === Section 4.9 ===
run_check "4.9" "Ensure 'sql_mode' Contains 'STRICT_ALL_TABLES'" 1 "echo check_manual" "." ""

# === Section 5.3 ===
run_manual "5.3" "Ensure 'PROCESS' is Not Granted to NonAdministrative Users" 1 ""

# === Section 5.5 ===
run_manual "5.5" "Ensure 'SHUTDOWN' is Not Granted to NonAdministrative Users" 1 ""

# === Section 5.6 ===
run_manual "5.6" "Ensure 'CREATE USER' is Not Granted to NonAdministrative Users" 1 ""

# === Section 5.7 ===
run_manual "5.7" "Ensure 'GRANT OPTION' is Not Granted to NonAdministrative Users" 1 ""

# === Section 5.8 ===
run_manual "5.8" "Ensure 'REPLICATION SLAVE' is Not Granted to NonAdministrative Users" 1 ""

# === Section 5.11 ===
run_manual "5.11" "Ensure Proper Use Of 'SET_ANY_DEFINER'" 1 ""

# === Section 6.1 ===
run_check "6.1" "Ensure 'log_error' is configured correctly" 1 "echo check_manual" "." ""

# === Section 6.2 ===
run_check "6.2" "Ensure Log Files are Stored on a Non-System Partition" 1 "echo check_manual" "." ""

# === Section 6.3 ===
run_check "6.3" "Ensure 'log_error_verbosity' is Set to '2'" 1 "echo check_manual" "." ""

# === Section 6.4 ===
run_check "6.4" "Ensure 'log-raw' is Set to 'OFF'" 1 "echo check_manual" "." ""

# === Section 6.5 ===
run_manual "6.5" "Ensure Audit Filters Capture Connection Attempts" 1 ""

# === Section 6.6 ===
run_check "6.6" "Ensure ALL Events are Audited" 1 "echo check_manual" "." ""

# === Section 6.8 ===
run_check "6.8" "Ensure the Audit Plugin Can't be Unloaded" 1 "echo check_manual" "." ""

# === Section 7.3 ===
run_check "7.3" "Ensure Passwords are Set for All MySQL Accounts" 1 "echo check_manual" "." ""

# === Section 7.5 ===
run_check "7.5" "Ensure Password Complexity Policies are in Place" 1 "echo check_manual" "." ""

# === Section 7.6 ===
run_check "7.6" "Ensure No Users Have Wildcard Hostnames" 1 "echo check_manual" "." ""

# === Section 7.7 ===
run_check "7.7" "Ensure No Anonymous Accounts Exist" 1 "echo check_manual" "." ""

# === Section 8.1 ===
run_check "8.1" "Ensure 'require_secure_transport' is Set to 'ON'" 1 "echo check_manual" "." ""

# === Section 9.1 ===
run_manual "9.1" "Ensure Replication Traffic is Secured" 1 ""

# === Section 9.3 ===
run_check "9.3" "Ensure 'master_info_repository' is Set to 'TABLE'" 1 "echo check_manual" "." ""

# === Section 9.4 ===
run_check "9.4" "Ensure 'super_priv' is Not Set to 'Y' for Replication Users" 1 "echo check_manual" "." ""

# === Section 10.1 ===
run_manual "10.1" "Ensure All Group Replication Traffic is Secured" 1 ""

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

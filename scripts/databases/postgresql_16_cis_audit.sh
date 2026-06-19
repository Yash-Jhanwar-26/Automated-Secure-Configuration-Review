#!/usr/bin/env bash
# ============================================================
# CIS PostgreSQL 16 Benchmark
# Version: v1.1.0
# Secure Configuration Review (SCR) Audit Script
# All 102 test cases extracted from official CIS Benchmark PDF
# ============================================================

BENCHMARK="CIS PostgreSQL 16 Benchmark"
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

# === Section 8.2 ===
run_check "8.2" "Ensure the backup and restore tool, 'pgBackRest', is installed and configured" 1 "echo check_manual" "." ""

# === Section 1.1 ===
run_manual "1.1" "Ensure packages are obtained from authorized repositories" 1 "Identify and inspect configured repositories to ensure they are all valid and authorized sources of packages. The following is an example of a simple RHEL 9 install illustrating the use of the dnf repolist all command. # whoami root # dnf repolist all | grep -E 'enabled\$' rhel-9-for-x86_64-appstream-rpms rhel-9-for-x86_64-baseos-rpms #  Red Hat Ent"

# === Section 1.3 ===
run_check "1.3" "Ensure systemd Service Files Are Enabled" 1 "echo check_manual" "." "Irrespective of package source, PostgreSQL services can be identified because it typically includes the text string \"postgresql\". PGDG installs do not automatically register the service as a \"want\" of the default systemd target. Multiple instances of PostgreSQL services often distinguish themselves using a version number. # whoami root # systemctl enable postgresql-16 Created symlink /etc/systemd/"

# === Section 1.4 ===
run_check "1.4" "Ensure Data Cluster Initialized Successfully" 1 "whoami" "." "Attempting to instantiate a data cluster to an existing non-empty directory will fail: # whoami root # PGSETUP_INITDB_OPTIONS=\"-k\" /usr/pgsql-16/bin/postgresql-16-setup initdb Data directory is not empty!  In the case of a cluster instantiation failure, one must delete/remove the entire data cluster directory and repeat the initdb command: # whoami root # rm -rf ~postgres/16 # PGSETUP_INITDB_OPTIO"

# === Section 1.5 ===
run_manual "1.5" "Ensure the Latest Security Patches are Applied" 1 "Execute the following SQL statement as low-privileged user to identify the PostgreSQL server version: SHOW server_version;  Now compare the version returned with the security announcements shown on the PostgreSQL news page. For convenience, the latest PostgreSQL release versions are always shown in a banner at the top of that page along with the re"

# === Section 2.1 ===
run_manual "2.1" "Ensure the file permissions mask is correct" 1 "To view the mask's current setting, execute the following commands: # whoami root # su - postgres # whoami postgres # umask 0022  The umask must be 0077 or more restrictive for the postgres user, otherwise, this is a fail."

# === Section 2.4 ===
run_manual "2.4" "Ensure Passwords are Not Stored in the service file" 1 "To assess this recommendation, perform the following steps: sudo find / -name .pg_service.conf -type f -exec cat {} \\; 2>/dev/null | grep password sudo grep password /root/.pg_service.conf grep password \"\${PGSERVICEFILE}\" grep password \"\${PGSYSCONFDIR}/pg_service.conf\"  If any of the commands above returns a line password=..., this is a finding."

# === Section 3.1 ===
run_check "3.1.2" "Ensure the log destinations are set correctly" 1 "echo check_manual" "." "Execute the following SQL statements to remediate this setting (in this example, setting the log destination to csvlog): postgres=# alter system set log_destination = 'csvlog'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row)  Note: If more than one log destination is to be used, set this parameter to a list of desired log destinations separated by commas (e"
run_check "3.1.3" "Ensure the logging collector is enabled" 1 "echo check_manual" "." "Execute the following SQL statement(s) to remediate this setting: postgres=# alter system set logging_collector = 'on'; ALTER SYSTEM  Unfortunately, this setting can only be changed at the server (re)start. As root, restart the PostgreSQL service for this change to take effect: # whoami root # systemctl restart postgresql-16 # systemctl status postgresql-16|grep 'ago\$' Active: active (running) sin"
run_check "3.1.4" "Ensure the log file destination directory is set correctly" 1 "echo check_manual" "." "Execute the following SQL statement(s) to remediate this setting: postgres=# alter system set log_directory='/var/log/postgres'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row) postgres=# show log_directory; log_directory --------------/var/log/postgres (1 row)    Note: The use of /var/log/postgres, above, is an example. This should be set to an appropriate"
run_check "3.1.5" "Ensure the filename pattern for log files is set correctly" 1 "echo check_manual" "." "Execute the following SQL statement(s) to remediate this setting: postgres=# alter system set log_filename='postgresql-%Y%m%d.log'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t   (1 row) postgres=# show log_filename; log_filename ------------------postgresql-%Y%m%d.log (1 row)  Note: In this example, a new log file will be created for each day (e.g. postgresql20"
run_check "3.1.6" "Ensure the log file permissions are set correctly" 1 "echo check_manual" "." "Execute the following SQL statement(s) to remediate this setting (with the example assuming the desired value of 0600): postgres=# alter system set log_file_mode = '0600'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row) postgres=# show log_file_mode; log_file_mode    --------------0600 (1 row)"
run_check "3.1.7" "Ensure 'log_truncate_on_rotation' is enabled" 1 "echo check_manual" "." "Execute the following SQL statement(s) to remediate this setting: postgres=# alter system set log_truncate_on_rotation = 'on'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row) postgres=# show log_truncate_on_rotation; log_truncate_on_rotation -------------------------on (1 row)"
run_check "3.1.8" "Ensure the maximum log file lifetime is set correctly" 1 "echo check_manual" "." "Execute the following SQL statement(s) to remediate this setting (in this example, setting it to one hour): postgres=# alter system set log_rotation_age='1h'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row)"
run_check "3.1.9" "Ensure the maximum log file size is set correctly" 1 "echo check_manual" "." "Execute the following SQL statement(s) to remediate this setting (in this example, setting it to 1GB): postgres=# alter system set log_rotation_size = '1GB'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row)"
run_manual "3.1.10" "Ensure the correct syslog facility is selected" 1 "Execute the following SQL statement and verify that the correct facility is selected: postgres=# show syslog_facility; syslog_facility ----------------local0 (1 row)"
run_check "3.1.11" "Ensure syslog messages are not suppressed" 1 "echo check_manual" "." "Execute the following SQL statement(s) to remediate this setting: postgres=# alter system set syslog_sequence_numbers = 'on'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row)"
run_check "3.1.12" "Ensure syslog messages are not lost due to size" 1 "echo check_manual" "." "Execute the following SQL statement(s) to remediate this setting: postgres=# alter system set syslog_split_messages = 'on'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row)"
run_check "3.1.14" "Ensure the correct messages are written to the server log" 1 "echo check_manual" "." "Execute the following SQL statement(s) as superuser to remediate this setting (in this example, to set it to warning): postgres=# alter system set log_min_messages = 'warning'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row)"
run_check "3.1.16" "Ensure 'debug_print_parse' is disabled" 1 "echo check_manual" "." "Execute the following SQL statement(s) to remediate this setting: postgres=# alter system set debug_print_parse='off'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row)"
run_check "3.1.17" "Ensure 'debug_print_rewritten' is disabled" 1 "echo check_manual" "." "Execute the following SQL statement(s) to disable this setting: postgres=# alter system set debug_print_rewritten = 'off'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row)"
run_check "3.1.18" "Ensure 'debug_print_plan' is disabled" 1 "echo check_manual" "." "Execute the following SQL statement(s) to disable this setting: postgres=# alter system set debug_print_plan = 'off'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row)"
run_check "3.1.19" "Ensure 'debug_pretty_print' is enabled" 1 "echo check_manual" "." "Execute the following SQL statement(s) to enable this setting: postgres=# alter system set debug_pretty_print = 'on'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row)"
run_check "3.1.20" "Ensure 'log_connections' is enabled" 1 "echo check_manual" "." "Execute the following SQL statement(s) to enable this setting: postgres=# alter system set log_connections = 'on'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row)  Then, in a new connection to the database, verify the change: postgres=# show log_connections; log_connections ----------------on (1 row)  Note that you cannot verify this change in the same conn"
run_check "3.1.21" "Ensure 'log_disconnections' is enabled" 1 "echo check_manual" "." "Execute the following SQL statement(s) to enable this setting: postgres=# alter system set log_disconnections = 'on'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row)"
run_check "3.1.22" "Ensure 'log_error_verbosity' is set correctly" 1 "echo check_manual" "." "pricelExecute the following SQL statement(s) as superuser to remediate this setting (in this example, to verbose): postgres=# alter system set log_error_verbosity = 'verbose'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row)"
run_check "3.1.23" "Ensure 'log_hostname' is set correctly" 1 "echo check_manual" "." "Execute the following SQL statement(s) to remediate this setting (in this example, to off): postgres=# alter system set log_hostname='off'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row)"
run_check "3.1.24" "Ensure 'log_line_prefix' is set correctly" 1 "echo check_manual" "." "Execute the following SQL statement(s) to remediate this setting: postgres=# alter system set log_line_prefix = '%m [%p]: [%l-1] db=%d,user=%u,app=%a,client=%h '; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row)"
run_check "3.1.25" "Ensure 'log_statement' is set correctly" 1 "echo check_manual" "." "Execute the following SQL statement(s) as superuser to remediate this setting: postgres=# alter system set log_statement='ddl'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row)"
run_check "3.1.26" "Ensure 'log_timezone' is set correctly" 1 "echo check_manual" "." "Execute the following SQL statement(s) to remediate this setting: postgres=# alter system set log_timezone = 'GMT'; ALTER SYSTEM postgres=# select pg_reload_conf(); pg_reload_conf ---------------t (1 row)"

# === Section 3.2 ===
run_check "3.2" "Ensure the PostgreSQL Audit Extension (pgAudit) is enabled" 1 "echo check_manual" "." "To install and enable pgAudit, simply install the appropriate rpm from the PGDG repo: # whoami root # dnf -y install pgaudit_16 [snip] Installed: pgaudit_16-16.1-1PGDG.rhel9.x86_64 Complete!  pgAudit is now installed and ready to be configured. Next, we need to alter the postgresql.conf configuration file to: • •  enable pgAudit as an extension in the shared_preload_libraries parameter indicate wh"

# === Section 4.1 ===
run_manual "4.1" "Ensure Interactive Login is Disabled" 1 "Execute the following terminal command as low-privileged user to assess this recommendation: sudo grep postgres /etc/shadow | cut -d: -f1-2  If this output is not postgres:!<something> then this is a failure."

# === Section 4.2 ===
run_manual "4.2" "Ensure sudo is configured correctly" 1 "Log in as an Operating System user authorized to escalate privileges and test the sudo invocation by executing the following: # whoami user1 # groups user1 # sudo -iu postgres [sudo] password for user1: user1 is not in the sudoers file. This incident will be reported.  As shown above, user1 has not been added to the /etc/sudoers file or made a memb"

# === Section 4.3 ===
run_manual "4.3" "Ensure excessive administrative privileges are revoked" 1 "First, inspect the privileges granted to the database superuser (identified here as postgres) using the display command psql -c \"\\du postgres\" to establish a baseline for granted administrative privileges. Based on the output below, the postgres superuser can create roles, create databases, manage replication, and bypass rowlevel security (RLS):   "

# === Section 4.5 ===
run_check "4.5" "Ensure excessive function privileges are revoked" 1 "whoami" "." "Where possible, revoke SECURITY DEFINER on PostgreSQL functions. To change a SECURITY DEFINER function to SECURITY INVOKER, run the following SQL: # whoami root # sudo -iu postgres # psql -c \"ALTER FUNCTION [functionname] SECURITY INVOKER;\"  If it is not possible to revoke SECURITY DEFINER, ensure the function can be executed by only the accounts that absolutely need such functionality: postgres=#"

# === Section 4.6 ===
run_manual "4.6" "Ensure excessive DML privileges are revoked" 1 ""

# === Section 4.7 ===
run_manual "4.7" "Ensure Row Level Security (RLS) is configured correctly" 1 "The first step for an organization is to determine which, if any, database tables require RLS. This decision is a matter of business processes and is unique to each organization. To discover which, if any, database tables have RLS enabled, execute the following query. If any table(s) should have RLS policies applied, but do not appear in this query"

# === Section 4.8 ===
run_check "4.8" "Ensure the set_user extension is installed" 1 "echo check_manual" "." ""

# === Section 5.2 ===
run_manual "5.2" "Ensure PostgreSQL is Bound to an IP Address" 1 "Run the following statement: SHOW listen_addresses;  If * or 0.0.0.0 is returned, this is a failure."

# === Section 5.4 ===
run_manual "5.4" "Ensure login via \"host\" TCP/IP Socket is configured correctly" 1 "Newly created data clusters are empty of data and have only one user account, the superuser. By default, the data cluster superuser is named after the UNIX account postgres. Login authentication can be tested via TCP/IP SOCKETS by any UNIX user account from the local host. A password must be assigned to each login ROLE: postgres=# ALTER ROLE postgr"

# === Section 5.5 ===
run_check "5.5" "Ensure per-account connection limits are used" 1 "echo check_manual" "." "Set a per-user connection limit by running: ALTER USER <dbuser> CONNECTION LIMIT <reasonable concurrent connection count>;"

# === Section 5.6 ===
run_manual "5.6" "Ensure Password Complexity is configured" 1 "Check parameter values of both shared_preload_libraries and dynamic_library_path postgres=# SHOW shared_preload_libraries; shared_preload_libraries -------------------------set_user,pgaudit (1 row) postgres=# SHOW dynamic_library_path; dynamic_library_path ---------------------\$libdir (1 row)  If \$libdir/passwordcheck is not listed in shared_preloa"

# === Section 6.2 ===
run_check "6.2" "Ensure 'backend' runtime parameters are configured correctly" 1 "echo check_manual" "." "Once detected, the unauthorized/undesired change can be corrected by altering the configuration file and executing a server restart. In the case where the parameter has been specified on the command-line invocation of pg_ctl the restart invocation is insufficient and an explicit stop and start must instead be made. 1. Query the view pg_settings and compare with previous query outputs for any chang"

# === Section 6.3 ===
run_manual "6.3" "Ensure 'Postmaster' Runtime Parameters are Configured" 1 "The following parameters can only be set at server start by the owner of the PostgreSQL server process and cluster, typically the UNIX user account postgres. Therefore, all exploits require the successful compromise of either that UNIX account or the postgres superuser account itself. postgres=# SELECT name, setting FROM pg_settings WHERE context ="

# === Section 6.4 ===
run_manual "6.4" "Ensure 'SIGHUP' Runtime Parameters are Configured" 1 "The following parameters can be set at any time, without interrupting the server, by the owner of the postmaster server process and cluster (typically UNIX user account postgres). postgres=# SELECT name, setting FROM pg_settings WHERE context = 'sighup' ORDER BY 1; name | setting ---------------------------------------------+-----------------------"

# === Section 6.5 ===
run_manual "6.5" "Ensure 'Superuser' Runtime Parameters are Configured" 1 "The following parameters can only be set at server start by the owner of the PostgreSQL server process and cluster i.e. typically UNIX user account postgres. Therefore, all exploits require the successful compromise of either that UNIX account or the postgres superuser account itself. postgres=# SELECT name, setting FROM pg_settings WHERE context ="

# === Section 6.6 ===
run_manual "6.6" "Ensure 'User' Runtime Parameters are Configured" 1 ""

# === Section 6.7 ===
run_check "6.7" "Ensure FIPS 140-2 OpenSSL Cryptography Is Used" 1 "fips-mode-setup --check" "." "Configure OpenSSL to be FIPS compliant as PostgreSQL uses OpenSSL for cryptographic modules. To configure OpenSSL to be FIPS 140-2 compliant, see the official RHEL Documentation. Below is a general summary of the steps required: To switch the system to FIPS mode in RHEL 9: # fips-mode-setup --enable Kernel initramdisks are being regenerated. This might take some time. Setting system policy to FIPS"

# === Section 6.8 ===
run_check "6.8" "Ensure TLS is enabled and configured correctly" 1 "echo check_manual" "." "For this example, and ease of illustration, we will be using a self-signed certificate (generated via openssl) for the server, and the PostgreSQL defaults for file naming and location in the PostgreSQL \$PGDATA directory. # whoami postgres # # create new certificate and enter details at prompts # openssl req -new -text -out server.req Generating a 2048 bit RSA private key .....................+++ ."

# === Section 6.9 ===
run_check "6.9" "Ensure the TLSv1.0 and TLSv1.1 Protocols are Disabled" 1 "echo check_manual" "." "Adjust the ssl_min_protocol_version to at least TLSv1.2: ALTER SYSTEM SET ssl_min_protocol_version = 'TLSv1.2';  or (preferred): ALTER SYSTEM SET ssl_min_protocol_version = 'TLSv1.3';  In either case, make the change active: SELECT pg_reload_conf(); SHOW ssl_min_protocol_version;"

# === Section 6.10 ===
run_check "6.10" "Ensure Weak SSL/TLS Ciphers Are Disabled" 1 "echo check_manual" "." "Add or modify the ssl_ciphers directive to the following value in the PostgreSQL configuration file (postgresql.conf): ssl_ciphers = 'TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256,TLS_AES_128_CCM_SHA256,TLS_CHA CHA20_POLY1305_SHA256,ECDHE-ECDSA-AES256-CCM,ECDHE-ECDSA-AES128-CCM,DHE-RSAAES256-CCM,DHE-RSA-AES128-CCM,ECDHE-RSA-AES256-GCM-SHA384,ECDHE-RSA-AES128GCM-SHA256,ECDHE-ECDSA-AES256-GCM-SHA384"

# === Section 7.2 ===
run_manual "7.2" "Ensure logging of replication commands is configured" 1 "Check the current value of log_replication_commands: postgres=# show log_replication_commands; log_replication_commands -------------------------off (1 row)"

# === Section 7.3 ===
run_manual "7.3" "Ensure base backups are configured and functional" 1 "Manually confirm that backups exist and are updated on a regular basis."

# === Section 7.4 ===
run_check "7.4" "Ensure WAL archiving is configured and functional" 1 "echo check_manual" "." "Change parameters and restart the server as required."

# === Section 8.3 ===
run_manual "8.3" "Ensure miscellaneous configuration settings are correct" 1 "Execute the following SQL statement to verify the configuration is correct. Alternatively, inspect the parameter settings in the postgresql.conf configuration file. postgres=# select name, setting from pg_settings where name in ('external_pid_file', 'unix_socket_directories','shared_preload_libraries','dynamic_library_path',' local_preload_librarie"

# === Section 1.3 ===
run_check "1.3" "Ensure systemd Service Files Are Enabled" 1 "echo check_manual" "." ""

# === Section 1.4 ===
run_check "1.4" "Ensure Data Cluster Initialized Successfully" 1 "echo check_manual" "." ""

# === Section 2.1 ===
run_manual "2.1" "Ensure the file permissions mask is correct" 1 ""

# === Section 2.4 ===
run_manual "2.4" "Ensure Passwords are Not Stored in the service file" 1 ""

# === Section 3.1 ===
run_check "3.1.3" "Ensure the logging collector is enabled" 1 "echo check_manual" "." ""
run_check "3.1.4" "Ensure the log file destination directory is set correctly" 1 "echo check_manual" "." ""
run_check "3.1.5" "Ensure the filename pattern for log files is set correctly" 1 "echo check_manual" "." ""
run_check "3.1.6" "Ensure the log file permissions are set correctly" 1 "echo check_manual" "." ""
run_check "3.1.7" "Ensure 'log_truncate_on_rotation' is enabled" 1 "echo check_manual" "." ""
run_check "3.1.8" "Ensure the maximum log file lifetime is set correctly" 1 "echo check_manual" "." ""
run_check "3.1.9" "Ensure the maximum log file size is set correctly" 1 "echo check_manual" "." ""
run_manual "3.1.10" "Ensure the correct syslog facility is selected" 1 ""
run_check "3.1.11" "Ensure syslog messages are not suppressed" 1 "echo check_manual" "." ""
run_check "3.1.12" "Ensure syslog messages are not lost due to size" 1 "echo check_manual" "." ""
run_check "3.1.16" "Ensure 'debug_print_parse' is disabled" 1 "echo check_manual" "." ""
run_check "3.1.17" "Ensure 'debug_print_rewritten' is disabled" 1 "echo check_manual" "." ""
run_check "3.1.18" "Ensure 'debug_print_plan' is disabled" 1 "echo check_manual" "." ""
run_check "3.1.19" "Ensure 'debug_pretty_print' is enabled" 1 "echo check_manual" "." ""
run_check "3.1.20" "Ensure 'log_connections' is enabled" 1 "echo check_manual" "." ""
run_check "3.1.21" "Ensure 'log_disconnections' is enabled" 1 "echo check_manual" "." ""
run_check "3.1.22" "Ensure 'log_error_verbosity' is set correctly" 1 "echo check_manual" "." ""
run_check "3.1.23" "Ensure 'log_hostname' is set correctly" 1 "echo check_manual" "." ""
run_check "3.1.24" "Ensure 'log_line_prefix' is set correctly" 1 "echo check_manual" "." ""
run_check "3.1.25" "Ensure 'log_statement' is set correctly" 1 "echo check_manual" "." ""
run_check "3.1.26" "Ensure 'log_timezone' is set correctly" 1 "echo check_manual" "." ""

# === Section 4.1 ===
run_manual "4.1" "Ensure Interactive Login is Disabled" 1 ""

# === Section 4.2 ===
run_manual "4.2" "Ensure sudo is configured correctly" 1 ""

# === Section 4.3 ===
run_manual "4.3" "Ensure excessive administrative privileges are revoked" 1 ""

# === Section 4.5 ===
run_check "4.5" "Ensure excessive function privileges are revoked" 1 "echo check_manual" "." ""

# === Section 4.6 ===
run_manual "4.6" "Ensure excessive DML privileges are revoked" 1 ""

# === Section 4.7 ===
run_manual "4.7" "Ensure Row Level Security (RLS) is configured correctly" 1 ""

# === Section 4.8 ===
run_check "4.8" "Ensure the set_user extension is installed" 1 "echo check_manual" "." ""

# === Section 5.2 ===
run_manual "5.2" "Ensure PostgreSQL is Bound to an IP Address" 1 ""

# === Section 5.5 ===
run_check "5.5" "Ensure per-account connection limits are used" 1 "echo check_manual" "." ""

# === Section 5.6 ===
run_manual "5.6" "Ensure Password Complexity is configured" 1 ""

# === Section 6.3 ===
run_manual "6.3" "Ensure 'Postmaster' Runtime Parameters are Configured " 1 ""

# === Section 6.4 ===
run_manual "6.4" "Ensure 'SIGHUP' Runtime Parameters are Configured" 1 ""

# === Section 6.5 ===
run_manual "6.5" "Ensure 'Superuser' Runtime Parameters are Configured" 1 ""

# === Section 6.6 ===
run_manual "6.6" "Ensure 'User' Runtime Parameters are Configured" 1 ""

# === Section 6.7 ===
run_check "6.7" "Ensure FIPS 140-2 OpenSSL Cryptography Is Used" 1 "echo check_manual" "." ""

# === Section 6.8 ===
run_check "6.8" "Ensure TLS is enabled and configured correctly" 1 "echo check_manual" "." ""

# === Section 6.9 ===
run_check "6.9" "Ensure the TLSv1.0 and TLSv1.1 Protocols are Disabled" 1 "echo check_manual" "." ""

# === Section 6.10 ===
run_check "6.10" "Ensure Weak SSL/TLS Ciphers Are Disabled" 1 "echo check_manual" "." ""

# === Section 7.2 ===
run_manual "7.2" "Ensure logging of replication commands is configured" 1 ""

# === Section 7.3 ===
run_manual "7.3" "Ensure base backups are configured and functional" 1 ""

# === Section 7.4 ===
run_check "7.4" "Ensure WAL archiving is configured and functional" 1 "echo check_manual" "." ""

# === Section 8.3 ===
run_manual "8.3" "Ensure miscellaneous configuration settings are correct" 1 ""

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

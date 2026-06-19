#!/usr/bin/env bash
# ============================================================
# CIS NGINX Benchmark
# Version: v3.0.0
# Secure Configuration Review (SCR) Audit Script
# All 54 test cases extracted from official CIS Benchmark PDF
# ============================================================

BENCHMARK="CIS NGINX Benchmark"
VERSION="v3.0.0"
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

# === Section 5.2 ===
run_manual "5.2.1" "Ensure timeout values for reading the client header and body are set correctly" 1 ""

# === Section 5.3 ===
run_manual "5.3.2" "Ensure that Content Security Policy (CSP) is enabled and configured properly" 1 ""

# === Section 1.1 ===
run_manual "1.1.1" "Ensure NGINX is installed" 1 "1. Verify Installation and Version: Run the following command to display the installed NGINX version: # Note: It's an uppercase V nginx -V  2. Evaluation: • •  Verify Output: The command must return an installed version (e.g., nginx version: nginx/1.28.0). If the command is not found, NGINX is not installed. Check Version: Ensure the version number"

# === Section 1.2 ===
run_manual "1.2.2" "Ensure the latest software package is installed" 1 "To verify your NGINX package is up to date, run the following command (example): Redhat: dnf info nginx"

# === Section 2.1 ===
run_manual "2.1.1" "Ensure only required dynamic modules are loaded" 1 "1. Audit Dynamic Modules (Actionable): Run the following command to check for actively loaded dynamic modules: nginx -T 2>/dev/null | grep \"load_module\"  Evaluation: • •  If the output is empty, no dynamic modules are loaded (PASS). If output exists (e.g., load_module modules/ngx_http_geoip_module.so;), verify that each listed module is required fo"

# === Section 2.2 ===
run_manual "2.2.2" "Ensure the NGINX service account is locked" 1 "1. Identify the User: nginx -T 2>/dev/null | grep -i \"^user\"  (Note the user, e.g., nginx) 2. Check Lock Status: Run the following command for the identified user: passwd -S nginx  Evaluation: Verify that the output indicates a locked status: • •  RHEL: Shows LK or Password locked. Debian/Ubuntu: Shows L."
run_manual "2.2.3" "Ensure the NGINX service account has an invalid shell" 1 "1. Identify the User: nginx -T 2>/dev/null | grep -i \"^user\"  (Note the user, e.g., nginx) 2. Verify Shell: Run the following command to inspect the configured shell for the identified user: getent passwd nginx  (Replace nginx with the actual user found in step 1) Evaluation: Examine the last field of the output (the shell). • •  PASS: The shell is"

# === Section 2.3 ===
run_manual "2.3.1" "Ensure NGINX directories and files are owned by root" 1 "1. Identify Configuration Directory: Run nginx -V and look for --conf-path to find the main configuration file location (e.g., /etc/nginx/nginx.conf). The directory containing this file is the target. 2. Verify Ownership: Run the following command to audit the ownership of the configuration directory and its contents: find /etc/nginx -name \"*\" \\( -"
run_manual "2.3.2" "Ensure access to NGINX directories and files is restricted" 1 "1. Identify Configuration Directory: Run nginx -V and identify the --conf-path to determine the configuration root (e.g., /etc/nginx). 2. Audit Directory Permissions: Run the following command to find directories with loose permissions: find /etc/nginx -type d -exec stat -Lc \"%n %a\" {} +  Evaluation: Verify that the output shows permissions of 750 "
run_manual "2.3.3" "Ensure the NGINX process ID (PID) file is secured" 1 "1. Identify PID File Location: Run nginx -V and look for the --pid-path argument to confirm the location (e.g., /run/nginx.pid or /var/run/nginx.pid). 2. Verify Ownership and Permissions: Run the following command (substituting the identified path): stat -Lc \"%U:%G %a\" /run/nginx.pid  Evaluation: • •  Ownership: Must be root:root. Permissions: Must"

# === Section 2.4 ===
run_manual "2.4.2" "Ensure requests for unknown host names are rejected" 1 "1. Review Configuration: Check for the existence of a default server block that handles unknown hosts. nginx -T 2>/dev/null | grep -Ei \"listen.*default_server|ssl_reject_handshake\"  Evaluation: • • •  Ensure a server block exists with listen ... default_server. Verify it contains return 444; (closes connection) or a 4xx error code. For HTTPS/TLS: V"
run_manual "2.4.3" "Ensure keepalive_timeout is 10 seconds or less, but not 0" 1 "To check the current setting for the keepalive_timeout directive, issue the below command. You should also manually check your nginx configuration for include statements that may be located outside the /etc/nginx directory. If none of these are present, the value is set at the default. grep -ir keepalive_timeout /etc/nginx  The output of the comman"
run_manual "2.4.4" "Ensure send_timeout is set to 10 seconds or less, but not 0" 1 "To check the current setting for the send_timeout directive, issue the below command. You should also manually check your nginx configuration for include statements that may be located outside the /etc/nginx directory. If none of these are present, the value is set at the default. grep -ir send_timeout /etc/nginx  The output of the command should b"

# === Section 2.5 ===
run_manual "2.5.1" "Ensure server_tokens directive is set to \`off\`" 1 "In the NGINX configuration file nginx.conf, verify the server_tokens directive is set to off. To do this, check the response headers for the server header by issuing this command: curl -I 127.0.0.1 | grep -i server  The output should not contain the server header providing your server version, such as the below: Server: nginx/1.28.0"
run_manual "2.5.3" "Ensure hidden file serving is disabled" 1 "1. Check Configuration: Search the loaded configuration for hidden file protection rules: nginx -T 2>/dev/null | grep \"location.*\\\\\\.\"  Evaluation: •  Look for a block like location ~ /\\. { deny all; ... }.  2. Functional Test (Recommended): Try to access a dummy hidden file: curl -k -I https://127.0.0.1/.git/HEAD  Evaluation: • •  PASS: Returns 40"

# === Section 3.1 ===
run_manual "3.1" "Ensure detailed logging is enabled" 1 "1. Verify Log Format Configuration: Inspect the log_format directives in your configuration: nginx -T 2>/dev/null | grep -i \"log_format\"  Evaluation: • •  Confirm that a detailed format (preferably JSON) is defined. Verify that the format includes critical fields: \$time_iso8601, \$remote_addr, \$remote_user, \$request, \$status, \$http_user_agent.    2."

# === Section 3.2 ===
run_manual "3.2" "Ensure access logging is enabled" 1 "1. Verify Configuration: Inspect the fully loaded configuration for log settings: nginx -T 2>/dev/null | grep -i \"access_log\"    Evaluation: Destination Check: Verify that access_log directives point to a valid local file path (e.g., /var/log/nginx/access.json) for ingestion by log shippers. Status Check: Identify any instances of access_log off;. "

# === Section 3.4 ===
run_manual "3.4" "Ensure proxies pass source IP information" 1 "1. Verify Configuration: Check the active configuration for proxy header directives in proxied locations: nginx -T 2>/dev/null | grep -E \"proxy_set_header (X-Real-IP|X-Forwarded-For)\"  Evaluation: •  •  •  Presence: Verify that proxy_set_header X-Forwarded-For and proxy_set_header X-Real-IP are present in location blocks that use proxy_pass (or grp"

# === Section 4.1 ===
run_manual "4.1.1" "Ensure HTTP is redirected to HTTPS" 1 "To verify your server listening configuration, check your web server or proxy configuration file. The default web server configuration file is /etc/nginx/conf.d/default.conf, and the default proxy configuration file is /etc/nginx/nginx.conf. The configuration file should return a statement redirecting to HTTPS. This should be similar to the code be"
run_manual "4.1.2" "Ensure a trusted certificate and trust chain is installed" 1 "Run this command to find the file location of your certificate: grep -ir ssl_certificate /etc/nginx/  The output of your command should look similar to the below output. If there is no output, you do not have a certificate installed. Web Server: /etc/nginx/nginx.conf: /etc/nginx/nginx.conf:  ssl_certificate /etc/nginx/cert.pem; ssl_certificate_key "
run_manual "4.1.3" "Ensure private key permissions are restricted" 1 "Verify the permissions on the key file are 400. This can be found by running the following command. You should replace /etc/nginx/nginx.key with the location of your key file. find /etc/nginx/ -name '*.key' -exec stat -Lc \"%n %a\" {} +  The output should show mode 400 or more restrictive Example: /etc/nginx/nginx.key 400"
run_manual "4.1.4" "Ensure only modern TLS protocols are used" 1 "You can verify which SSL/TLS protocols your server uses by issuing the below command to see the configured cipher suites on the server. If anything older than TLS 1.3 is implemented or nothing appears, this recommendation is not implemented. grep -ir ssl_protocol /etc/nginx  Note: Depending on your configuration, you may see different results. The "
run_manual "4.1.8" "Ensure HTTP Strict Transport Security (HSTS) is enabled" 1 "Run the following command to inspect the fully loaded NGINX configuration for the Strict-Transport-Security header: nginx -T 2>/dev/null | grep -i 'Strict-Transport-Security'  Verify that the output includes a header with the following components: • • •  A max-age directive of at least 31536000 (one year), with 63072000 (two years) being the recomm"
run_manual "4.1.10" "Ensure the upstream traffic server certificate is trusted" 2 "Run the following command to inspect the fully loaded NGINX configuration for the three required directives within the relevant proxy location block: nginx -T 2>/dev/null | grep -E '^\\s*(proxy_ssl_verify|proxy_ssl_trusted_certificate|proxy_ssl_name)'  Verify that the output contains the following directives: • • •  proxy_ssl_verify on; proxy_ssl_tr"
run_manual "4.1.11" "Ensure Secure Session Resumption is Enabled" 1 "Run the following command to verify that ssl_session_tickets is not explicitly turned off. # This command should produce NO output. grep -ir \"ssl_session_tickets\" /etc/nginx/ | grep -i \"off\"  If the command produces any output containing ssl_session_tickets off;, this recommendation is not implemented."
run_manual "4.1.12" "Ensure HTTP/3.0 is used" 2 "Run the following command to inspect the fully loaded NGINX configuration: nginx -T 2>/dev/null | grep -E '^\\s*(listen|add_header.*Alt-Svc)'  Verify the following in the output for your primary server block: 1. The TCP listen directive includes the http2 parameter: listen 443 ssl http2; 2. A UDP listen directive with the quic parameter exists: list"

# === Section 5.1 ===
run_manual "5.1.2" "Ensure only approved HTTP methods are allowed" 1 "1. Configuration Inspection: Run the following command to analyze the fully loaded NGINX configuration for any method-limiting directives: nginx -T 2>/dev/null | grep -E '(\\\$request_method|limit_except)'  Review the configuration to ensure that either a limit_except block or an if (\$request_method) block is correctly implemented for the relevant lo"

# === Section 5.2 ===
run_manual "5.2.2" "Ensure the maximum request body size is set correctly" 1 "Run the following command to inspect the fully loaded NGINX configuration for the client_max_body_size directive: nginx -T 2>/dev/null | grep -E '^\\s*(client_max_body_size)'  Verify that a global client_max_body_size is set in the http block. For any location blocks that override this value (e.g., for uploads), manually verify that the increased li"
run_manual "5.2.3" "Ensure the maximum buffer size for URIs is defined" 1 "This is a manual check that requires context. 1. Run the following command to see if the directive is explicitly set: nginx -T 2>/dev/null | grep 'large_client_header_buffers'  2. Evaluate the result: • • •  No output: The server is using the default value of 4 8k. This is considered compliant and secure for general use. Output shows large_client_h"
run_manual "5.2.4" "Ensure the number of connections per IP address is limited" 2 "This is a manual check requiring context. 1. Run the following command to inspect the loaded NGINX configuration for connection limiting rules: nginx -T 2>/dev/null | grep -E '^\\s*(limit_conn_zone|limit_conn)'  2. Manually evaluate the findings: Is a limit_conn_zone defined in the http block? Is a limit_conn directive applied in the appropriate ser"
run_manual "5.2.5" "Ensure rate limits by IP address are set" 2 "This is a manual check requiring context. 1. Run the following command to find rate-limiting rules: nginx -T 2>/dev/null | grep -E '^\\s*(limit_req_zone|limit_req)'    2. Manually evaluate the findings: • •  •  Is a limit_req_zone defined in the http block? Important, where is limit_req applied? Is it applied globally (server Block or location /)? T"

# === Section 1.1 ===
run_manual "1.1.1" "Ensure NGINX is installed" 1 ""

# === Section 1.2 ===
run_manual "1.2.2" "Ensure the latest software package is installed" 1 ""

# === Section 2.1 ===
run_manual "2.1.1" "Ensure only required dynamic modules are loaded" 1 ""

# === Section 2.2 ===
run_manual "2.2.2" "Ensure the NGINX service account is locked" 1 ""
run_manual "2.2.3" "Ensure the NGINX service account has an invalid shell" 1 ""

# === Section 2.3 ===
run_manual "2.3.1" "Ensure NGINX directories and files are owned by root" 1 ""
run_manual "2.3.3" "Ensure the NGINX process ID (PID) file is secured" 1 ""

# === Section 2.4 ===
run_manual "2.4.2" "Ensure requests for unknown host names are rejected" 1 ""

# === Section 2.5 ===
run_manual "2.5.1" "Ensure server_tokens directive is set to \`off\`" 1 ""
run_manual "2.5.3" "Ensure hidden file serving is disabled" 1 ""

# === Section 3.1 ===
run_manual "3.1" "Ensure detailed logging is enabled" 1 ""

# === Section 3.2 ===
run_manual "3.2" "Ensure access logging is enabled" 1 ""

# === Section 3.4 ===
run_manual "3.4" "Ensure proxies pass source IP information" 1 ""

# === Section 4.1 ===
run_manual "4.1.1" "Ensure HTTP is redirected to HTTPS" 1 ""
run_manual "4.1.2" "Ensure a trusted certificate and trust chain is installed" 1 ""
run_manual "4.1.3" "Ensure private key permissions are restricted" 1 ""
run_manual "4.1.4" "Ensure only modern TLS protocols are used" 1 ""
run_manual "4.1.10" "Ensure the upstream traffic server certificate is trusted" 1 ""
run_manual "4.1.12" "Ensure HTTP/3.0 is used" 1 ""

# === Section 5.1 ===
run_manual "5.1.2" "Ensure only approved HTTP methods are allowed" 1 ""

# === Section 5.2 ===
run_manual "5.2.2" "Ensure the maximum request body size is set correctly" 1 ""
run_manual "5.2.3" "Ensure the maximum buffer size for URIs is defined" 1 ""
run_manual "5.2.5" "Ensure rate limits by IP address are set" 1 ""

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

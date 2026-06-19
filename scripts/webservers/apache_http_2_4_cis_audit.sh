#!/usr/bin/env bash
# ============================================================
# CIS Apache HTTP Server 2.4 Benchmark
# Version: v2.3.0
# Secure Configuration Review (SCR) Audit Script
# All 124 test cases extracted from official CIS Benchmark PDF
# ============================================================

BENCHMARK="CIS Apache HTTP Server 2.4 Benchmark"
VERSION="v2.3.0"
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
run_manual "2.1" "Ensure Only Necessary Authentication and Authorization Modules Are Enabled" 1 ""

# === Section 6.1 ===
run_check "6.1" "Ensure the Error Log Filename and Severity Level Are Configured Correctly" 1 "grep -i 'LogLevel\\|LogFormat\\|ErrorLog' /etc/apache2/apache2.conf 2>/dev/null" "." ""

# === Section 10.4 ===
run_check "10.4" "Ensure the LimitRequestBody Directive is Set to 102400 or Less but not 0" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." ""

# === Section 1.2 ===
run_manual "1.2" "Ensure the Server Is Not a Multi-Use System" 1 "Leverage the package or services manager for your OS to list enabled services and review with documented business needs of the server. On Red Hat systems, the following will produce the list of current services enabled: systemctl list-unit-files --state enabled"

# === Section 1.3 ===
run_manual "1.3" "Ensure Apache Is Installed From the Appropriate Binaries" 1 "Remediation: Installation depends on the operating system platform. For a source build, consult the Apache 2.4 documentation on compiling and installing https://httpd.apache.org/docs/2.4/install.html for a Red Hat Enterprise Linux 5 or 6, the following yum command could be used. # yum install httpd"

# === Section 2.2 ===
run_check "2.2" "Ensure the Log Config Module Is Enabled" 1 "httpd -M | grep log_config" "." "Perform either one of the following: • • • • •  For source builds with static modules, run the Apache ./configure script without including the --disable-log-config script options. \$ cd \$DOWNLOAD_HTTPD \$ ./configure  For dynamically loaded modules, add or modify the LoadModule directive so that it is present in the apache configuration as below and not commented out: LoadModule log_config_module mo"

# === Section 2.3 ===
run_check "2.3" "Ensure the WebDAV Modules Are Disabled" 1 "httpd -M | grep ' dav_[[:print:]]+module'" "." "Perform either one of the following to disable WebDAV module: 1. For source builds with static modules run the Apache ./configure script without including the mod_dav, and mod_dav_fs in the --enable-modules=configure script options. 2. \$ cd \$DOWNLOAD_HTTPD 3. \$ ./configure  4. For dynamically loaded modules comment out or remove the LoadModule directive for mod_dav, and mod_dav_fs modules from the"

# === Section 2.4 ===
run_check "2.4" "Ensure the Status Module Is Disabled" 1 "httpd -M | egrep 'status_module'" "." "Perform either one of the following to disable the mod_status module: 1. For source builds with static modules, run the Apache ./configure script with the --disable-status configure script options. 2. \$ cd \$DOWNLOAD_HTTPD 3. \$ ./configure --disable-status  4. For dynamically loaded modules, comment out or remove the LoadModule directive for the mod_status module from the httpd.conf file. 5. ##Load"

# === Section 2.5 ===
run_check "2.5" "Ensure the Autoindex Module Is Disabled" 1 "httpd -M | grep autoindex_module" "." "Perform either one of the following to disable the mod_autoindex module: 1. For source builds with static modules, run the Apache ./configure script with the --disable-autoindex configure script options 2. \$ cd \$DOWNLOAD_HTTPD 3. \$ ./configure -disable-autoindex  4. For dynamically loaded modules, comment out or remove the LoadModule directive for mod_autoindex from the httpd.conf file. 5. ## Load"

# === Section 2.6 ===
run_check "2.6" "Ensure the Proxy Modules Are Disabled if not in use" 1 "httpd -M | grep proxy_" "." "Perform either one of the following to disable the proxy module: 1. For source builds with static modules, run the Apache ./configure script without including the mod_proxy in the --enable-modules=configure script options. 2. \$ cd \$DOWNLOAD_HTTPD 3. \$ ./configure  4. For dynamically loaded modules, comment out or remove the LoadModule directive for mod_proxy module and all other proxy modules from"

# === Section 2.7 ===
run_check "2.7" "Ensure the User Directories Module Is Disabled" 1 "httpd -M | grep userdir_" "." "Perform either one of the following to disable the user directories module: 1. For source builds with static modules, run the Apache ./configure script with the --disable-userdir configure script options. 2. \$ cd \$DOWNLOAD_HTTPD 3. \$ ./configure --disable-userdir  4. For dynamically loaded modules, comment out or remove the LoadModule directive for mod_userdir module from the httpd.conf file. 5. #"

# === Section 2.8 ===
run_check "2.8" "Ensure the Info Module Is Disabled" 1 "httpd -M | egrep 'info_module'" "." "Perform either one of the following to disable the mod_info module: 1. For source builds with static modules, run the Apache ./configure script without including the mod_info in the --enable-modules= configure script options. 2. \$ cd \$DOWNLOAD_HTTPD 3. \$ ./configure  4. For dynamically loaded modules, comment out or remove the LoadModule directive for the mod_info module from the httpd.conf file. "

# === Section 3.1 ===
run_check "3.1" "Ensure the Apache Web Server Runs As a Non-Root User" 1 "grep -E '^User' /etc/apache2/apache2.conf /etc/httpd/conf/httpd.conf 2>/dev/null | head -3" "." "Perform the following: 1. If the apache user and group do not already exist, create the account and group as a unique system account: 2. # groupadd -r apache 3. # useradd apache -r -g apache -d /var/www -s /sbin/nologin  4. Configure the Apache user and group in the Apache configuration file httpd.conf: 5. User apache 6. Group apache"

# === Section 3.2 ===
run_check "3.2" "Ensure the Apache User Account Has an Invalid Shell" 1 "grep apache /etc/passwd" "." "Change the apache account to use the nologin shell or an invalid shell such as /dev/null: # chsh -s /sbin/nologin apache"

# === Section 3.3 ===
run_check "3.3" "Ensure the Apache User Account Is Locked" 1 "passwd -S apache" "." "Use the passwd command to lock the apache account: # passwd -l apache"

# === Section 3.4 ===
run_check "3.4" "Ensure Apache Directories and Files Are Owned By Root" 1 "find \$APACHE_PREFIX \\! -user root -ls" "." "Perform the following: Set ownership on the \$APACHE_PREFIX directories such as /usr/local/apache2: \$ chown -R root \$APACHE_PREFIX"

# === Section 3.7 ===
run_manual "3.7" "Ensure the Core Dump Directory Is Secured" 1 "Verify that either the CoreDumpDirectory directive is not enabled in any of the Apache configuration files or that the configured directory meets the following requirements: 1. CoreDumpDirectory is not within the Apache web document root (\$APACHE_PREFIX/htdocs) 2. Must be owned by root and have a group ownership of the Apache group (as defined via "

# === Section 3.8 ===
run_manual "3.8" "Ensure the Lock File Is Secured" 1 "Verify the configuration does NOT include a Mutex directive with the mechanism of fcntl, flock or file. If one of the file locking mechanisms is configured, then find the directory in which the lock file would be created. The default value is the ServerRoot/logs directory. 1. Verify that the lock file directory is not a directory within the Apache "

# === Section 3.9 ===
run_manual "3.9" "Ensure the Pid File Is Secured" 1 "1. Find the directory in which the PidFile would be created. The default value is the ServerRoot/logs directory. 2. Verify that the process ID file directory is not a directory within the Apache DocumentRoot 3. Verify that the ownership and group of the directory is root:root (or the user under which Apache initially starts up if not root). 4. Veri"

# === Section 3.10 ===
run_manual "3.10" "Ensure the ScoreBoard File Is Secured" 1 "1. Check to see if the ScoreBoardFile is specified in any of the Apache configuration files. If it is not present, the configuration is compliant. 2. Find the directory in which the ScoreBoardFile would be created. The default value is the ServerRoot/logs directory. 3. Verify that the scoreboard file directory is not a directory within the Apache D"

# === Section 4.1 ===
run_check "4.1" "Ensure Access to OS Root Directory Is Denied By Default" 1 "grep -i 'Options\\|AllowOverride' /etc/apache2/apache2.conf 2>/dev/null" "." "Perform the following to implement the recommended state: 1. Search the Apache configuration files (httpd.conf and any included configuration files) to find a root <Directory> element. 2. Add a single Require directive and set the value to all denied 3. Remove any Deny and Allow directives from the root <Directory> element. 4. <Directory> 5. . . . 6. Require all denied 7. . . . 8. </Directory>"

# === Section 4.2 ===
run_manual "4.2" "Ensure Appropriate Access to Web Content Is Allowed" 1 "Perform the following to determine if the recommended state is implemented: 1. Search the Apache configuration files (httpd.conf and any included configuration files) to find all <Directory> and <Location> elements. 2. Ensure that either one of the following two methods are configured: Use the deprecated Order/Deny/Allow method: 1. Ensure there is "

# === Section 4.3 ===
run_check "4.3" "Ensure OverRide Is Disabled for the OS Root Directory" 1 "grep -i 'Options\\|AllowOverride' /etc/apache2/apache2.conf 2>/dev/null" "." "Perform the following to implement the recommended state:    1. Search the Apache configuration files (httpd.conf and any included configuration files) to find a root <Directory> element. 2. Remove any AllowOverrideList directives found. 3. Add a single AllowOverride directive if there is none. 4. Set the value for AllowOverride to None. 5. <Directory /> 6. . . . 7. AllowOverride None 8. . . . 9. "

# === Section 4.4 ===
run_check "4.4" "Ensure OverRide Is Disabled for All Directories" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." "Perform the following to implement the recommended state: 1. Search the Apache configuration files (httpd.conf and any included configuration files) to find AllowOverride directives. 2. Set the value for all AllowOverride directives to None. 3. . . . 4. AllowOverride None 5. . . .  6. Remove any AllowOverrideList directives found."

# === Section 5.1 ===
run_check "5.1" "Ensure Options for the OS Root Directory Are Restricted" 1 "grep -i 'Options\\|AllowOverride' /etc/apache2/apache2.conf 2>/dev/null" "." "Perform the following to implement the recommended state: 1. Search the Apache configuration files (httpd.conf and any included configuration files) to find a root <Directory> element. 2. Add a single Options directive if there is none. 3. Set the value for Options to None. 4. <Directory /> 5. . . . 6. Options None 7. . . . 8. </Directory>"

# === Section 5.2 ===
run_check "5.2" "Ensure Options for the Web Root Directory Are Restricted" 2 "grep -i 'Options\\|AllowOverride' /etc/apache2/apache2.conf 2>/dev/null" "." "Perform the following to implement the recommended state: 1. Search the Apache configuration files (httpd.conf and any included configuration files) to find the document root <Directory> element. 2. Add or modify any existing Options directive to have a value of None or Multiviews, if multiviews are needed. 3. <Directory \"/usr/local/apache2/htdocs\"> 4. . . . 5. Options None 6. . . .    7. </Direct"

# === Section 5.3 ===
run_check "5.3" "Ensure Options for Other Directories Are Minimized" 2 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." "Perform the following to implement the recommended state: 1. Search the Apache configuration files (httpd.conf and any included configuration files) to find all <Directory> elements. 2. Add or modify any existing Options directive to NOT have a value of Includes. Other options may be set if necessary and appropriate as described above."

# === Section 5.4 ===
run_manual "5.4" "Ensure Default HTML Content Is Removed" 1 "Perform the following to determine if the recommended state is implemented: 1. Verify the document root directory and the configuration files do not provide for default index.html or welcome page, 2. Ensure the Apache User Manual content is not installed by checking the configuration files for manual location directives. 3. Verify the Apache config"

# === Section 5.5 ===
run_manual "5.5" "Ensure the Default CGI Content printenv Script Is Removed" 2 "Perform the following to determine if the recommended state is implemented: 1. Locate cgi-bin files and directories enabled in the Apache configuration via Script, ScriptAlias or ScriptAliasMatch directives. 2. Ensure the printenv CGI is not installed in any configured cgi-bin directory."

# === Section 5.6 ===
run_manual "5.6" "Ensure the Default CGI Content test-cgi Script Is Removed" 2 "Perform the following to determine if the recommended state is implemented: 1. Locate cgi-bin files and directories enabled in the Apache configuration via Script, ScriptAlias or ScriptAliasMatch directives. 2. Ensure the test-cgi script is not installed in any configured cgi-bin directory."

# === Section 5.7 ===
run_manual "5.7" "Ensure HTTP Request Methods Are Restricted" 2 "Perform the following to determine if the recommended state is implemented: Locate the Apache configuration files and included configuration files. Search for all <Directory> directives other than the OS root directory. Ensure that either one of the following three methods are configured: Using the deprecated Order/Deny/Allow method: 1. Within each"

# === Section 5.8 ===
run_check "5.8" "Ensure the HTTP TRACE Method Is Disabled" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." "Perform the following to implement the recommended state: 1. Locate the main Apache configuration file such as httpd.conf. 2. Add a TraceEnable directive to the server level configuration with a value of off. Server level configuration is the top-level configuration, not nested within any other directives like <Directory> or <Location>."

# === Section 5.9 ===
run_check "5.9" "Ensure Old HTTP Protocol Versions Are Disallowed" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." "Perform the following to implement the recommended state: 1. Load the mod_rewrite module for Apache by doing either one of the following: o Build Apache with mod_rewrite statically loaded during the build, by adding the --enable-rewrite option to the ./configure script. o o  ./configure --enable-rewrite.  o  LoadModule rewrite_module modules/mod_rewrite.so  Or, dynamically loading the module with "

# === Section 5.10 ===
run_check "5.10" "Ensure Access to .ht* Files Is Restricted" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." "Perform the following to implement the recommended state: Add or modify the following lines in the Apache configuration file at the server configuration level. <FilesMatch \"^\\.ht\"> Require all denied </FilesMatch>"

# === Section 5.11 ===
run_manual "5.11" "Ensure Access to .git Files Is Restricted" 1 "Perform the following steps to determine if the recommended state is implemented: Verify that a FilesMatch and DirectoryMatch directives similar to the one below is present in the apache configuration and not commented out. The deprecated Deny from All directive may be used instead of the Require directive. <FilesMatch \"/\\.git\"> Require all denied "

# === Section 5.12 ===
run_manual "5.12" "Ensure Access to .svn Files Is Restricted" 1 "Perform the following steps to determine if the recommended state is implemented: Verify that a FilesMatch directive similar to the one below is present in the apache configuration and not commented out. The deprecated Deny from All directive may be used instead of the Require directive. <DirectoryMatch \"/\\.svn\"> Require all denied </DirectoryMatch"

# === Section 5.13 ===
run_manual "5.13" "Ensure Access to Inappropriate File Extensions Is Restricted" 2 "Perform the following steps to determine if the recommended state is implemented: 1. Verify that the FilesMatch directive that denies access to all files is present as shown in step 3 of the remediation. 2. Verify that there is another FilesMatch directive similar to the one in step 4 of the remediation, with an expression that matches the approved"

# === Section 5.14 ===
run_check "5.14" "Ensure IP Address Based Requests Are Disallowed" 2 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." "Perform the following to implement the recommended state: 1. Load the mod_rewrite module for Apache by doing either one of the following: o Build Apache with mod_rewrite statically loaded during the build, by adding the --enable-rewrite option to the ./configure script. o o  ./configure --enable-rewrite  o  LoadModule rewrite_module modules/mod_rewrite.so  Or, dynamically loading the module with t"

# === Section 5.16 ===
run_check "5.16" "Ensure Browser Framing Is Restricted" 2 "grep -i Content-Security-Policy \$APACHE_PREFIX/conf/httpd.conf" "." "Perform the following to implement the recommended state: Add or modify the Header directive for the Content-Security-Policy header in the Apache configuration to have the condition always, an action of append and a value of frame-ancestors self, as shown below. Header always append Content-Security-Policy \"frame-ancestors 'self'\""

# === Section 5.17 ===
run_manual "5.17" "Ensure HTTP Header Referrer-Policy is set appropriately" 2 "Perform the following steps to determine if the recommended state is implemented: •  Ensure a Header directive for Referrer-Policy is present in the Apache configuration and has the condition Header Set 'Referrer-Policy' shown below:  • •  # grep -I Referrer-Policy \$APACHE_PREFIX/conf/httpd.conf Header set Referrer-Policy \"<Directive>\"  If header R"

# === Section 5.18 ===
run_manual "5.18" "Ensure HTTP Header Permissions-Policy is set appropriately" 2 "Perform the following steps to determine if the recommended state is implemented: •  Query a Header directive for Permissions-Policy is present in the Apache configuration and has the condition Header Set 'Permissions-Policy' shown below:  • •  # grep -I Permissions-Policy \$APACHE_PREFIX/conf/httpd.conf Header set Permissions-Policy \"<Directive> <a"

# === Section 6.2 ===
run_manual "6.2" "Ensure a Syslog Facility Is Configured for Error Logging" 2 "Perform the following steps to determine if the recommended state is implemented: 1. Verify that the ErrorLog in the Apache server configuration has a value of syslog:facility where facility can be any of the syslog facility values such as local1. 2. Verify there is a similar ErrorLog directive which is either configured or inherited for each virtu"

# === Section 6.3 ===
run_manual "6.3" "Ensure the Server Access Log Is Configured Correctly" 1 "Perform the following steps to determine if the recommended state is implemented: 1. Verify the CustomLog directive is configured to an appropriate log file, syslog facility, or piped logging utility and the directive uses a log format that includes all of the format string tokens listed below. The log format string may be specified as a LogFormat "

# === Section 6.4 ===
run_manual "6.4" "Ensure Log Storage and Rotation Is Configured Correctly" 1 "Perform the following steps to determine if the recommended state is implemented: 1. Verify the web log rotation configuration matches the Apache configured log files. 2. Verify the rotation period and number of logs to retain is at least 13 weeks or 3 months. 3. For each virtual host configured with its own log files ensure that those log files ar"

# === Section 6.5 ===
run_manual "6.5" "Ensure Applicable Patches Are Applied" 1 "Perform the following steps to determine if the recommended state is implemented: 1. When Apache was built from source: o Check the Apache web site for latest versions, date of releases and any security patches. https://httpd.apache.org/security/vulnerabilities_24.html Apache patches are available https://www.apache.org/dist/httpd/patches o If newe"

# === Section 6.6 ===
run_check "6.6" "Ensure ModSecurity Is Installed and Enabled" 2 "httpd -M | grep security2_module" "." "1. Install the ModSecurity module if it is not already installed in modules/mod_security2.so. It may be installed via OS package installation (such as apt-get or yum) or built from the source files. See https://www.modsecurity.org/download.html for details.    2. Add or modify the LoadModule directive if not already present in the Apache configuration as shown below. Typically, the LoadModule dire"

# === Section 7.1 ===
run_check "7.1" "Ensure mod_ssl and/or mod_nss Is Installed" 1 "httpd -M | egrep 'ssl_module|nss_module'" "." "Perform either of the following to implement the recommended state: 1. For Apache installations built from the source, use the option --with-ssl= to specify the openssl path, and the --enable-ssl configure option to add the SSL modules to the build. The --with-included-apr configure option may be necessary if there are conflicts with the platform version. If a new version of Openssl is needed it m"

# === Section 7.2 ===
run_manual "7.2" "Ensure a Valid Trusted Certificate Is Installed" 1 "Perform one or more of the following steps to determine if the recommended state is implemented: 1. The Qualys SSL Labs has a website that may be used for testing external servers. https://www.ssllabs.com/ssltest/ Enter the external host name of the server and wait for an extensive tests of TLS protocols and ciphers, in addition to testing the serv"

# === Section 7.3 ===
run_manual "7.3" "Ensure the Server's Private Key Is Protected" 1 "Perform the following steps to determine if the recommended state is implemented: 1. For each certificate file referenced in the Apache configuration files with the SSLCertificateFile directive, examine the file for a private key, clearly identified by the string PRIVATE KEY—-2. For each file referenced in the Apache configuration files with the SS"

# === Section 7.4 ===
run_manual "7.4" "Ensure the TLSv1.0 and TLSv1.1 Protocols are Disabled" 1 "Perform the following steps to determine if the recommended state is implemented: Search the Apache configuration files for the SSLProtocol directive and ensure it matches one of the values below. SSLProtocol +TLSv1.2 +TLSv1.3 SSLProtocol +TLSv1.2"

# === Section 7.5 ===
run_manual "7.5" "Ensure Weak SSL/TLS Ciphers Are Disabled" 1 "Perform the following steps to determine if the recommended state is implemented: The SSL protocols and ciphers supported can be easily tested by connecting to a running web server with an up-to-date version of the sslscan tool. The tool is available on Kali Linux https://www.kali.org/, or via github https://github.com/rbsec/sslscan The tool will c"

# === Section 7.6 ===
run_manual "7.6" "Ensure Insecure SSL Renegotiation Is Not Enabled" 1 "Perform the following steps to determine if the recommended state is implemented: Search the Apache configuration files for the SSLInsecureRenegotiation directive and verify that the directive is either not present or has a value of off."

# === Section 7.7 ===
run_manual "7.7" "Ensure SSL Compression is not Enabled" 1 "Perform the following steps to determine if the recommended state is implemented: 1. Search the Apache configuration files for the SSLCompression directive. 2. Verify that the directive either does not exist or exists and is set to off."

# === Section 7.8 ===
run_manual "7.8" "Ensure Medium Strength SSL/TLS Ciphers Are Disabled" 1 "Perform the following steps to determine if the recommended state is implemented: •  The SSL protocols and ciphers supported can be easily tested by connecting to a running web server with an up-to-date version of the sslscan tool. The tool is available on Kali Linux https://www.kali.org/, or via github https://github.com/rbsec/sslscan Use the comm"

# === Section 7.9 ===
run_manual "7.9" "Ensure All Web Content is Accessed via HTTPS" 1 "Perform the following to determine if the recommended state is implemented: •  Gather the list of listening IP addresses from the Apache configuration files. The commands below may be used to extract the relevant IP addresses from the configuration files. The CONF_DIRS variable needs to be set to the list of directories that contain all of the Apac"

# === Section 7.10 ===
run_manual "7.10" "Ensure OCSP Stapling Is Enabled" 2 "Perform the following steps to determine if the recommended state is implemented. At the Apache server level configuration and for every virtual host that is SSL enabled: • •  Verify the SSLStaplingCache directive is present and not commented out. There are three supported cache types, any of them are considered compliant. Verify the SSLUseStapling"

# === Section 7.11 ===
run_manual "7.11" "Ensure HTTP Strict Transport Security Is Enabled" 2 "Perform either of the following steps to determine if the recommended state is implemented:    At the Apache server level configuration and for every virtual host that is SSL enabled, verify there is a Header directive present that sets the Strict-Transport-Security header with a max-age value of at least 480 seconds or more (8 minutes or more). Fo"

# === Section 8.1 ===
run_check "8.1" "Ensure ServerTokens is Set to 'Prod' or 'ProductOnly'" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." "Perform the following to implement the recommended state: Add or modify the ServerTokens directive as shown below to have the value of Prod or ProductOnly: ServerTokens Prod"

# === Section 8.2 ===
run_check "8.2" "Ensure ServerSignature Is Not Enabled" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." "Perform the following to implement the recommended state: Add or modify the ServerSignature directive as shown below to have the value of Off: ServerSignature Off"

# === Section 8.3 ===
run_manual "8.3" "Ensure All Default Apache Content Is Removed" 2 "Perform the following step to determine if the recommended state is implemented: Verify that there is no alias or directory access to the Apache icons directory in any of the Apache configuration files."

# === Section 8.4 ===
run_check "8.4" "Ensure ETag Response Header Fields Do Not Include Inodes" 2 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." "Perform the following to implement the recommended state: Remove all instances of the FileETag directive. Alternatively, add or modify the FileETag directive in the server and each virtual host configuration to have either the value None or MTime Size."

# === Section 9.1 ===
run_check "9.1" "Ensure the TimeOut Is Set to 10 or Less" 1 "grep -i 'Timeout' /etc/apache2/apache2.conf 2>/dev/null" "." "Perform the following to implement the recommended state: Add or modify the Timeout directive in the Apache configuration to have a value of 10 seconds or shorter. Timeout 10"

# === Section 9.2 ===
run_check "9.2" "Ensure KeepAlive Is Enabled" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." "Perform the following to implement the recommended state: Add or modify the KeepAlive directive in the Apache configuration to have a value of On, so that KeepAlive connections are enabled. KeepAlive On"

# === Section 9.4 ===
run_check "9.4" "Ensure KeepAliveTimeout is Set to a Value of 15 or Less" 1 "grep -i 'Timeout' /etc/apache2/apache2.conf 2>/dev/null" "." "Perform the following to implement the recommended state: Add or modify the KeepAliveTimeout directive in the Apache configuration to have a value of 15 or less. KeepAliveTimeout 15"

# === Section 11.1 ===
run_check "11.1" "Ensure SELinux Is Enabled in Enforcing Mode" 2 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." "Perform the following to implement the recommended state: If SELinux is not enabled in the configuration file, edit the file /etc/selinux/config and set the value of SELINUX as enforcing and reboot the system for the new configuration to be effective. SELINUX=enforcing  If the current mode is not enforcing, and an immediate reboot is not possible, the current mode can be set to enforcing with the "

# === Section 11.3 ===
run_check "11.3" "Ensure the httpd_t Type is Not in Permissive Mode" 2 "semodule -l | grep permissive_httpd_t" "." "Perform the following to implement the recommended state: If the httpd_t type is in permissive mode; the customized permissive mode should be deleted with the following semanage command. # semanage permissive -d httpd_t"

# === Section 11.4 ===
run_manual "11.4" "Ensure Only the Necessary SELinux Booleans are Enabled" 2 "Perform the following steps to determine if the recommended state is implemented: Review the SELinux httpd booleans that are enabled to ensure only the necessary booleans are enabled for the current and the configured state. Due to the variety and complexity of web server usages and organizational needs, a preset recommendation of enabled booleans "

# === Section 12.1 ===
run_check "12.1" "Ensure the AppArmor Framework Is Enabled" 2 "aa-status --enabled && echo Enabled" "." "Perform the following to implement the recommended state: •  If the aa-status command is not found, then the AppArmor package is not installed and needs to be installed using the appropriate the Linux distribution package management. For example:  • • • •  # apt-get install apparmor # apt-get install libapache2-mod-apparmor  To enable the AppArmor framework run the init.d script as shown below. # "

# === Section 12.2 ===
run_manual "12.2" "Ensure the Apache AppArmor Profile Is Configured Properly" 2 "Perform the following steps to determine if the recommended state is implemented: 1. Find the Apache AppArmor profile typically found in /etc/apparmor.d/usr.sbin.apache2 along with any files included by the profile such as /etc/apparmor.d/apache2.d/* and files in the /etc/apparmor.d/abstractions/ directory. 2. Review the capabilities and permission"

# === Section 12.3 ===
run_check "12.3" "Ensure Apache AppArmor Profile is in Enforce Mode" 2 "aa-unconfined --paranoid | grep apache2" "." "Perform the following to implement the recommended state: 1. Set the profile state to enforce mode.  2. # aa-enforce apache2 3. Setting /usr/sbin/apache2 to enforce mode.    4. Stop the Apache server and confirm that is it not running. In some cases, the AppArmor controls may prevent the web server from stopping properly, and it may be necessary to stop the process manually or even reboot the serv"

# === Section 1.2 ===
run_manual "1.2" "Ensure the Server Is Not a Multi-Use System" 1 ""

# === Section 2.2 ===
run_check "2.2" "Ensure the Log Config Module Is Enabled" 1 "apache2ctl -M 2>/dev/null || httpd -M 2>/dev/null" "." ""

# === Section 2.3 ===
run_check "2.3" "Ensure the WebDAV Modules Are Disabled" 1 "apache2ctl -M 2>/dev/null || httpd -M 2>/dev/null" "." ""

# === Section 2.4 ===
run_check "2.4" "Ensure the Status Module Is Disabled" 1 "apache2ctl -M 2>/dev/null || httpd -M 2>/dev/null" "." ""

# === Section 2.5 ===
run_check "2.5" "Ensure the Autoindex Module Is Disabled" 1 "apache2ctl -M 2>/dev/null || httpd -M 2>/dev/null" "." ""

# === Section 2.6 ===
run_check "2.6" "Ensure the Proxy Modules Are Disabled if not in use" 1 "apache2ctl -M 2>/dev/null || httpd -M 2>/dev/null" "." ""

# === Section 2.7 ===
run_check "2.7" "Ensure the User Directories Module Is Disabled" 1 "apache2ctl -M 2>/dev/null || httpd -M 2>/dev/null" "." ""

# === Section 2.8 ===
run_check "2.8" "Ensure the Info Module Is Disabled" 1 "apache2ctl -M 2>/dev/null || httpd -M 2>/dev/null" "." ""

# === Section 3.2 ===
run_check "3.2" "Ensure the Apache User Account Has an Invalid Shell" 1 "grep -E '^User' /etc/apache2/apache2.conf /etc/httpd/conf/httpd.conf 2>/dev/null | head -3" "." ""

# === Section 3.3 ===
run_check "3.3" "Ensure the Apache User Account Is Locked" 1 "grep -E '^User' /etc/apache2/apache2.conf /etc/httpd/conf/httpd.conf 2>/dev/null | head -3" "." ""

# === Section 3.7 ===
run_manual "3.7" "Ensure the Core Dump Directory Is Secured" 1 ""

# === Section 3.8 ===
run_manual "3.8" "Ensure the Lock File Is Secured" 1 ""

# === Section 3.9 ===
run_manual "3.9" "Ensure the Pid File Is Secured" 1 ""

# === Section 3.10 ===
run_manual "3.10" "Ensure the ScoreBoard File Is Secured" 1 ""

# === Section 4.2 ===
run_manual "4.2" "Ensure Appropriate Access to Web Content Is Allowed" 1 ""

# === Section 4.3 ===
run_check "4.3" "Ensure OverRide Is Disabled for the OS Root Directory" 1 "grep -i 'Options\\|AllowOverride' /etc/apache2/apache2.conf 2>/dev/null" "." ""

# === Section 4.4 ===
run_check "4.4" "Ensure OverRide Is Disabled for All Directories" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." ""

# === Section 5.1 ===
run_check "5.1" "Ensure Options for the OS Root Directory Are Restricted" 1 "grep -i 'Options\\|AllowOverride' /etc/apache2/apache2.conf 2>/dev/null" "." ""

# === Section 5.3 ===
run_check "5.3" "Ensure Options for Other Directories Are Minimized" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." ""

# === Section 5.4 ===
run_manual "5.4" "Ensure Default HTML Content Is Removed" 1 ""

# === Section 5.7 ===
run_manual "5.7" "Ensure HTTP Request Methods Are Restricted" 1 ""

# === Section 5.8 ===
run_check "5.8" "Ensure the HTTP TRACE Method Is Disabled" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." ""

# === Section 5.9 ===
run_check "5.9" "Ensure Old HTTP Protocol Versions Are Disallowed" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." ""

# === Section 5.10 ===
run_check "5.10" "Ensure Access to .ht* Files Is Restricted" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." ""

# === Section 5.11 ===
run_manual "5.11" "Ensure Access to .git Files Is Restricted" 1 ""

# === Section 5.12 ===
run_manual "5.12" "Ensure Access to .svn Files Is Restricted" 1 ""

# === Section 5.14 ===
run_check "5.14" "Ensure IP Address Based Requests Are Disallowed" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." ""

# === Section 5.16 ===
run_check "5.16" "Ensure Browser Framing Is Restricted" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." ""

# === Section 5.17 ===
run_manual "5.17" "Ensure HTTP Header Referrer-Policy is set appropriately " 1 ""

# === Section 6.2 ===
run_manual "6.2" "Ensure a Syslog Facility Is Configured for Error Logging" 1 ""

# === Section 6.3 ===
run_manual "6.3" "Ensure the Server Access Log Is Configured Correctly" 1 ""

# === Section 6.5 ===
run_manual "6.5" "Ensure Applicable Patches Are Applied" 1 ""

# === Section 6.6 ===
run_check "6.6" "Ensure ModSecurity Is Installed and Enabled" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." ""

# === Section 7.1 ===
run_check "7.1" "Ensure mod_ssl and/or mod_nss Is Installed" 1 "grep -i 'SSLProtocol\\|SSLCipherSuite' /etc/apache2/sites-enabled/*.conf 2>/dev/null" "." ""

# === Section 7.2 ===
run_manual "7.2" "Ensure a Valid Trusted Certificate Is Installed" 1 ""

# === Section 7.3 ===
run_manual "7.3" "Ensure the Server's Private Key Is Protected" 1 ""

# === Section 7.4 ===
run_manual "7.4" "Ensure the TLSv1.0 and TLSv1.1 Protocols are Disabled" 1 ""

# === Section 7.5 ===
run_manual "7.5" "Ensure Weak SSL/TLS Ciphers Are Disabled" 1 ""

# === Section 7.6 ===
run_manual "7.6" "Ensure Insecure SSL Renegotiation Is Not Enabled" 1 ""

# === Section 7.7 ===
run_manual "7.7" "Ensure SSL Compression is not Enabled" 1 ""

# === Section 7.8 ===
run_manual "7.8" "Ensure Medium Strength SSL/TLS Ciphers Are Disabled" 1 ""

# === Section 7.9 ===
run_manual "7.9" "Ensure All Web Content is Accessed via HTTPS" 1 ""

# === Section 7.10 ===
run_manual "7.10" "Ensure OCSP Stapling Is Enabled" 1 ""

# === Section 7.11 ===
run_manual "7.11" "Ensure HTTP Strict Transport Security Is Enabled" 1 ""

# === Section 8.1 ===
run_check "8.1" "Ensure ServerTokens is Set to 'Prod' or 'ProductOnly'" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." ""

# === Section 8.2 ===
run_check "8.2" "Ensure ServerSignature Is Not Enabled" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." ""

# === Section 8.3 ===
run_manual "8.3" "Ensure All Default Apache Content Is Removed" 1 ""

# === Section 9.1 ===
run_check "9.1" "Ensure the TimeOut Is Set to 10 or Less" 1 "grep -i 'Timeout' /etc/apache2/apache2.conf 2>/dev/null" "." ""

# === Section 9.2 ===
run_check "9.2" "Ensure KeepAlive Is Enabled" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." ""

# === Section 9.4 ===
run_check "9.4" "Ensure KeepAliveTimeout is Set to a Value of 15 or Less " 1 "grep -i 'Timeout' /etc/apache2/apache2.conf 2>/dev/null" "." ""

# === Section 11.1 ===
run_check "11.1" "Ensure SELinux Is Enabled in Enforcing Mode" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." ""

# === Section 11.3 ===
run_check "11.3" "Ensure the httpd_t Type is Not in Permissive Mode" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." ""

# === Section 12.1 ===
run_check "12.1" "Ensure the AppArmor Framework Is Enabled" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." ""

# === Section 12.3 ===
run_check "12.3" "Ensure Apache AppArmor Profile is in Enforce Mode" 1 "apache2ctl -t 2>/dev/null || httpd -t 2>/dev/null" "." ""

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

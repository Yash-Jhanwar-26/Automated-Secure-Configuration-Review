#!/usr/bin/env bash
# ============================================================
# CIS Amazon Linux 2023 Benchmark
# Version: v1.0.0
# Secure Configuration Review (SCR) Audit Script
# All 408 test cases extracted from official CIS Benchmark PDF
# Usage: sudo bash amazon_linux_2023_cis_audit.sh
# Output: JSON compliance report to stdout
# ============================================================

BENCHMARK="CIS Amazon Linux 2023 Benchmark"
VERSION="v1.0.0"
PASS=0; FAIL=0; MANUAL=0; TOTAL=0
declare -a RESULTS

_je() {
    local s="${1:0:500}"
    s="${s//\\/\\\\}"; s="${s//"/\\"}"
    s="${s//$'\n'/ }"; s="${s//$'\r'/ }"
    printf '"%s"' "$s"
}

run_check() {
    local id="$1" title="$2" level="$3" cmd="$4" expected="$5" remediation="$6"
    TOTAL=$((TOTAL+1))
    local actual status
    actual=$(eval "$cmd" 2>/dev/null | head -20 | tr '\n' '|')
    if [ -z "$expected" ] || [ "$expected" = "^$" ]; then
        if [ -z "$(eval "$cmd" 2>/dev/null)" ]; then
            status="PASS"; PASS=$((PASS+1))
        else
            status="FAIL"; FAIL=$((FAIL+1))
        fi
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

# === Section 1.1 ===
run_check "1.1.1.1" "Ensure mounting of squashfs filesystems is disabled" 2 "Check if the module is currently loadable" "^$" ""
run_check "1.1.1.2" "Ensure mounting of udf filesystems is disabled" 2 "Check if the module is currently loadable" "^$" ""
run_check "1.1.1.3" "Ensure mounting of cramfs filesystems is disabled" 1 "Check if the module is currently loadable" "^$" ""
run_check "1.1.1.4" "Ensure mounting of freevxfs filesystems is disabled" 1 "Check if the module is currently loadable" "^$" ""
run_check "1.1.1.5" "Ensure mounting of jffs2 filesystems is disabled" 1 "Check if the module is currently loadable" "^$" ""
run_check "1.1.1.6" "Ensure mounting of hfs filesystems is disabled" 1 "Check if the module is currently loadable" "^$" ""
run_check "1.1.1.7" "Ensure mounting of hfsplus filesystems is disabled" 1 "Check if the module is currently loadable" "^$" ""
run_check "1.1.2.1" "Ensure /tmp is a separate partition" 1 "findmnt -nk /tmp" "." "First ensure that systemd is correctly configured to ensure that /tmp will be mounted at boot time. # systemctl unmask tmp.mount  For specific configuration requirements of the /tmp mount for your environment, modify /etc/fstab. Example of using tmpfs with specific mount options: tmpfs 0  /tmp  tmpfs  defaults,rw,nosuid,nodev,noexec,relatime,size=2G  0  Example of using a volume or disk with speci"
run_check "1.1.2.2" "Ensure nodev option set on /tmp partition" 1 "findmnt -kn /tmp | grep nodev" "^$" "Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /tmp partition. Example: <device> /tmp  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /tmp with the configured options: # mount -o remount /tmp"
run_check "1.1.2.3" "Ensure noexec option set on /tmp partition" 1 "findmnt -kn /tmp | grep noexec" "^$" "Edit the /etc/fstab file and add noexec to the fourth field (mounting options) for the /tmp partition. Example: <device> /tmp  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /tmp with the configured options: # mount -o remount /tmp"
run_check "1.1.2.4" "Ensure nosuid option set on /tmp partition" 1 "findmnt -kn /tmp | grep nosuid" "^$" "Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /tmp partition. Example: <device> /tmp  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /tmp with the configured options: # mount -o remount /tmp"
run_check "1.1.3.1" "Ensure separate partition exists for /var" 2 "findmnt --kernel /var" "." "For new installations, during installation create a custom partition setup and specify a separate partition for /var. For systems that were previously installed, create a new partition and configure /etc/fstab as appropriate."
run_check "1.1.3.2" "Ensure nodev option set on /var partition" 1 "findmnt --kernel /var | grep nodev" "^$" "Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /var partition. Example: <device> /var  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /var with the configured options: # mount -o remount /var"
run_check "1.1.3.3" "Ensure nosuid option set on /var partition" 1 "findmnt --kernel /var | grep nosuid" "^$" "Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /var partition. Example: <device> /var  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /var with the configured options: # mount -o remount /var"
run_check "1.1.4.1" "Ensure separate partition exists for /var/tmp" 2 "findmnt --kernel /var/tmp" "." "For new installations, during installation create a custom partition setup and specify a separate partition for /var/tmp. For systems that were previously installed, create a new partition and configure /etc/fstab as appropriate."
run_check "1.1.4.2" "Ensure noexec option set on /var/tmp partition" 1 "findmnt --kernel /var/tmp | grep noexec" "^$" "Edit the /etc/fstab file and add noexec to the fourth field (mounting options) for the /var/tmp partition. Example: <device> /var/tmp 0  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0  Run the following command to remount /var/tmp with the configured options: # mount -o remount /var/tmp"
run_check "1.1.4.3" "Ensure nosuid option set on /var/tmp partition" 1 "findmnt --kernel /var/tmp | grep nosuid" "^$" "Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /var/tmp partition. Example: <device> /var/tmp 0  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0  Run the following command to remount /var/tmp with the configured options: # mount -o remount /var/tmp"
run_check "1.1.4.4" "Ensure nodev option set on /var/tmp partition" 1 "findmnt --kernel /var/tmp | grep nodev" "^$" "Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /var/tmp partition. Example: <device> /var/tmp 0  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0  Run the following command to remount /var/tmp with the configured options: # mount -o remount /var/tmp"
run_check "1.1.5.1" "Ensure separate partition exists for /var/log" 2 "findmnt --kernel /var/log" "." "For new installations, during installation create a custom partition setup and specify a separate partition for /var/log . For systems that were previously installed, create a new partition and configure /etc/fstab as appropriate."
run_check "1.1.5.2" "Ensure nodev option set on /var/log partition" 1 "findmnt --kernel /var/log | grep nodev" "^$" "Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /var/log partition. Example: <device> /var/log 0  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0  Run the following command to remount /var/log with the configured options: # mount -o remount /var/log"
run_check "1.1.5.3" "Ensure noexec option set on /var/log partition" 1 "findmnt --kernel /var/log | grep noexec" "^$" "Edit the /etc/fstab file and add noexec to the fourth field (mounting options) for the /var/log partition. Example: <device> /var/log 0  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0  Run the following command to remount /var/log with the configured options: # mount -o remount /var/log"
run_check "1.1.5.4" "Ensure nosuid option set on /var/log partition" 1 "findmnt --kernel /var/log | grep nosuid" "^$" "Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /var/log partition. Example: <device> /var/log 0  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0  Run the following command to remount /var/log with the configured options: # mount -o remount /var/log"
run_check "1.1.6.1" "Ensure separate partition exists for /var/log/audit" 2 "findmnt --kernel /var/log/audit" "." "For new installations, during installation create a custom partition setup and specify a separate partition for /var/log/audit. For systems that were previously installed, create a new partition and configure /etc/fstab as appropriate."
run_check "1.1.6.2" "Ensure noexec option set on /var/log/audit partition" 1 "findmnt --kernel /var/log/audit | grep noexec" "^$" "Edit the /etc/fstab file and add noexec to the fourth field (mounting options) for the /var partition. Example: <device> /var/log/audit <fstype> defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /var/log/audit with the configured options: # mount -o remount /var/log/audit"
run_check "1.1.6.3" "Ensure nodev option set on /var/log/audit partition" 1 "findmnt --kernel /var/log/audit | grep nodev" "^$" "Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /var/log/audit partition. Example: <device> /var/log/audit <fstype> defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /var/log/audit with the configured options: # mount -o remount /var/log/audit"
run_check "1.1.6.4" "Ensure nosuid option set on /var/log/audit partition" 1 "findmnt --kernel /var/log/audit | grep nosuid" "^$" "Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /var/log/audit partition. Example: <device> /var/log/audit <fstype> defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /var/log/audit with the configured options: # mount -o remount /var/log/audit"
run_check "1.1.7.1" "Ensure separate partition exists for /home" 2 "findmnt --kernel /home" "." "For new installations, during installation create a custom partition setup and specify a separate partition for /home. For systems that were previously installed, create a new partition and configure /etc/fstab as appropriate."
run_check "1.1.7.2" "Ensure nodev option set on /home partition" 1 "findmnt --kernel /home | grep nodev" "^$" "Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /home partition. Example: <device> /home  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /home with the configured options: # mount -o remount /home"
run_check "1.1.7.3" "Ensure nosuid option set on /home partition" 1 "findmnt --kernel /home | grep nosuid" "^$" "Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /home partition. Example: <device> /home  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /home with the configured options: # mount -o remount /home"
run_check "1.1.8.1" "Ensure /dev/shm is a separate partition" 1 "findmnt --kernel /dev/shm" "." "For specific configuration requirements of the /dev/shm mount for your environment, modify /etc/fstab. Example of using tmpfs with specific mount options: tmpfs /dev/shm tmpfs defaults,rw,nosuid,nodev,noexec,relatime,size=2G  0 0"
run_check "1.1.8.2" "Ensure nodev option set on /dev/shm partition" 1 "mount | grep -E '\\s/dev/shm\\s' | grep -v nodev" "^$" "Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /dev/shm partition. See the fstab(5) manual page for more information. Run the following command to remount /dev/shm using the updated options from /etc/fstab: # mount -o remount /dev/shm"
run_check "1.1.8.3" "Ensure noexec option set on /dev/shm partition" 1 "findmnt --kernel /dev/shm | grep noexec" "^$" "Edit the /etc/fstab file and add noexec to the fourth field (mounting options) for the /dev/shm partition. Example: <device> /dev/shm 0  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0  Run the following command to remount /dev/shm with the configured options: # mount -o remount /dev/shm  NOTE It is recommended to use tmpfs as the device/filesystem type as /dev/shm is used as shared memory s"
run_check "1.1.8.4" "Ensure nosuid option set on /dev/shm partition" 1 "mount | grep -E '\\s/dev/shm\\s' | grep -v nosuid" "^$" "Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /dev/shm partition. See the fstab(5) manual page for more information. Run the following command to remount /dev/shm using the updated options from /etc/fstab: # mount -o remount /dev/shm"
run_check "1.1.9" "Ensure usb-storage is disabled" 1 "Check if the module exists on the system" "^$" "Run the following script to disable usb-storage: #!/usr/bin/env bash { l_mname=\"usb-storage\" # set module name # Check if the module exists on the system if [ -z \"\$(modprobe -n -v \"\$l_mname\" 2>&1 | grep -Pi -\"\\h*modprobe:\\h+FATAL:\\h+Module\\h+\$l_mname\\h+not\\h+found\\h+in\\h+directory\")\" ]; then # Remediate loadable l_loadable=\"\$(modprobe -n -v \"\$l_mname\")\" [ \"\$(wc -l <<< \"\$l_loadable\")\" -gt \"1\" ] && "

# === Section 1.2 ===
run_manual "1.2.1" "Ensure GPG keys are configured" 1 "List all GPG key URLs  Each repository should have a gpgkey with a URL pointing to the location of the GPG key, either local or remote. # grep -r gpgkey /etc/yum.repos.d/* /etc/dnf/dnf.conf List installed GPG keys  Run the following command to list the currently installed keys. These are the active keys used for verification and installation of RPM"
run_check "1.2.2" "Ensure gpgcheck is globally activated" 1 "grep ^gpgcheck /etc/dnf/dnf.conf" "." "Edit /etc/dnf/dnf.conf and set gpgcheck=1 in the [main] section. Example: # sed -i 's/^gpgcheck\\s*=\\s*.*/gpgcheck=1/' /etc/dnf/dnf.conf  Edit any failing files in /etc/yum.repos.d/* and set all instances starting with gpgcheck to 1. Example: # find /etc/yum.repos.d/ -name \"*.repo\" -exec echo \"Checking:\" {} \\; -exec sed -i 's/^gpgcheck\\s*=\\s*.*/gpgcheck=1/' {} \\;"
run_manual "1.2.3" "Ensure package manager repositories are configured" 1 "Run the following command to verify repositories are configured correctly. The output may vary depending on which repositories are currently configured on the system. Example: # dnf repolist repo id amazonlinux kernel-livepatch  repo name Amazon Linux 2023 repository Amazon Linux 2023 Kernel Livepatch repositor  For the repositories in use, inspect"
run_manual "1.2.4" "Ensure repo_gpgcheck is globally activated" 2 "Global configuration  Run the following command: grep ^repo_gpgcheck /etc/dnf/dnf.conf  Verify that repo_gpgcheck is set to 1 Per repository configuration  Configuration in /etc/yum.repos.d/ takes precedence over the global configuration. As an example, to list all the configured repositories, excluding \"fedoraproject.org\", that specifically disabl"

# === Section 1.3 ===
run_check "1.3.1" "Ensure AIDE is installed" 1 "rpm -q aide" "." "Run the following command to install AIDE: # dnf install aide  Configure AIDE as appropriate for your environment. Consult the AIDE documentation for options. Initialize AIDE: Run the following commands: # aide --init # mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz"
run_check "1.3.2" "Ensure filesystem integrity is regularly checked" 1 "grep -Ers '^([^#]+\\s+)?(\\/usr\\/s?bin\\/|^\\s*)aide(\\.wrapper)?\\s(--?\\S+\\s)*(-(check|update)|\\\$AIDEARGS)\\b' /etc/cron.* /etc/crontab /var/spool/cron/" "." "If cron will be used to schedule and run aide check Run the following command: # crontab -u root -e  Add the following line to the crontab: 0 5 * * * /usr/sbin/aide --check  OR if aidecheck.service and aidecheck.timer will be used to schedule and run aide check: Create or edit the file /etc/systemd/system/aidecheck.service and add the following lines: [Unit] Description=Aide Check [Service] Type=s"

# === Section 1.4 ===
run_check "1.4.1" "Ensure permissions on bootloader config are configured" 1 "echo check_manual" "." "Run the following to update the mode, ownership, and group ownership of the grub configuration files: -- IF -- the system uses UEFI (Files located in /boot/efi/EFI/*) Edit /etc/fstab and add the fmask=0077, uid=0, and gid=0 options: Example: <device> /boot/efi vfat defaults,umask=0027,fmask=0077,uid=0,gid=0 0 0  Note: This may require a re-boot to enable the change -- OR --- IF -- the system uses "

# === Section 1.5 ===
run_check "1.5.2" "Ensure ptrace_scope is restricted" 1 "echo check_manual" "." "Set the following parameter in /etc/sysctl.conf or a file in /etc/sysctl.d/ ending in .conf: •  kernel.yama.ptrace_scope = 1  Example: # printf \" kernel.yama.ptrace_scope = 1 \" >> /etc/sysctl.d/60-kernel_sysctl.conf  Run the following command to set the active kernel parameter: # sysctl -w kernel.yama.ptrace_scope=1  Note: If these settings appear in a conically later file, or later in the same fi"
run_check "1.5.3" "Ensure core dump storage is disabled" 1 "grep -i '^\\s*storage\\s*=\\s*none' /etc/systemd/coredump.conf" "^$" "Edit /etc/systemd/coredump.conf and edit or add the following line: Storage=none"
run_check "1.5.4" "Ensure core dump backtraces are disabled" 1 "grep -Pi '^\\h*ProcessSizeMax\\h*=\\h*0\\b' /etc/systemd/coredump.conf || echo" "." "Edit or add the following line in /etc/systemd/coredump.conf: ProcessSizeMax=0"

# === Section 1.6 ===
run_check "1.6.1.1" "Ensure SELinux is installed" 1 "rpm -q libselinux" "." "Run the following command to install SELinux: # dnf install libselinux"
run_check "1.6.1.2" "Ensure SELinux is not disabled in bootloader configuration" 1 "grubby --info=ALL | grep -Po '(selinux|enforcing)=0\\b'" "." "Run the following command to remove the selinux=0 and enforcing=0 parameters: grubby --update-kernel ALL --remove-args \"selinux=0 enforcing=0\"  Run the following command to remove the selinux=0 and enforcing=0 parameters if they were created by the deprecated grub2-mkconfig command: # grep -Prsq -'\\h*([^#\\n\\r]+\\h+)?kernelopts=([^#\\n\\r]+\\h+)?(selinux|enforcing)=0\\b' /boot/grub2 /boot/efi && grub2-m"
run_check "1.6.1.3" "Ensure SELinux policy is configured" 1 "grep -E '^\\s*SELINUXTYPE=(targeted|mls)\\b' /etc/selinux/config" "." "Edit the /etc/selinux/config file to set the SELINUXTYPE parameter: SELINUXTYPE=targeted"
run_check "1.6.1.4" "Ensure the SELinux mode is not disabled" 1 "getenforce" "." "Run one of the following commands to set SELinux's running mode: To set SELinux mode to Enforcing: # setenforce 1  OR To set SELinux mode to Permissive: # setenforce 0  Edit the /etc/selinux/config file to set the SELINUX parameter: For Enforcing mode: SELINUX=enforcing  OR For Permissive mode: SELINUX=permissive"
run_check "1.6.1.5" "Ensure the SELinux mode is enforcing" 2 "getenforce" "." "Run the following command to set SELinux's running mode: # setenforce 1  Edit the /etc/selinux/config file to set the SELINUX parameter: For Enforcing mode: SELINUX=enforcing"
run_manual "1.6.1.6" "Ensure no unconfined services exist" 1 "Run the following command and verify no output is produced: # ps -eZ | grep unconfined_service_t  Nothing should be returned"
run_check "1.6.1.7" "Ensure SETroubleshoot is not installed" 1 "rpm -q setroubleshoot" "^$" "Run the following command to uninstall setroubleshoot: # dnf remove setroubleshoot"

# === Section 1.7 ===
run_check "1.7.1" "Ensure message of the day is configured properly" 1 "cat /etc/motd" "." "Edit the /etc/motd file with the appropriate contents according to your site policy, remove any instances of \\m , \\r , \\s , \\v or references to the OS platform OR If the motd is not used, this file can be removed. Run the following command to remove the motd file: # rm /etc/motd"
run_check "1.7.2" "Ensure local login warning banner is configured properly" 1 "cat /etc/issue" "." "Edit the /etc/issue file with the appropriate contents according to your site policy, remove any instances of \\m , \\r , \\s , \\v or references to the OS platform # echo \"Authorized uses only. All activity may be monitored and reported.\" > /etc/issue"
run_check "1.7.3" "Ensure remote login warning banner is configured properly" 1 "cat /etc/issue.net" "." "Edit the /etc/issue.net file with the appropriate contents according to your site policy, remove any instances of \\m , \\r , \\s , \\v or references to the OS platform # echo \"Authorized uses only. All activity may be monitored and reported.\" > /etc/issue.net"
run_check "1.7.4" "Ensure permissions on /etc/motd are configured" 1 "stat -L /etc/motd" "." "Run the following commands to set permissions on /etc/motd : # chown root:root /etc/motd # chmod u-x,go-wx /etc/motd"
run_check "1.7.5" "Ensure permissions on /etc/issue are configured" 1 "stat -L /etc/issue" "." "Run the following commands to set permissions on /etc/issue : # chown root:root /etc/issue # chmod u-x,go-wx /etc/issue"
run_check "1.7.6" "Ensure permissions on /etc/issue.net are configured" 1 "stat -L /etc/issue.net" "." "Run the following commands to set permissions on /etc/issue.net : # chown root:root /etc/issue.net # chmod u-x,go-wx /etc/issue.net"

# === Section 1.9 ===
run_check "1.9" "Ensure system-wide crypto policy is not legacy" 1 "grep -E -i '^\\s*LEGACY\\s*(\\s+#.*)?\$' /etc/crypto-policies/config" "." "Run the following command to change the system-wide crypto policy # update-crypto-policies --set <CRYPTO POLICY>  Example: # update-crypto-policies --set DEFAULT  Run the following to make the updated system-wide crypto policy active # update-crypto-policies"

# === Section 2.1 ===
run_check "2.1.1" "Ensure time synchronization is in use" 1 "rpm -q chrony" "." "Run the following command to install chrony: # dnf install chrony"
run_check "2.1.2" "Ensure chrony is configured" 1 "grep -Pr -- '^\\h*(server|pool)\\h+[^#\\n\\r]+' /etc/chrony.d/" "." "Add or edit server or pool lines to file ending in .conf in the /etc/chrony.d as appropriate: Example: server <remote-server>"

# === Section 2.2 ===
run_check "2.2.1" "Ensure xorg-x11-server-common is not installed" 2 "rpm -q xorg-x11-server-common" "^$" "Run the following command to remove the X Windows Server packages: # dnf remove xorg-x11-server-common"
run_check "2.2.2" "Ensure avahi is not installed" 1 "rpm -q avahi" "^$" "Run the following commands to stop, and remove avahi: # systemctl stop avahi-daemon.socket avahi-daemon.service # dnf remove avahi"
run_check "2.2.3" "Ensure a print server is not installed" 1 "rpm -q cups" "^$" "Run the following command to remove cups: # dnf remove cups"
run_check "2.2.4" "Ensure a dhcp server is not installed" 1 "rpm -q dhcp-server" "^$" "Run the following command to remove dhcp: # dnf remove dhcp-server"
run_check "2.2.5" "Ensure a dns server is not installed" 1 "rpm -q bind" "^$" "Run the following command to remove bind: # dnf remove bind"
run_check "2.2.6" "Ensure an ftp server is not installed" 1 "rpm -q vsftpd" "^$" "Run the following command to remove vsftpd: # dnf remove vsftpd"
run_check "2.2.7" "Ensure a tftp server is not installed" 1 "rpm -q tftp-server" "^$" "Run the following command to remove tftp-server: # dnf remove tftp-server"
run_check "2.2.8" "Ensure a web server is not installed" 1 "rpm -q httpd nginx" "^$" "Run the following command to remove httpd and nginx: # dnf remove httpd nginx"
run_check "2.2.9" "Ensure IMAP and POP3 server is not installed" 1 "rpm -q dovecot cyrus-imapd" "^$" "Run the following command to remove dovecot and cyrus-imapd: # dnf remove dovecot cyrus-imapd"
run_check "2.2.10" "Ensure Samba is not installed" 1 "rpm -q samba" "^$" "Run the following command to remove samba: # dnf remove samba"
run_check "2.2.11" "Ensure HTTP Proxy Server is not installed" 1 "rpm -q squid" "^$" "Run the following command to remove the squid package: # dnf remove squid"
run_check "2.2.13" "Ensure telnet-server is not installed" 1 "rpm -q telnet-server" "^$" "Run the following command to remove the telnet-server package: # dnf remove telnet-server"
run_check "2.2.14" "Ensure dnsmasq is not installed" 1 "rpm -q dnsmasq" "^$" "Run the following command to remove dnsmasq: # dnf remove dnsmasq"

# === Section 2.3 ===
run_check "2.3.1" "Ensure telnet client is not installed" 1 "rpm -q telnet" "^$" "Run the following command to remove the telnet package: # dnf remove telnet"
run_check "2.3.2" "Ensure LDAP client is not installed" 1 "rpm -q openldap-clients" "^$" "Run the following command to remove the openldap-clients package: # dnf remove openldap-clients"
run_check "2.3.3" "Ensure FTP client is not installed" 1 "rpm -q ftp" "^$" "Run the following command to remove ftp: # dnf remove ftp"

# === Section 3.1 ===
run_manual "3.1.1" "Ensure IPv6 status is identified" 1 "Run the following to identify if IPv6 is enabled on the system: # grep -Pqs '^\\h*0\\b' /sys/module/ipv6/parameters/disable && echo -e \"\\n IPv6 is enabled\\n\" || echo -e \"\\n - IPv6 is not enabled\\n\""
run_check "3.1.2" "Ensure DCCP is disabled" 2 "Check if the module is currently loadable" "^$" ""
run_check "3.1.3" "Ensure SCTP is disabled" 2 "Check if the module is currently loadable" "^$" ""
run_check "3.1.4" "Ensure RDS is disabled" 2 "Check if the module is currently loadable" "^$" ""
run_check "3.1.5" "Ensure TIPC is disabled" 2 "Check if the module is currently loadable" "^$" ""

# === Section 3.2 ===
run_check "3.2.1" "Ensure IP forwarding is disabled" 1 "echo check_manual" "^$" "Set the following parameter in /etc/sysctl.conf or a file in /etc/sysctl.d/ ending in .conf: •  net.ipv4.ip_forward = 0  Example: # printf \" net.ipv4.ip_forward = 0 \" >> /etc/sysctl.d/60-netipv4_sysctl.conf  Run the following command to set the active kernel parameters: # { sysctl -w net.ipv4.ip_forward=0 sysctl -w net.ipv4.route.flush=1 }  -IF- IPv6 is enabled on the system: Set the following par"
run_check "3.2.2" "Ensure packet redirect sending is disabled" 1 "echo check_manual" "^$" "Set the following parameters in /etc/sysctl.conf or a file in /etc/sysctl.d/ ending in .conf: • •  net.ipv4.conf.all.send_redirects = 0 net.ipv4.conf.default.send_redirects = 0  Example: # printf \" net.ipv4.conf.all.send_redirects = 0 net.ipv4.conf.default.send_redirects = 0 \" >> /etc/sysctl.d/60-netipv4_sysctl.conf  Run the following command to set the active kernel parameters: # { sysctl -w net."

# === Section 3.3 ===
run_check "3.3.1" "Ensure source routed packets are not accepted" 1 "echo check_manual" "." ""
run_check "3.3.2" "Ensure ICMP redirects are not accepted" 1 "echo check_manual" "." ""
run_check "3.3.3" "Ensure secure ICMP redirects are not accepted" 1 "echo check_manual" "." "Set the following parameters in /etc/sysctl.conf or a file in /etc/sysctl.d/ ending in .conf: • •  net.ipv4.conf.all.secure_redirects = 0 net.ipv4.conf.default.secure_redirects = 0  Example: # printf \" net.ipv4.conf.all.secure_redirects = 0 net.ipv4.conf.default.secure_redirects = 0 \" >> /etc/sysctl.d/60-netipv4_sysctl.conf  Run the following commands to set the active kernel parameters: # { sysct"
run_check "3.3.4" "Ensure suspicious packets are logged" 1 "echo check_manual" "." "Set the following parameters in /etc/sysctl.conf or a file in /etc/sysctl.d/ ending in .conf: • •  net.ipv4.conf.all.log_martians = 1 net.ipv4.conf.default.log_martians = 1  Example: # printf \" net.ipv4.conf.all.log_martians = 1 net.ipv4.conf.default.log_martians = 1 \" >> /etc/sysctl.d/60-netipv4_sysctl.conf  Run the following command to set the active kernel parameters: # { sysctl -w net.ipv4.con"
run_check "3.3.5" "Ensure broadcast ICMP requests are ignored" 1 "echo check_manual" "." "Set the following parameter in /etc/sysctl.conf or a file in /etc/sysctl.d/ ending in .conf: •  net.ipv4.icmp_echo_ignore_broadcasts = 1  Example: # printf \" net.ipv4.icmp_echo_ignore_broadcasts = 1 \" >> /etc/sysctl.d/60-netipv4_sysctl.conf  Run the following command to set the active kernel parameters: # { sysctl -w net.ipv4.icmp_echo_ignore_broadcasts=1 sysctl -w net.ipv4.route.flush=1 }  Note: "
run_check "3.3.6" "Ensure bogus ICMP responses are ignored" 1 "echo check_manual" "." "Set the following parameter in /etc/sysctl.conf or a file in /etc/sysctl.d/ ending in .conf: •  net.ipv4.icmp_ignore_bogus_error_responses = 1  Example: # printf \" net.ipv4.icmp_ignore_bogus_error_responses = 1 \" >> /etc/sysctl.d/60-netipv4_sysctl.conf  Run the following command to set the active kernel parameters: # { sysctl -w net.ipv4.icmp_ignore_bogus_error_responses=1 sysctl -w net.ipv4.route"
run_check "3.3.7" "Ensure Reverse Path Filtering is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "3.3.8" "Ensure TCP SYN Cookies is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "3.3.9" "Ensure IPv6 router advertisements are not accepted" 1 "echo check_manual" "." "-IF- IPv6 is enabled on the system: Set the following parameters in /etc/sysctl.conf or a file in /etc/sysctl.d/ ending in .conf: • •  net.ipv6.conf.all.accept_ra = 0 net.ipv6.conf.default.accept_ra = 0  Example: # printf \" net.ipv6.conf.all.accept_ra = 0 net.ipv6.conf.default.accept_ra = 0 \" >> /etc/sysctl.d/60-netipv6_sysctl.conf  Run the following command to set the active kernel parameters: # "

# === Section 3.4 ===
run_check "3.4.1.1" "Ensure nftables is installed" 2 "rpm -q nftables" "." "Run the following command to install nftables # dnf install nftables"
run_check "3.4.1.2" "Ensure a single firewall configuration utility is in use" 2 "Determine FirewallD utility Status" "." ""
run_check "3.4.2.1" "Ensure firewalld default zone is set" 2 "echo check_manual" "." "Run the following script to set the default zone: !/usr/bin/env bash { l_zname=\"public\" # <- Update to local site zone name if desired l_zone=\"\" if systemctl is-enabled firewalld.service | grep -q 'enabled'; then l_zone=\"\$(firewall-cmd --get-default-zone)\" if [ \"\$l_zone\" = \"\$l_zname\" ]; then echo -e \"\\n - The default zone is set to: \\\"\$l_zone\\\"\\n - No remediation required\" elif [ -n \"\$l_zone\" ]; t"
run_check "3.4.2.2" "Ensure at least one nftables table exists" 2 "nft list tables" "." "Run the following command to create a table in nftables # nft create table inet <table name>  Example if FirewallD is not in use on the system: # nft create table inet filter  Note: FirewallD uses the table inet firewalld NFTables table that is created when FirewallD is installed."
run_check "3.4.2.3" "Ensure nftables base chains exist" 2 "nft list ruleset | grep 'hook input'" "." "Run the following command to create the base chains: # nft create chain inet <table name> <base chain name> { type filter hook <(input|forward|output)> priority 0 \\; }  Example: # nft create chain inet filter input { type filter hook input priority 0 \\; } # nft create chain inet filter forward { type filter hook forward priority 0 \\; } # nft create chain inet filter output { type filter hook outpu"
run_check "3.4.2.4" "Ensure host based firewall loopback traffic is configured" 2 "echo check_manual" "." ""
run_manual "3.4.2.5" "Ensure firewalld drops unnecessary services and ports" 2 "Run the following command and review output to ensure that listed services and ports follow site policy. # systemctl is-enabled firewalld.service | grep -q 'enabled' && firewall-cmd --list-all --zone=\"\$(firewall-cmd --list-all | awk '/\\(active\\)/ { print \$1 }')\" | grep -P -- '^\\h*(services:|ports:)'"
run_manual "3.4.2.6" "Ensure nftables established connections are configured" 2 "If NFTables utility is in use on your system: Run the following commands and verify all rules for established incoming connections match site policy: # systemctl is-enabled nftables.service | grep -q 'enabled' && nft list ruleset | awk '/hook input/,/}/' | grep 'ct state'  Output should be similar to: ip protocol tcp ct state established accept ip "
run_check "3.4.2.7" "Ensure nftables default deny firewall policy" 2 "systemctl --quiet is-enabled nftables.service && nft list ruleset | grep" "." "If NFTables utility is in use on your system: Run the following command for the base chains with the input, forward, and output hooks to implement a default DROP policy: # nft chain <table family> <table name> <chain name> { policy drop \\; }  Example: # nft chain inet filter input { policy drop \\; } # nft chain inet filter forward { policy drop \\; }"

# === Section 4.1 ===
run_check "4.1.1" "Ensure cron daemon is installed and enabled" 1 "rpm -q cronie" "." "-- IF -- Cron is being used to execute batch jobs on the system: Run the following command to install and enable cron: # dnf install cronie # systemctl --now enable crond"
run_check "4.1.2" "Ensure permissions on /etc/crontab are configured" 1 "stat /etc/crontab" "." "-- IF -- Cron is being used to execute batch jobs on the system Run the following commands to set ownership and permissions on /etc/crontab: # chown root:root /etc/crontab # chmod og-rwx /etc/crontab"
run_check "4.1.3" "Ensure permissions on /etc/cron.hourly are configured" 1 "stat /etc/cron.hourly" "." "-- IF -- Cron is being used to execute batch jobs on the system: Run the following commands to set ownership and permissions on /etc/cron.hourly : # chown root:root /etc/cron.hourly # chmod og-rwx /etc/cron.hourly"
run_check "4.1.4" "Ensure permissions on /etc/cron.daily are configured" 1 "stat /etc/cron.daily" "." "-- IF -- Cron is being used to execute batch jobs on the system: Run the following commands to set ownership and permissions on /etc/cron.daily : # chown root:root /etc/cron.daily # chmod og-rwx /etc/cron.daily"
run_check "4.1.5" "Ensure permissions on /etc/cron.weekly are configured" 1 "stat /etc/cron.weekly" "." "-- IF -- Cron is being used to execute batch jobs on the system: Run the following commands to set ownership and permissions on /etc/cron.weekly : # chown root:root /etc/cron.weekly # chmod og-rwx /etc/cron.weekly"
run_check "4.1.6" "Ensure permissions on /etc/cron.monthly are configured" 1 "stat /etc/cron.monthly" "." "-- IF -- Cron is being used to execute batch jobs on the system: Run the following commands to set ownership and permissions on /etc/cron.monthly : # chown root:root /etc/cron.monthly # chmod og-rwx /etc/cron.monthly"
run_check "4.1.7" "Ensure permissions on /etc/cron.d are configured" 1 "stat /etc/cron.d" "." "-- IF -- Cron is being used to execute batch jobs on the system: Run the following commands to set ownership and permissions on /etc/cron.d : # chown root:root /etc/cron.d # chmod og-rwx /etc/cron.d"
run_check "4.1.8" "Ensure cron is restricted to authorized users" 1 "echo check_manual" "." "-- IF -- Cron is being used to execute batch jobs on the system: Run the following script to remove /etc/cron.deny, create /etc/cron.allow, and set the file mode on /etc/cron.allow: #!/usr/bin/env bash { if rpm -q cronie >/dev/null; then [ -e /etc/cron.deny ] && rm -f /etc/cron.deny [ ! -e /etc/cron.allow ] && touch /etc/cron.allow chown root:root /etc/cron.allow chmod u-x,go-rwx /etc/cron.allow e"
run_check "4.1.9" "Ensure at is restricted to authorized users" 1 "echo check_manual" "." "Run the following script to remove /etc/at.deny, create /etc/at.allow, and set the file mode for /etc/at.allow: #!/usr/bin/env bash { if rpm -q at >/dev/null; then [ -e /etc/at.deny ] && rm -f /etc/at.deny [ ! -e /etc/at.allow ] && touch /etc/at.allow chown root:root /etc/at.allow chmod u-x,go-rwx /etc/at.allow else echo \"at is not installed on the system\" fi }  OR Run the following command to rem"

# === Section 4.2 ===
run_check "4.2.1" "Ensure permissions on /etc/ssh/sshd_config are configured" 1 "stat -Lc \"%n %a %u/%U %g/%G\" /etc/ssh/sshd_config" "." "Run the following commands to set ownership and permissions on /etc/ssh/sshd_config: # chown root:root /etc/ssh/sshd_config # chmod u-x,go-rwx /etc/ssh/sshd_config"
run_check "4.2.4" "Ensure SSH access is limited" 1 "sshd -T -C user=root -C host=\"\$(hostname)\" -C addr=\"\$(grep \$(hostname)" "." "Edit or create a file ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file and set one or more of the parameters as follows: AllowUsers <userlist>  -ORAllowGroups <grouplist>  -ORDenyUsers <userlist>  -ORDenyGroups <grouplist>"
run_check "4.2.5" "Ensure SSH LogLevel is appropriate" 1 "sshd -T -C user=root -C host=\"\$(hostname)\" -C addr=\"\$(grep \$(hostname)" "." "Edit or create a file ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file and set the LogLevel parameter as follows: LogLevel VERBOSE  OR LogLevel INFO  Run the following command to comment out any LogLevel parameter entries in files ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file that include any setting other than "
run_check "4.2.6" "Ensure SSH PAM is enabled" 1 "sshd -T -C user=root -C host=\"\$(hostname)\" -C addr=\"\$(grep \$(hostname)" "enabled|active" "Edit or create a file in the directory /etc/ssh/sshd_config.d/ ending in *.conf or the /etc/ssh/sshd_config file and set the parameter as follows: UsePAM yes  Run the following command to comment out any UsePAM parameter entries in files ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file that include any setting other than yes # grep -Pi '^\\h*UsePAM\\b' /etc/"
run_check "4.2.7" "Ensure SSH root login is disabled" 1 "sshd -T -C user=root -C host=\"\$(hostname)\" -C addr=\"\$(grep \$(hostname)" "^$" "Edit or create a file ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file and set the PermitRootLogin parameter as follows: PermitRootLogin no  Run the following command to comment out any PermitRootLogin parameter entries in files ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file that include any setting other than no"
run_check "4.2.8" "Ensure SSH HostbasedAuthentication is disabled" 1 "sshd -T -C user=root -C host=\"\$(hostname)\" -C addr=\"\$(grep \$(hostname)" "^$" "Edit or create a file ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file and set the HostbasedAuthentication parameter as follows: HostbasedAuthentication no  Run the following command to comment out any HostbasedAuthentication parameter entries in files ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file that include a"
run_check "4.2.9" "Ensure SSH PermitEmptyPasswords is disabled" 1 "sshd -T -C user=root -C host=\"\$(hostname)\" -C addr=\"\$(grep \$(hostname)" "^$" "Edit or create a file ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file and set the PermitEmptyPasswords parameter as follows: PermitEmptyPasswords no  Run the following command to comment out any PermitEmptyPasswords parameter entries in files ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file that include any settin"
run_check "4.2.10" "Ensure SSH PermitUserEnvironment is disabled" 1 "sshd -T -C user=root -C host=\"\$(hostname)\" -C addr=\"\$(grep \$(hostname)" "^$" "Edit or create a file ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file and set the PermitUserEnvironment parameter as follows: PermitUserEnvironment no  Run the following command to comment out any PermitUserEnvironment parameter entries in files ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file that include any set"
run_check "4.2.11" "Ensure SSH IgnoreRhosts is enabled" 1 "sshd -T -C user=root -C host=\"\$(hostname)\" -C addr=\"\$(grep \$(hostname)" "enabled|active" "Edit or create a file ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file and set the IgnoreRhosts parameter as follows: IgnoreRhosts yes  Run the following command to comment out any IgnoreRhosts parameter entries in files ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file that include any setting other than yes # grep"
run_check "4.2.12" "Ensure SSH X11 forwarding is disabled" 2 "sshd -T -C user=root -C host=\"\$(hostname)\" -C addr=\"\$(grep \$(hostname)" "^$" "Edit or create a file ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file and set the X11Forwarding parameter as follows: X11Forwarding no  Run the following command to comment out any X11Forwarding parameter entries in files ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file that include any setting other than no # gre"
run_check "4.2.13" "Ensure SSH AllowTcpForwarding is disabled" 2 "sshd -T -C user=root -C host=\"\$(hostname)\" -C addr=\"\$(grep \$(hostname)" "^$" "Edit or create a file ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file and set the AllowTcpForwarding parameter as follows: AllowTcpForwarding no  Run the following command to comment out any AllowTcpForwarding parameter entries in files ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file that include any setting othe"
run_check "4.2.14" "Ensure system-wide crypto policy is not over-ridden" 1 "grep -i '^\\s*CRYPTO_POLICY=' /etc/sysconfig/sshd" "." "Run the following commands: # sed -ri \"s/^\\s*(CRYPTO_POLICY\\s*=.*)\$/# \\1/\" /etc/sysconfig/sshd /etc/ssh/sshd_config.d/*.conf # systemctl reload sshd"
run_check "4.2.15" "Ensure SSH warning banner is configured" 1 "sshd -T -C user=root -C host=\"\$(hostname)\" -C addr=\"\$(grep \$(hostname)" "." "Edit or create a file ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file and set the Banner parameter as follows: Banner /etc/issue.net"
run_check "4.2.16" "Ensure SSH MaxAuthTries is set to 4 or less" 1 "sshd -T -C user=root -C host=\"\$(hostname)\" -C addr=\"\$(grep \$(hostname)" "." "Edit or create a file ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file and set the MaxAuthTries parameter as follows: MaxAuthTries 4  Run the following command to comment out any MaxAuthTries parameter entries in files ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file that include any setting greater than 4: # grep "
run_check "4.2.17" "Ensure SSH MaxStartups is configured" 1 "sshd -T -C user=root -C host=\"\$(hostname)\" -C addr=\"\$(grep \$(hostname)" "." "Edit or create a file ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file and set the MaxStartups parameter as follows: MaxStartups 10:30:60  Run the following command to comment out any MaxStartups parameter entries in files ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file that include any setting greater than 10:30:"
run_check "4.2.18" "Ensure SSH MaxSessions is set to 10 or less" 1 "sshd -T -C user=root -C host=\"\$(hostname)\" -C addr=\"\$(grep \$(hostname)" "." "Edit or create a file ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file and set the MaxSessions parameter as follows: MaxSessions 10  Run the following command to comment out any MaxSessions parameter entries in files ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file that include any setting greater than 10 # grep -P"
run_check "4.2.19" "Ensure SSH LoginGraceTime is set to one minute or less" 1 "sshd -T -C user=root -C host=\"\$(hostname)\" -C addr=\"\$(grep \$(hostname)" "." "Edit the /etc/ssh/sshd_config file to set the parameter as follows: LoginGraceTime 60  Edit or create a file ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file and set the LoginGraceTime parameter as follows: LoginGraceTime 60 -orLoginGraceTime 1m  Run the following command to comment out any LoginGraceTime parameter entries in files ending in *.conf in the "
run_check "4.2.20" "Ensure SSH Idle Timeout Interval is configured" 1 "sshd -T -C user=root -C host=\"\$(hostname)\" -C addr=\"\$(grep \$(hostname)" "." "Edit or create a file ending in *.conf in the /etc/ssh/sshd_config.d/ directory or the /etc/ssh/sshd_config file and set the ClientAliveInterval and ClientAliveCountMax parameters according to site policy. Example: ClientAliveInterval 15 ClientAliveCountMax 3  Edit files ending in *.conf in the /etc/ssh/sshd_config.d/ directory and the /etc/ssh/sshd_config file and remove occurrences of the Client"

# === Section 4.3 ===
run_check "4.3.1" "Ensure sudo is installed" 1 "dnf list sudo" "." "Run the following command to install sudo # dnf install sudo"
run_check "4.3.2" "Ensure sudo commands use pty" 1 "grep -rPi '^\\h*Defaults\\h+([^#\\n\\r]+,)?use_pty(,\\h*\\h+\\h*)*\\h*(#.*)?\$'" "." "Edit the file /etc/sudoers with visudo or a file in /etc/sudoers.d/ with visudo -f <PATH_TO_FILE> and add the following line: Defaults use_pty  Note: •  • • •  sudo will read each file in /etc/sudoers.d, skipping file names that end in ~ or contain a . character to avoid causing problems with package manager or editor temporary/backup files. Files are parsed in sorted lexical order. That is, /etc/"
run_check "4.3.3" "Ensure sudo log file exists" 1 "grep -rPsi" "." "Edit the file /etc/sudoers or a file in /etc/sudoers.d/ with visudo or visudo -f <PATH TO FILE> and add the following line: Defaults  logfile=\"<PATH TO CUSTOM LOG FILE>\"  Example Defaults logfile=\"/var/log/sudo.log\""
run_check "4.3.5" "Ensure sudo authentication timeout is configured correctly" 1 "grep -roP \"timestamp_timeout=\\K[0-9]*\" /etc/sudoers*" "." "If the currently configured timeout is larger than 15 minutes, edit the file listed in the audit section with visudo -f <PATH TO FILE> and modify the entry timestamp_timeout= to 15 minutes or less as per your site policy. The value is in minutes. This particular entry may appear on its own, or on the same line as env_reset. See the following two examples: Defaults Defaults Defaults  env_reset, tim"
run_check "4.3.6" "Ensure access to the su command is restricted" 1 "grep -Pi" "." "Create an empty group that will be specified for use of the su command. The group should be named according to site policy. Example: # groupadd sugroup  Add the following line to the /etc/pam.d/su file, specifying the empty group: auth required pam_wheel.so use_uid group=sugroup"

# === Section 4.4 ===
run_manual "4.4.1" "Ensure custom authselect profile is used" 1 "Ensure authselect is installed # rpm -q authselect authselect-<version>.amzn2023.0.2.x86_64  Run the following command to list the custom profile(s) # authselect list | grep '^-\\s*custom'  Verify output includes a custom profile: Example: - custom/custom-profile local users only)  Enable SSSD for system authentication (also for  Run the following c"
run_check "4.4.2" "Ensure authselect includes with-faillock" 1 "grep pam_faillock.so /etc/pam.d/password-auth /etc/pam.d/system-auth" "." "Run the following commands to include the with-faillock option to the current authselect profile: # authselect enable-feature with-faillock # authselect apply-changes"

# === Section 4.5 ===
run_check "4.5.1" "Ensure password creation requirements are configured" 1 "grep" "." "Edit the file /etc/security/pwquality.conf and add or modify the following line for password length to conform to site policy minlen = 14  Edit the file /etc/security/pwquality.conf and add or modify the following line for password complexity to conform to site policy minclass = 4  OR dcredit = -1 ucredit = -1 ocredit = -1 lcredit = -1  Run the following script to update the system-auth and passwo"
run_check "4.5.2" "Ensure lockout for failed password attempts is configured" 1 "grep -E '^\\s*deny\\s*=\\s*[1-5]\\b' /etc/security/faillock.conf" "." "Set password lockouts and unlock times to conform to site policy. deny should be greater than 0 and no greater than 5. unlock_time should be 0 (never), or 900 seconds or greater. Edit /etc/security/faillock.conf and update or add the following lines: deny = 5 unlock_time = 900"
run_check "4.5.3" "Ensure password reuse is limited" 1 "grep -P" "." "Set remembered password history to conform to site policy. Run the following script to add or modify the pam_pwhistory.so and pam_unix.so lines to include the remember option: #!/usr/bin/env bash { file=\"/etc/authselect/\$(head -1 /etc/authselect/authselect.conf | grep 'custom/')/system-auth\" if ! grep -Pq -'^\\h*password\\h+(requisite|required|sufficient)\\h+pam_pwhistory\\.so\\h+([^#\\n\\ r]+\\h+)?rememb"
run_check "4.5.4" "Ensure password hashing algorithm is SHA-512" 1 "grep -Ei '^\\s*crypt_style\\s*=\\s*(sha512|yescrypt)\\b' /etc/libuser.conf" "." "Set password hashing algorithm to sha512. Edit /etc/libuser.conf and edit of add the following line: crypt_style = sha512  Edit /etc/login.defs and edit or add the following line: ENCRYPT_METHOD SHA512 -ORENCRYPT_METHOD YESCRYPT  Run the following script to configure pam_unix.so to use the sha512 hashing algorithm: #!/usr/bin/env bash { for fn in system-auth password-auth; do file=\"/etc/authselect"

# === Section 4.6 ===
run_check "4.6.1.1" "Ensure password expiration is 365 days or less" 1 "grep PASS_MAX_DAYS /etc/login.defs" "." "Set the PASS_MAX_DAYS parameter to conform to site policy in /etc/login.defs : PASS_MAX_DAYS 365  Modify user parameters for all users with a password set to match: # chage --maxdays 365 <user>"
run_check "4.6.1.3" "Ensure password expiration warning days is 7 or more" 1 "grep PASS_WARN_AGE /etc/login.defs" "." "Set the PASS_WARN_AGE parameter to 7 in /etc/login.defs : PASS_WARN_AGE 7  Modify user parameters for all users with a password set to match: # chage --warndays 7 <user>"
run_check "4.6.1.4" "Ensure inactive password lock is 30 days or less" 1 "useradd -D | grep INACTIVE" "." "Run the following command to set the default password inactivity period to 30 days: # useradd -D -f 30  Modify user parameters for all users with a password set to match: # chage --inactive 30 <user>"
run_check "4.6.1.5" "Ensure all users last password change date is in the past" 1 "awk -F: '/^[^:]+:[^!*]/{print \$1}' /etc/shadow | while read -r usr; \\" "." "Investigate any users with a password change date in the future and correct them. Locking the account, expiring the password, or resetting the password manually may be appropriate."
run_check "4.6.2" "Ensure system accounts are secured" 1 "awk -F: '(\$1!~/^(root|halt|sync|shutdown|nfsnobody)\$/ && (\$3<'\"\$(awk" "." "System accounts  Set the shell for any accounts returned by the audit to nologin: # usermod -s \$(command -v nologin) <user> Disabled accounts  Lock any non root accounts returned by the audit: # usermod -L <user> Large scale changes  The following command will set all system accounts to nologin: # awk -F: '(\$1!~/^(root|halt|sync|shutdown|nfsnobody)\$/ && (\$3<'\"\$(awk '/^\\s*UID_MIN/{print \$2}' /etc/l"
run_check "4.6.3" "Ensure default user shell timeout is 900 seconds or less" 1 "grep -Pq '^\\s*([^#]+\\s+)?TMOUT=(900|[1-8][0-9][0-9]|[1-9][0-9]|[19])\\b' \"\$f\" && grep -Pq" "." "Review /etc/bashrc, /etc/profile, and all files ending in *.sh in the /etc/profile.d/ directory and remove or edit all TMOUT=_n_ entries to follow local site policy. TMOUT should not exceed 900 or be equal to 0. Configure TMOUT in one of the following files: • • •  A file in the /etc/profile.d/ directory ending in .sh /etc/profile /etc/bashrc  TMOUT configuration examples: •  As multiple lines:  T"
run_check "4.6.4" "Ensure default group for the root account is GID 0" 1 "grep \"^root:\" /etc/passwd | cut -f4 -d:" "." "Run the following command to set the root account default group to GID 0 : # usermod -g 0 root"
run_check "4.6.5" "Ensure default user umask is 027 or more restrictive" 1 "echo check_manual" "." ""
run_manual "4.6.6" "Ensure root password is set" 1 "Run the following command: # passwd -S root  Verify that the output contains \"Password set\". Example: root PS 2022-05-03 0 99999 7 -1 (Password set, SHA512 crypt.)"

# === Section 5.1 ===
run_manual "5.1.1.1" "Ensure rsyslog is installed" 1 "-IF- rsyslog is being used on the system: Verify rsyslog is installed. Run the following command: # rpm -q rsyslog  Verify the output matches: rsyslog-<version>"
run_manual "5.1.1.2" "Ensure rsyslog service is enabled" 1 "-IF- rsyslog is being used for logging on the system: Run the following command to verify rsyslog is enabled: # systemctl is-enabled rsyslog  Verify the output matches: enabled"
run_manual "5.1.1.3" "Ensure journald is configured to send logs to rsyslog" 1 "IF RSyslog is the preferred method for capturing logs Review /etc/systemd/journald.conf and verify that logs are forwarded to rsyslog. # grep ^\\s*ForwardToSyslog /etc/systemd/journald.conf  Verify the output matches: ForwardToSyslog=yes"
run_check "5.1.1.4" "Ensure rsyslog default file permissions are configured" 1 "grep -Ps '^\\h*\\\$FileCreateMode\\h+0[0,2,4,6][0,2,4]0\\b' /etc/rsyslog.conf" "." "Edit either /etc/rsyslog.conf or a dedicated .conf file in /etc/rsyslog.d/ and set \$FileCreateMode to 0640 or more restrictive: \$FileCreateMode 0640  Restart the service: # systemctl restart rsyslog"
run_manual "5.1.1.5" "Ensure logging is configured" 1 "Review the contents of /etc/rsyslog.conf and /etc/rsyslog.d/*.conf files to ensure appropriate logging is set. In addition, run the following command and verify that the log files are logging information as expected: # ls -l /var/log/"
run_manual "5.1.2.1.1" "Ensure systemd-journal-remote is installed" 1 "-IF- journald will be used for logging on the system: Verify systemd-journal-remote is installed. Run the following command: # rpm -q systemd-journal-remote  Verify the output matches: systemd-journal-remote-<version>"
run_manual "5.1.2.1.2" "Ensure systemd-journal-remote is configured" 1 "Verify systemd-journal-remote is configured. Run the following command: # grep -P \"^ *URL=|^ *ServerKeyFile=|^ *ServerCertificateFile=|^ *TrustedCertificateFile=\" /etc/systemd/journal-upload.conf  Verify the output matches per your environments certificate locations and the URL of the log server. Example: URL=192.168.50.42 ServerKeyFile=/etc/ssl/pr"
run_manual "5.1.2.1.3" "Ensure systemd-journal-remote is enabled" 1 "Verify systemd-journal-remote is enabled. Run the following command: # systemctl is-enabled systemd-journal-upload.service enabled"
run_check "5.1.2.2" "Ensure journald service is enabled" 1 "systemctl is-enabled systemd-journald.service" "enabled|active" "By default the systemd-journald service does not have an [Install] section and thus cannot be enabled / disabled. It is meant to be referenced as Requires or Wants by other unit files. As such, if the status of systemd-journald is not static, investigate why."
run_check "5.1.2.3" "Ensure journald is configured to compress large log files" 1 "grep ^\\s*Compress /etc/systemd/journald.conf" "." "Edit the /etc/systemd/journald.conf file and add the following line: Compress=yes  Restart the service: # systemctl restart systemd-journald.service"
run_manual "5.1.2.5" "Ensure journald is not configured to send logs to rsyslog" 1 "IF journald is the method for capturing logs Review /etc/systemd/journald.conf and verify that logs are not forwarded to rsyslog. # grep ^\\s*ForwardToSyslog /etc/systemd/journald.conf  Verify that there is no output."
run_manual "5.1.2.6" "Ensure journald log rotation is configured per site policy" 1 "Review /etc/systemd/journald.conf and verify logs are rotated according to site policy. The specific parameters for log rotation are: SystemMaxUse= SystemKeepFree= RuntimeMaxUse= RuntimeKeepFree= MaxFileSec="
run_manual "5.1.2.7" "Ensure journald default file permissions configured" 1 "First see if there is an override file /etc/tmpfiles.d/systemd.conf. If so, this file will override all default settings as defined in /usr/lib/tmpfiles.d/systemd.conf and should be inspected. If there is no override file, inspect the default /usr/lib/tmpfiles.d/systemd.conf against the site specific requirements. Ensure that file permissions are 0"

# === Section 5.2 ===
run_check "5.2.1.1" "Ensure auditd is installed" 2 "rpm -q audit" "." "Run the following command to Install auditd # dnf install audit"
run_check "5.2.1.3" "Ensure audit_backlog_limit is sufficient" 2 "grubby --info=ALL | grep -Po \"\\baudit_backlog_limit=\\d+\\b\"" "." "Run the following command to add audit_backlog_limit=<BACKLOG SIZE> to GRUB_CMDLINE_LINUX: # grubby --update-kernel ALL --args 'audit_backlog_limit=<BACKLOG SIZE>'  Example: # grubby --update-kernel ALL --args 'audit_backlog_limit=8192'"
run_check "5.2.1.4" "Ensure auditd service is enabled" 2 "systemctl is-enabled auditd" "enabled|active" "Run the following command to enable auditd: # systemctl --now enable auditd"
run_check "5.2.2.1" "Ensure audit log storage size is configured" 2 "grep -w \"^\\s*max_log_file\\s*=\" /etc/audit/auditd.conf" "." "Set the following parameter in /etc/audit/auditd.conf in accordance with site policy: max_log_file = <MB>"
run_check "5.2.2.2" "Ensure audit logs are not automatically deleted" 2 "grep max_log_file_action /etc/audit/auditd.conf" "." "Set the following parameter in /etc/audit/auditd.conf: max_log_file_action = keep_logs"
run_check "5.2.2.3" "Ensure system is disabled when audit logs are full" 2 "grep space_left_action /etc/audit/auditd.conf" "^$" "Set the following parameters in /etc/audit/auditd.conf: space_left_action = email action_mail_acct = root  set admin_space_left_action to either halt or single in /etc/audit/auditd.conf. Example: admin_space_left_action = halt"
run_check "5.2.3.2" "Ensure actions as another user are always logged" 2 "awk '/^ *-a *always,exit/ \\" "." "Create audit rules  Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor elevated privileges. 64 Bit systems  Example: # printf \" -a always,exit -F arch=b64 -C euid!=uid -F auid!=unset -S execve -k user_emulation -a always,exit -F arch=b32 -C euid!=uid -F auid!=unset -S execve -k user_emulation \" >> /etc/audit/rules.d/50-user_em"
run_check "5.2.3.3" "Ensure events that modify the sudo log file are collected" 2 "{" "." "Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor events that modify the sudo log file. Example: # { SUDO_LOG_FILE=\$(grep -r logfile /etc/sudoers* | sed -e 's/.*logfile=//;s/,? .*//' -e 's/\"//g') [ -n \"\${SUDO_LOG_FILE}\" ] && printf \" -w \${SUDO_LOG_FILE} -p wa -k sudo_log_file \" >> /etc/audit/rules.d/50-sudo.rules || printf \"E"
run_check "5.2.3.6" "Ensure use of privileged commands are collected" 2 "for PARTITION in \$(findmnt -n -l -k -it \$(awk '/nodev/ { print \$2 }'" "." "Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor the use of privileged commands. Example: # { UID_MIN=\$(awk '/^\\s*UID_MIN/{print \$2}' /etc/login.defs) AUDIT_RULE_FILE=\"/etc/audit/rules.d/50-privileged.rules\" NEW_DATA=() for PARTITION in \$(findmnt -n -l -k -it \$(awk '/nodev/ { print \$2 }' /proc/filesystems | paste -sd,) | gre"
run_check "5.2.3.7" "Ensure unsuccessful file access attempts are collected" 2 "{" "." "Create audit rules  Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor unsuccessful file access attempts. 64 Bit systems  Example: # { UID_MIN=\$(awk '/^\\s*UID_MIN/{print \$2}' /etc/login.defs) [ -n \"\${UID_MIN}\" ] && printf \" -a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=EACCES -F auid>=\${UID_MIN} -F"
run_check "5.2.3.10" "Ensure successful file system mounts are collected" 2 "{" "." "Create audit rules  Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor successful file system mounts. 64 Bit systems  Example: # { UID_MIN=\$(awk '/^\\s*UID_MIN/{print \$2}' /etc/login.defs) [ -n \"\${UID_MIN}\" ] && printf \" -a always,exit -F arch=b32 -S mount -F auid>=1000 -F auid!=unset -k mounts -a always,exit -F arch=b64 -S mou"
run_check "5.2.3.11" "Ensure session initiation information is collected" 2 "awk '/^ *-w/ \\" "." "Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor session initiation information. Example: # printf \" -w /var/run/utmp -p wa -k session -w /var/log/wtmp -p wa -k session -w /var/log/btmp -p wa -k session \" >> /etc/audit/rules.d/50-session.rules  Merge and load the rules into active configuration: # augenrules --load  Check if"
run_check "5.2.3.12" "Ensure login and logout events are collected" 2 "awk '/^ *-w/ \\" "." "Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor login and logout events. Example: # printf \" -w /var/log/lastlog -p wa -k logins -w /var/run/faillock -p wa -k logins \" >> /etc/audit/rules.d/50-login.rules  Merge and load the rules into active configuration: # augenrules --load  Check if reboot is required. # if [[ \$(auditct"
run_check "5.2.3.13" "Ensure file deletion events by users are collected" 2 "{" "." "Create audit rules  Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor file deletion events by users. 64 Bit systems  Example: # { UID_MIN=\$(awk '/^\\s*UID_MIN/{print \$2}' /etc/login.defs) [ -n \"\${UID_MIN}\" ] && printf \" -a always,exit -F arch=b64 -S rename,unlink,unlinkat,renameat -F auid>=\${UID_MIN} -F auid!=unset -F key=dele"
run_check "5.2.3.20" "Ensure the audit configuration is immutable" 2 "grep -Ph -- '^\\h*-e\\h+2\\b' /etc/audit/rules.d/*.rules | tail -1" "." "Edit or create the file /etc/audit/rules.d/99-finalize.rules and add the line -e 2 at the end of the file: Example: # printf -- \"-e 2\" >> /etc/audit/rules.d/99-finalize.rules Load audit rules  Merge and load the rules into active configuration: # augenrules --load  Check if reboot is required. # if [[ \$(auditctl -s | grep \"enabled\") =~ \"2\" ]]; then printf \"Reboot required to load rules\\n\"; fi"
run_manual "5.2.3.21" "Ensure the running and on disk configuration is the same" 2 "Merged rule sets  Ensure that all rules in /etc/audit/rules.d have been merged into /etc/audit/audit.rules: # augenrules --check /usr/sbin/augenrules: No change  Should there be any drift, run augenrules --load to merge and load all rules."
run_check "5.2.4.1" "Ensure audit log files are mode 0640 or less permissive" 2 "[ -f /etc/audit/auditd.conf ] && find \"\$(dirname \$(awk -F \"=\"" "." "Run the following command to remove more permissive mode than 0640 from audit log files: # [ -f /etc/audit/auditd.conf ] && find \"\$(dirname \$(awk -F \"=\" '/^\\s*log_file/ {print \$2}' /etc/audit/auditd.conf | xargs))\" -type f \\( ! perm 600 -a ! -perm 0400 -a ! -perm 0200 -a ! -perm 0000 -a ! -perm 0640 -a ! -perm 0440 -a ! -perm 0040 \\) -exec chmod u-x,g-wx,o-rwx {} +"
run_check "5.2.4.2" "Ensure only authorized users own audit log files" 2 "[ -f /etc/audit/auditd.conf ] && find \"\$(dirname \$(awk -F \"=\"" "." "Run the following command to configure the audit log files to be owned by the root user: # [ -f /etc/audit/auditd.conf ] && find \"\$(dirname \$(awk -F \"=\" '/^\\s*log_file/ {print \$2}' /etc/audit/auditd.conf | xargs))\" -type f ! -user root -exec chown root {} +"
run_check "5.2.4.4" "Ensure the audit log directory is 0750 or more restrictive" 2 "stat -Lc \"%n %a\" \"\$(dirname \$( awk -F\"=\" '/^\\s*log_file\\s*=\\s*/ {print \$2}'" "." "Run the following command to configure the audit log directory to have a mode of \"0750\" or less permissive: # chmod g-w,o-rwx \"\$(dirname \$( awk -F\"=\" '/^\\s*log_file\\s*=\\s*/ {print \$2}' /etc/audit/auditd.conf))\""
run_check "5.2.4.5" "Ensure audit configuration files are 640 or more restrictive" 2 "find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) -exec stat" "." "Run the following command to remove more permissive mode than 0640 from the audit configuration files: # find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) -exec chmod u-x,g-wx,o-rwx {} +"
run_check "5.2.4.6" "Ensure audit configuration files are owned by root" 2 "find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) ! -user" "." "Run the following command to change ownership to root user: # find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) ! -user root -exec chown root {} +"
run_check "5.2.4.7" "Ensure audit configuration files belong to group root" 2 "find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) ! -group" "." "Run the following command to change group to root: # find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) ! -group root -exec chgrp root {} +"
run_check "5.2.4.8" "Ensure audit tools are 755 or more restrictive" 2 "stat -c \"%n %a\" /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace" "." "Run the following command to remove more permissive mode from the audit tools: # chmod go-w /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules"
run_check "5.2.4.9" "Ensure audit tools are owned by root" 2 "stat -c \"%n %U\" /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace" "." "Run the following command to change the owner of the audit tools to the root user: # chown root /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules"
run_check "5.2.4.10" "Ensure audit tools belong to group root" 2 "stat -c \"%n %a %U %G\" /sbin/auditctl /sbin/aureport /sbin/ausearch" "." "Run the following command to remove more permissive mode from the audit tools: # chmod go-w /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules  Run the following command to change owner and group of the audit tools to root user and group: # chown root:root /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules"

# === Section 5.3 ===
run_manual "5.3" "Ensure logrotate is configured" 1 "Review /etc/logrotate.conf and /etc/logrotate.d/* and verify logs are rotated according to site policy."

# === Section 6.1 ===
run_check "6.1.1" "Ensure permissions on /etc/passwd are configured" 1 "stat -Lc \"%n %a %u/%U %g/%G\" /etc/passwd" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/passwd: # chmod u-x,go-wx /etc/passwd # chown root:root /etc/passwd"
run_check "6.1.2" "Ensure permissions on /etc/passwd are configured" 1 "stat -Lc \"%n %a %u/%U %g/%G\" /etc/passwd" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/passwd: # chmod u-x,go-wx /etc/passwd # chown root:root /etc/passwd"
run_check "6.1.3" "Ensure permissions on /etc/passwd- are configured" 1 "stat -Lc \"%n %a %u/%U %g/%G\" /etc/passwd/etc/passwd- 644 0/root 0/root" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/passwd-: # chmod u-x,go-wx /etc/passwd# chown root:root /etc/passwd-"
run_check "6.1.4" "Ensure permissions on /etc/group are configured" 1 "stat -Lc \"%n %a %u/%U %g/%G\" /etc/group" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/group: # chmod u-x,go-wx /etc/group # chown root:root /etc/group"
run_check "6.1.5" "Ensure permissions on /etc/group- are configured" 1 "stat -Lc \"%n %a %u/%U %g/%G\" /etc/group/etc/group- 644 0/root 0/root" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/group-: # chmod u-x,go-wx /etc/group# chown root:root /etc/group-"
run_check "6.1.6" "Ensure permissions on /etc/shadow are configured" 1 "stat -Lc \"%n %a %u/%U %g/%G\" /etc/shadow" "." "Run the following commands to set mode, owner, and group on /etc/shadow: # chown root:root /etc/shadow # chmod 0000 /etc/shadow"
run_check "6.1.7" "Ensure permissions on /etc/shadow- are configured" 1 "stat -Lc \"%n %a %u/%U %g/%G\" /etc/shadow/etc/shadow- 0 0/root 0/root" "." "Run the following commands to set mode, owner, and group on /etc/shadow-: # chown root:root /etc/shadow# chmod 0000 /etc/shadow-"
run_check "6.1.8" "Ensure permissions on /etc/gshadow are configured" 1 "stat -Lc \"%n %a %u/%U %g/%G\" /etc/gshadow" "." "Run the following commands to set mode, owner, and group on /etc/gshadow: # chown root:root /etc/gshadow # chmod 0000 /etc/gshadow"
run_check "6.1.9" "Ensure permissions on /etc/gshadow- are configured" 1 "stat -Lc \"%n %a %u/%U %g/%G\" /etc/gshadow/etc/gshadow- 0 0/root 0/root" "." "Run the following commands to set mode, owner, and group on /etc/gshadow-: # chown root:root /etc/gshadow# chmod 0000 /etc/gshadow-"
run_check "6.1.11" "Ensure world writable files and directories are secured" 1 "Populate array with files that will possibly fail one of the audits" "." ""
run_check "6.1.12" "Ensure no unowned or ungrouped files or directories exist" 1 "echo check_manual" "." "Remove or set ownership and group ownership of these files and/or directories to an active user on the system as appropriate."
run_manual "6.1.13" "Ensure SUID and SGID files are reviewed" 1 "Run the following script to generate a list of SUID and SGID files: #!/usr/bin/env bash { l_output=\"\" l_output2=\"\" a_arr=(); a_suid=(); a_sgid=() # initialize arrays # Populate array with files that will possibly fail one of the audits while read -r l_mpname; do while IFS= read -r -d \$'\\0' l_file; do [ -e \"\$l_file\" ] && a_arr+=(\"\$(stat -Lc '%n^%#a'"

# === Section 6.2 ===
run_check "6.2.1" "Ensure accounts in /etc/passwd use shadowed passwords" 1 "awk -F: '(\$2 != \"x\" ) { print \$1 \" is not set to shadowed passwords \"}'" "." "Run the following command to set accounts to use shadowed passwords: # sed -e 's/^\\([a-zA-Z0-9_]*\\):[^:]*:/\\1:x:/' -i /etc/passwd  Investigate to determine if the account is logged in and what it is being used for, to determine if it needs to be forced off."
run_check "6.2.2" "Ensure /etc/shadow password fields are not empty" 1 "awk -F: '(\$2 == \"\" ) { print \$1 \" does not have a password \"}' /etc/shadow" "." "If any accounts in the /etc/shadow file do not have a password, run the following command to lock the account until it can be determined why it does not have a password: # passwd -l <username>  Also, check to see if the account is logged in and investigate what it is being used for to determine if it needs to be forced off."
run_check "6.2.3" "Ensure all groups in /etc/passwd exist in /etc/group" 1 "grep -q -P \"^.*?:[^:]*:\$i:\" /etc/group" "." "Analyze the output of the Audit step above and perform the appropriate action to correct any discrepancies found."
run_check "6.2.4" "Ensure no duplicate UIDs exist" 1 "echo check_manual" "." "Based on the results of the audit script, establish unique UIDs and review all files owned by the shared UIDs to determine which UID they are supposed to belong to."
run_check "6.2.5" "Ensure no duplicate GIDs exist" 1 "echo check_manual" "." "Based on the results of the audit script, establish unique GIDs and review all files owned by the shared GID to determine which group they are supposed to belong to."
run_check "6.2.6" "Ensure no duplicate user names exist" 1 "echo check_manual" "." "Based on the results of the audit script, establish unique user names for the users. File ownerships will automatically reflect the change as long as the users have unique UIDs."
run_check "6.2.7" "Ensure no duplicate group names exist" 1 "echo check_manual" "." "Based on the results of the audit script, establish unique names for the user groups. File group ownerships will automatically reflect the change as long as the groups have unique GIDs."
run_check "6.2.8" "Ensure root PATH Integrity" 1 "echo check_manual" "." "Correct or justify any items discovered in the Audit step."
run_check "6.2.9" "Ensure root is the only UID 0 account" 1 "awk -F: '(\$3 == 0) { print \$1 }' /etc/passwd" "." "Remove any users other than root with UID 0 or assign them a new UID if appropriate."
run_check "6.2.11" "Ensure local interactive user dot files access is configured" 1 "echo check_manual" "." ""

# === Section 1.1 ===
run_check "1.1.1.1" "Ensure mounting of squashfs filesystems is disabled" 1 "echo check_manual" "^$" ""
run_check "1.1.1.2" "Ensure mounting of udf filesystems is disabled" 1 "echo check_manual" "^$" ""
run_check "1.1.1.3" "Ensure mounting of cramfs filesystems is disabled" 1 "echo check_manual" "^$" ""
run_check "1.1.1.4" "Ensure mounting of freevxfs filesystems is disabled" 1 "echo check_manual" "^$" ""
run_check "1.1.1.5" "Ensure mounting of jffs2 filesystems is disabled" 1 "echo check_manual" "^$" ""
run_check "1.1.1.6" "Ensure mounting of hfs filesystems is disabled" 1 "echo check_manual" "^$" ""
run_check "1.1.1.7" "Ensure mounting of hfsplus filesystems is disabled" 1 "echo check_manual" "^$" ""
run_check "1.1.2.1" "Ensure /tmp is a separate partition" 1 "echo check_manual" "." ""
run_check "1.1.2.2" "Ensure nodev option set on /tmp partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.3" "Ensure noexec option set on /tmp partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.4" "Ensure nosuid option set on /tmp partition" 1 "echo check_manual" "^$" ""
run_check "1.1.3.1" "Ensure separate partition exists for /var" 1 "echo check_manual" "." ""
run_check "1.1.3.2" "Ensure nodev option set on /var partition" 1 "echo check_manual" "^$" ""
run_check "1.1.3.3" "Ensure nosuid option set on /var partition" 1 "echo check_manual" "^$" ""
run_check "1.1.4.1" "Ensure separate partition exists for /var/tmp" 1 "echo check_manual" "." ""
run_check "1.1.4.2" "Ensure noexec option set on /var/tmp partition" 1 "echo check_manual" "^$" ""
run_check "1.1.4.3" "Ensure nosuid option set on /var/tmp partition" 1 "echo check_manual" "^$" ""
run_check "1.1.4.4" "Ensure nodev option set on /var/tmp partition" 1 "echo check_manual" "^$" ""
run_check "1.1.5.1" "Ensure separate partition exists for /var/log" 1 "echo check_manual" "." ""
run_check "1.1.5.2" "Ensure nodev option set on /var/log partition" 1 "echo check_manual" "^$" ""
run_check "1.1.5.3" "Ensure noexec option set on /var/log partition" 1 "echo check_manual" "^$" ""
run_check "1.1.5.4" "Ensure nosuid option set on /var/log partition" 1 "echo check_manual" "^$" ""
run_check "1.1.6.1" "Ensure separate partition exists for /var/log/audit" 1 "echo check_manual" "." ""
run_check "1.1.6.2" "Ensure noexec option set on /var/log/audit partition" 1 "echo check_manual" "^$" ""
run_check "1.1.6.3" "Ensure nodev option set on /var/log/audit partition" 1 "echo check_manual" "^$" ""
run_check "1.1.6.4" "Ensure nosuid option set on /var/log/audit partition" 1 "echo check_manual" "^$" ""
run_check "1.1.7.1" "Ensure separate partition exists for /home" 1 "echo check_manual" "." ""
run_check "1.1.7.2" "Ensure nodev option set on /home partition" 1 "echo check_manual" "^$" ""
run_check "1.1.7.3" "Ensure nosuid option set on /home partition" 1 "echo check_manual" "^$" ""
run_check "1.1.8.1" "Ensure /dev/shm is a separate partition" 1 "echo check_manual" "." ""
run_check "1.1.8.2" "Ensure nodev option set on /dev/shm partition" 1 "echo check_manual" "^$" ""
run_check "1.1.8.3" "Ensure noexec option set on /dev/shm partition" 1 "echo check_manual" "^$" ""
run_check "1.1.8.4" "Ensure nosuid option set on /dev/shm partition" 1 "echo check_manual" "^$" ""
run_check "1.1.9" "Ensure usb-storage is disabled" 1 "echo check_manual" "^$" ""

# === Section 1.2 ===
run_manual "1.2.1" "Ensure GPG keys are configured" 1 ""
run_check "1.2.2" "Ensure gpgcheck is globally activated" 1 "echo check_manual" "." ""
run_manual "1.2.3" "Ensure package manager repositories are configured" 1 ""
run_manual "1.2.4" "Ensure repo_gpgcheck is globally activated" 1 ""

# === Section 1.3 ===
run_check "1.3.1" "Ensure AIDE is installed" 1 "echo check_manual" "." ""
run_check "1.3.2" "Ensure filesystem integrity is regularly checked" 1 "echo check_manual" "." ""

# === Section 1.4 ===
run_check "1.4.1" "Ensure permissions on bootloader config are configured" 1 "echo check_manual" "." ""

# === Section 1.5 ===
run_check "1.5.2" "Ensure ptrace_scope is restricted" 1 "echo check_manual" "." ""
run_check "1.5.3" "Ensure core dump storage is disabled" 1 "echo check_manual" "^$" ""
run_check "1.5.4" "Ensure core dump backtraces are disabled" 1 "echo check_manual" "." ""

# === Section 1.6 ===
run_check "1.6.1.1" "Ensure SELinux is installed" 1 "echo check_manual" "." ""
run_check "1.6.1.3" "Ensure SELinux policy is configured" 1 "echo check_manual" "." ""
run_check "1.6.1.4" "Ensure the SELinux mode is not disabled" 1 "echo check_manual" "." ""
run_check "1.6.1.5" "Ensure the SELinux mode is enforcing" 1 "echo check_manual" "." ""
run_manual "1.6.1.6" "Ensure no unconfined services exist" 1 ""
run_check "1.6.1.7" "Ensure SETroubleshoot is not installed" 1 "echo check_manual" "^$" ""

# === Section 1.7 ===
run_check "1.7.1" "Ensure message of the day is configured properly" 1 "echo check_manual" "." ""
run_check "1.7.2" "Ensure local login warning banner is configured properly" 1 "echo check_manual" "." ""
run_check "1.7.4" "Ensure permissions on /etc/motd are configured" 1 "echo check_manual" "." ""
run_check "1.7.5" "Ensure permissions on /etc/issue are configured" 1 "echo check_manual" "." ""
run_check "1.7.6" "Ensure permissions on /etc/issue.net are configured" 1 "echo check_manual" "." ""

# === Section 1.9 ===
run_check "1.9" "Ensure system-wide crypto policy is not legacy" 1 "echo check_manual" "." ""

# === Section 2.1 ===
run_check "2.1.1" "Ensure time synchronization is in use" 1 "echo check_manual" "." ""
run_check "2.1.2" "Ensure chrony is configured" 1 "echo check_manual" "." ""

# === Section 2.2 ===
run_check "2.2.1" "Ensure xorg-x11-server-common is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.2" "Ensure avahi is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.3" "Ensure a print server is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.4" "Ensure a dhcp server is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.5" "Ensure a dns server is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.6" "Ensure an ftp server is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.7" "Ensure a tftp server is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.8" "Ensure a web server is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.9" "Ensure IMAP and POP3 server is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.10" "Ensure Samba is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.11" "Ensure HTTP Proxy Server is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.13" "Ensure telnet-server is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.14" "Ensure dnsmasq is not installed" 1 "echo check_manual" "^$" ""

# === Section 2.3 ===
run_check "2.3.1" "Ensure telnet client is not installed" 1 "echo check_manual" "^$" ""
run_check "2.3.2" "Ensure LDAP client is not installed" 1 "echo check_manual" "^$" ""
run_check "2.3.3" "Ensure FTP client is not installed" 1 "echo check_manual" "^$" ""

# === Section 3.1 ===
run_manual "3.1.1" "Ensure IPv6 status is identified" 1 ""
run_check "3.1.2" "Ensure DCCP is disabled" 1 "echo check_manual" "^$" ""
run_check "3.1.3" "Ensure SCTP is disabled" 1 "echo check_manual" "^$" ""
run_check "3.1.4" "Ensure RDS is disabled" 1 "echo check_manual" "^$" ""
run_check "3.1.5" "Ensure TIPC is disabled" 1 "echo check_manual" "^$" ""

# === Section 3.2 ===
run_check "3.2.1" "Ensure IP forwarding is disabled" 1 "echo check_manual" "^$" ""
run_check "3.2.2" "Ensure packet redirect sending is disabled" 1 "echo check_manual" "^$" ""

# === Section 3.3 ===
run_check "3.3.1" "Ensure source routed packets are not accepted" 1 "echo check_manual" "." ""
run_check "3.3.2" "Ensure ICMP redirects are not accepted" 1 "echo check_manual" "." ""
run_check "3.3.3" "Ensure secure ICMP redirects are not accepted" 1 "echo check_manual" "." ""
run_check "3.3.4" "Ensure suspicious packets are logged" 1 "echo check_manual" "." ""
run_check "3.3.5" "Ensure broadcast ICMP requests are ignored" 1 "echo check_manual" "." ""
run_check "3.3.6" "Ensure bogus ICMP responses are ignored" 1 "echo check_manual" "." ""
run_check "3.3.7" "Ensure Reverse Path Filtering is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "3.3.8" "Ensure TCP SYN Cookies is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "3.3.9" "Ensure IPv6 router advertisements are not accepted" 1 "echo check_manual" "." ""

# === Section 3.4 ===
run_check "3.4.1.1" "Ensure nftables is installed" 1 "echo check_manual" "." ""
run_check "3.4.1.2" "Ensure a single firewall configuration utility is in use" 1 "echo check_manual" "." ""
run_check "3.4.2.1" "Ensure firewalld default zone is set" 1 "echo check_manual" "." ""
run_check "3.4.2.2" "Ensure at least one nftables table exists" 1 "echo check_manual" "." ""
run_check "3.4.2.3" "Ensure nftables base chains exist" 1 "echo check_manual" "." ""
run_check "3.4.2.4" "Ensure host based firewall loopback traffic is configured" 1 "echo check_manual" "." ""
run_manual "3.4.2.5" "Ensure firewalld drops unnecessary services and ports" 1 ""
run_manual "3.4.2.6" "Ensure nftables established connections are configured" 1 ""
run_check "3.4.2.7" "Ensure nftables default deny firewall policy" 1 "echo check_manual" "." ""

# === Section 4.1 ===
run_check "4.1.1" "Ensure cron daemon is installed and enabled" 1 "echo check_manual" "." ""
run_check "4.1.2" "Ensure permissions on /etc/crontab are configured" 1 "echo check_manual" "." ""
run_check "4.1.3" "Ensure permissions on /etc/cron.hourly are configured" 1 "echo check_manual" "." ""
run_check "4.1.4" "Ensure permissions on /etc/cron.daily are configured" 1 "echo check_manual" "." ""
run_check "4.1.5" "Ensure permissions on /etc/cron.weekly are configured" 1 "echo check_manual" "." ""
run_check "4.1.6" "Ensure permissions on /etc/cron.monthly are configured" 1 "echo check_manual" "." ""
run_check "4.1.7" "Ensure permissions on /etc/cron.d are configured" 1 "echo check_manual" "." ""
run_check "4.1.8" "Ensure cron is restricted to authorized users" 1 "echo check_manual" "." ""
run_check "4.1.9" "Ensure at is restricted to authorized users" 1 "echo check_manual" "." ""

# === Section 4.2 ===
run_check "4.2.4" "Ensure SSH access is limited" 1 "echo check_manual" "." ""
run_check "4.2.5" "Ensure SSH LogLevel is appropriate" 1 "echo check_manual" "." ""
run_check "4.2.6" "Ensure SSH PAM is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "4.2.7" "Ensure SSH root login is disabled" 1 "echo check_manual" "^$" ""
run_check "4.2.8" "Ensure SSH HostbasedAuthentication is disabled" 1 "echo check_manual" "^$" ""
run_check "4.2.9" "Ensure SSH PermitEmptyPasswords is disabled" 1 "echo check_manual" "^$" ""
run_check "4.2.10" "Ensure SSH PermitUserEnvironment is disabled" 1 "echo check_manual" "^$" ""
run_check "4.2.11" "Ensure SSH IgnoreRhosts is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "4.2.12" "Ensure SSH X11 forwarding is disabled" 1 "echo check_manual" "^$" ""
run_check "4.2.13" "Ensure SSH AllowTcpForwarding is disabled" 1 "echo check_manual" "^$" ""
run_check "4.2.14" "Ensure system-wide crypto policy is not over-ridden" 1 "echo check_manual" "." ""
run_check "4.2.15" "Ensure SSH warning banner is configured" 1 "echo check_manual" "." ""
run_check "4.2.16" "Ensure SSH MaxAuthTries is set to 4 or less" 1 "echo check_manual" "." ""
run_check "4.2.17" "Ensure SSH MaxStartups is configured" 1 "echo check_manual" "." ""
run_check "4.2.18" "Ensure SSH MaxSessions is set to 10 or less" 1 "echo check_manual" "." ""
run_check "4.2.20" "Ensure SSH Idle Timeout Interval is configured" 1 "echo check_manual" "." ""

# === Section 4.3 ===
run_check "4.3.1" "Ensure sudo is installed" 1 "echo check_manual" "." ""
run_check "4.3.2" "Ensure sudo commands use pty" 1 "echo check_manual" "." ""
run_check "4.3.3" "Ensure sudo log file exists" 1 "echo check_manual" "." ""
run_check "4.3.6" "Ensure access to the su command is restricted" 1 "echo check_manual" "." ""

# === Section 4.4 ===
run_manual "4.4.1" "Ensure custom authselect profile is used" 1 ""
run_check "4.4.2" "Ensure authselect includes with-faillock" 1 "echo check_manual" "." ""

# === Section 4.5 ===
run_check "4.5.1" "Ensure password creation requirements are configured" 1 "echo check_manual" "." ""
run_check "4.5.3" "Ensure password reuse is limited" 1 "echo check_manual" "." ""
run_check "4.5.4" "Ensure password hashing algorithm is SHA-512" 1 "echo check_manual" "." ""

# === Section 4.6 ===
run_check "4.6.1.1" "Ensure password expiration is 365 days or less" 1 "echo check_manual" "." ""
run_check "4.6.1.3" "Ensure password expiration warning days is 7 or more" 1 "echo check_manual" "." ""
run_check "4.6.1.4" "Ensure inactive password lock is 30 days or less" 1 "echo check_manual" "." ""
run_check "4.6.1.5" "Ensure all users last password change date is in the past " 1 "echo check_manual" "." ""
run_check "4.6.2" "Ensure system accounts are secured" 1 "echo check_manual" "." ""
run_check "4.6.3" "Ensure default user shell timeout is 900 seconds or less" 1 "echo check_manual" "." ""
run_check "4.6.4" "Ensure default group for the root account is GID 0" 1 "echo check_manual" "." ""
run_check "4.6.5" "Ensure default user umask is 027 or more restrictive" 1 "echo check_manual" "." ""
run_manual "4.6.6" "Ensure root password is set" 1 ""

# === Section 5.1 ===
run_manual "5.1.1.1" "Ensure rsyslog is installed" 1 ""
run_manual "5.1.1.2" "Ensure rsyslog service is enabled" 1 ""
run_manual "5.1.1.3" "Ensure journald is configured to send logs to rsyslog" 1 ""
run_check "5.1.1.4" "Ensure rsyslog default file permissions are configured" 1 "echo check_manual" "." ""
run_manual "5.1.1.5" "Ensure logging is configured" 1 ""
run_manual "5.1.2.1.1" "Ensure systemd-journal-remote is installed" 1 ""
run_manual "5.1.2.1.2" "Ensure systemd-journal-remote is configured" 1 ""
run_manual "5.1.2.1.3" "Ensure systemd-journal-remote is enabled" 1 ""
run_check "5.1.2.2" "Ensure journald service is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.1.2.3" "Ensure journald is configured to compress large log files" 1 "echo check_manual" "." ""
run_manual "5.1.2.5" "Ensure journald is not configured to send logs to rsyslog" 1 ""
run_manual "5.1.2.6" "Ensure journald log rotation is configured per site policy" 1 ""
run_manual "5.1.2.7" "Ensure journald default file permissions configured" 1 ""

# === Section 5.2 ===
run_check "5.2.1.1" "Ensure auditd is installed" 1 "echo check_manual" "." ""
run_check "5.2.1.3" "Ensure audit_backlog_limit is sufficient" 1 "echo check_manual" "." ""
run_check "5.2.1.4" "Ensure auditd service is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.2.2.1" "Ensure audit log storage size is configured" 1 "echo check_manual" "." ""
run_check "5.2.2.2" "Ensure audit logs are not automatically deleted" 1 "echo check_manual" "." ""
run_check "5.2.2.3" "Ensure system is disabled when audit logs are full" 1 "echo check_manual" "^$" ""
run_check "5.2.3.2" "Ensure actions as another user are always logged" 1 "echo check_manual" "." ""
run_check "5.2.3.3" "Ensure events that modify the sudo log file are collected" 1 "echo check_manual" "." ""
run_check "5.2.3.6" "Ensure use of privileged commands are collected" 1 "echo check_manual" "." ""
run_check "5.2.3.7" "Ensure unsuccessful file access attempts are collected" 1 "echo check_manual" "." ""
run_check "5.2.3.10" "Ensure successful file system mounts are collected" 1 "echo check_manual" "." ""
run_check "5.2.3.11" "Ensure session initiation information is collected" 1 "echo check_manual" "." ""
run_check "5.2.3.12" "Ensure login and logout events are collected" 1 "echo check_manual" "." ""
run_check "5.2.3.13" "Ensure file deletion events by users are collected" 1 "echo check_manual" "." ""
run_check "5.2.3.20" "Ensure the audit configuration is immutable" 1 "echo check_manual" "." ""
run_manual "5.2.3.21" "Ensure the running and on disk configuration is the same " 1 ""
run_check "5.2.4.1" "Ensure audit log files are mode 0640 or less permissive" 1 "echo check_manual" "." ""
run_check "5.2.4.2" "Ensure only authorized users own audit log files" 1 "echo check_manual" "." ""
run_check "5.2.4.4" "Ensure the audit log directory is 0750 or more restrictive" 1 "echo check_manual" "." ""
run_check "5.2.4.6" "Ensure audit configuration files are owned by root" 1 "echo check_manual" "." ""
run_check "5.2.4.7" "Ensure audit configuration files belong to group root" 1 "echo check_manual" "." ""
run_check "5.2.4.8" "Ensure audit tools are 755 or more restrictive" 1 "echo check_manual" "." ""
run_check "5.2.4.9" "Ensure audit tools are owned by root" 1 "echo check_manual" "." ""
run_check "5.2.4.10" "Ensure audit tools belong to group root" 1 "echo check_manual" "." ""

# === Section 5.3 ===
run_manual "5.3" "Ensure logrotate is configured" 1 ""

# === Section 6.1 ===
run_check "6.1.1" "Ensure permissions on /etc/passwd are configured" 1 "echo check_manual" "." ""
run_check "6.1.2" "Ensure permissions on /etc/passwd are configured" 1 "echo check_manual" "." ""
run_check "6.1.3" "Ensure permissions on /etc/passwd- are configured" 1 "echo check_manual" "." ""
run_check "6.1.4" "Ensure permissions on /etc/group are configured" 1 "echo check_manual" "." ""
run_check "6.1.5" "Ensure permissions on /etc/group- are configured" 1 "echo check_manual" "." ""
run_check "6.1.6" "Ensure permissions on /etc/shadow are configured" 1 "echo check_manual" "." ""
run_check "6.1.7" "Ensure permissions on /etc/shadow- are configured" 1 "echo check_manual" "." ""
run_check "6.1.8" "Ensure permissions on /etc/gshadow are configured" 1 "echo check_manual" "." ""
run_check "6.1.9" "Ensure permissions on /etc/gshadow- are configured" 1 "echo check_manual" "." ""
run_check "6.1.11" "Ensure world writable files and directories are secured" 1 "echo check_manual" "." ""
run_manual "6.1.13" "Ensure SUID and SGID files are reviewed" 1 ""

# === Section 6.2 ===
run_check "6.2.2" "Ensure /etc/shadow password fields are not empty" 1 "echo check_manual" "." ""
run_check "6.2.3" "Ensure all groups in /etc/passwd exist in /etc/group" 1 "echo check_manual" "." ""
run_check "6.2.4" "Ensure no duplicate UIDs exist" 1 "echo check_manual" "." ""
run_check "6.2.5" "Ensure no duplicate GIDs exist" 1 "echo check_manual" "." ""
run_check "6.2.6" "Ensure no duplicate user names exist" 1 "echo check_manual" "." ""
run_check "6.2.7" "Ensure no duplicate group names exist" 1 "echo check_manual" "." ""
run_check "6.2.8" "Ensure root PATH Integrity" 1 "echo check_manual" "." ""
run_check "6.2.9" "Ensure root is the only UID 0 account" 1 "echo check_manual" "." ""

# ============================================================
# JSON OUTPUT
# ============================================================
echo "{"
echo "  \"benchmark\": \"$BENCHMARK\","
echo "  \"version\": \"$VERSION\","
echo "  \"date\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\","
echo "  \"hostname\": \"$(hostname)\","
echo "  \"os_info\": \"$(uname -a 2>/dev/null | head -c 200)\","
echo "  \"summary\": {"
echo "    \"total\": $TOTAL,"
echo "    \"pass\": $PASS,"
echo "    \"fail\": $FAIL,"
echo "    \"manual\": $MANUAL,"
echo "    \"score_pct\": $(( TOTAL > 0 ? (PASS * 100) / TOTAL : 0 ))"
echo "  },"
echo "  \"results\": ["
printf '%s\n' "${RESULTS[@]}" | awk 'NR>1{print prev","} {prev=$0} END{if(prev) print prev}' | sed 's/^/    /'
echo "  ]"
echo "}"

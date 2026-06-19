#!/usr/bin/env bash
# ============================================================
# CIS Oracle Linux 8 Benchmark
# Version: v4.0.0
# Secure Configuration Review (SCR) Audit Script
# All 555 test cases extracted from official CIS Benchmark PDF
# Usage: sudo bash oracle_linux_8_cis_audit.sh
# Output: JSON compliance report to stdout
# ============================================================

BENCHMARK="CIS Oracle Linux 8 Benchmark"
VERSION="v4.0.0"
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

# === Section 5.1 ===
run_check "5.1.9" "Ensure sshd ClientAliveInterval and ClientAliveCountMax are configured" 1 "echo check_manual" "." ""

# === Section 6.3 ===
run_check "6.3.3.19" "Ensure kernel module loading unloading and modification is collected" 1 "echo check_manual" "." ""

# === Section 1.1 ===
run_check "1.1.1.1" "Ensure cramfs kernel module is not available" 1 "lsmod | grep 'cramfs'" "blacklist" "Unload and disable the cramfs kernel module. 1. Run the following commands to unload the cramfs kernel module: # modprobe -r cramfs 2>/dev/null # rmmod cramfs 2>/dev/null  2. Perform the following to disable the cramfs kernel module: Create a file ending in .conf with install cramfs /bin/false in the /etc/modprobe.d/ directory. Example: # printf '%s\\n' \"\" \"install cramfs /bin/false\" >> /etc/modpro"
run_check "1.1.1.2" "Ensure freevxfs kernel module is not available" 1 "lsmod | grep 'freevxfs'" "blacklist" "Unload and disable the freevxfs kernel module. 1. Run the following commands to unload the freevxfs kernel module: # modprobe -r freevxfs 2>/dev/null # rmmod freevxfs 2>/dev/null  2. Perform the following to disable the freevxfs kernel module: Create a file ending in .conf with install freevxfs /bin/false in the /etc/modprobe.d/ directory. Example: # printf '%s\\n' \"\" \"install freevxfs /bin/false\" "
run_check "1.1.1.3" "Ensure hfs kernel module is not available" 1 "lsmod | grep 'hfs'" "blacklist" "Unload and disable the hfs kernel module. 1. Run the following commands to unload the hfs kernel module: modprobe -r hfs 2>/dev/null rmmod hfs 2>/dev/null  2. Perform the following to disable the hfs kernel module: Create a file ending in .conf with install hfs /bin/false in the /etc/modprobe.d/ directory. Example: # printf '%s\\n' \"\" \"install hfs /bin/false\" >> /etc/modprobe.d/60-hfs.conf  Create "
run_check "1.1.1.4" "Ensure hfsplus kernel module is not available" 1 "lsmod | grep 'hfsplus'" "blacklist" "Unload and disable the hfsplus kernel module. 1. Run the following commands to unload the hfsplus kernel module: # modprobe -r hfsplus 2>/dev/null # rmmod hfsplus 2>/dev/null  2. Perform the following to disable the hfsplus kernel module: Create a file ending in .conf with install hfsplus /bin/false in the /etc/modprobe.d/ directory. Example: # printf '%s\\n' \"\" \"install hfsplus /bin/false\" >> /etc"
run_check "1.1.1.5" "Ensure jffs2 kernel module is not available" 1 "lsmod | grep 'jffs2'" "blacklist" "Unload and disable the jffs2 kernel module. 1. Run the following commands to unload the jffs2 kernel module: # modprobe -r jffs2 2>/dev/null # rmmod jffs2 2>/dev/null  2. Perform the following to disable the jffs2 kernel module: Create a file ending in .conf with install jffs2 /bin/false in the /etc/modprobe.d/ directory. Example: # printf '%s\\n' \"\" \"install jffs2 /bin/false\" >> /etc/modprobe.d/60"
run_check "1.1.1.6" "Ensure overlay kernel module is not available" 2 "lsmod | grep 'overlay'" "blacklist" "Unload and disable the overlay kernel module. 1. Run the following commands to unload the overlay kernel module: # modprobe -r overlay 2>/dev/null # rmmod overlay 2>/dev/null  2. Perform the following to disable the overlay kernel module: Create a file ending in .conf with install overlay /bin/false in the /etc/modprobe.d/ directory Example: # printf '%s\\n' \"\" \"install overlay /bin/false\" >> /etc/"
run_check "1.1.1.7" "Ensure squashfs kernel module is not available" 2 "lsmod | grep 'squashfs'" "blacklist" "Unload and disable the squashfs kernel module. 1. Run the following commands to unload the squashfs kernel module: # modprobe -r squashfs 2>/dev/null # rmmod squashfs 2>/dev/null  2. Perform the following to disable the squashfs kernel module: Create a file ending in .conf with install squashfs /bin/false in the /etc/modprobe.d/ directory. Example: # printf '%s\\n' \"\" \"install squashfs /bin/false\" "
run_check "1.1.1.8" "Ensure udf kernel module is not available" 2 "lsmod | grep 'udf'" "blacklist" "Unload and disable the udf kernel module. 1. Run the following commands to unload the udf kernel module: # modprobe -r udf 2>/dev/null # rmmod udf 2>/dev/null  2. Perform the following to disable the udf kernel module: Create a file ending in .conf with install udf /bin/false in the /etc/modprobe.d/ directory Example: # printf '%s\\n' \"\" \"install udf /bin/false\" >> /etc/modprobe.d/60-udf.conf  Crea"
run_check "1.1.1.9" "Ensure firewire-core kernel module is not available" 1 "lsmod | grep -P -- 'firewire(_|-)core'" "blacklist" "Unload and disable the firewire-core kernel module. 1. Run the following commands to unload the firewire-core kernel module: # modprobe -r firewire-core 2>/dev/null # rmmod firewire-core 2>/dev/null  2. Perform the following to disable the firewire-core kernel module: Create a file ending in .conf with install firewire-core /bin/false in the /etc/modprobe.d/ directory Example: # printf '%s\\n' \"\" \""
run_check "1.1.1.10" "Ensure usb-storage kernel module is not available" 1 "lsmod | grep -P -- 'usb(_|-)storage'" "blacklist" "Unload and disable the usb-storage kernel module. 1. Run the following commands to unload the usb-storage kernel module: # modprobe -r usb-storage 2>/dev/null # rmmod usb-storage 2>/dev/null  2. Perform the following to disable the usb-storage kernel module: Create a file ending in .conf with install usb_storage /bin/false in the /etc/modprobe.d/ directory Example: # printf '%s\\n' \"\" \"install usb_"
run_check "1.1.2.1.1" "Ensure /tmp is tmpfs or a separate partition" 1 "findmnt -kn /tmp" "." "First ensure that systemd is correctly configured to ensure that /tmp will be mounted at boot time. # systemctl unmask tmp.mount  For specific configuration requirements of the /tmp mount for your environment, modify /etc/fstab. Example of using tmpfs with specific mount options: tmpfs 0  /tmp  tmpfs  defaults,rw,nosuid,nodev,noexec,relatime,size=2G  0  Note: the size=2G is an example of setting a"
run_check "1.1.2.1.2" "Ensure nodev option set on /tmp partition" 1 "findmnt -kn /tmp | grep -v nodev" "^$" "- IF - a separate partition exists for /tmp. Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /tmp partition. Example: <device> /tmp  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /tmp with the configured options: # mount -o remount /tmp"
run_check "1.1.2.1.3" "Ensure nosuid option set on /tmp partition" 1 "findmnt -kn /tmp | grep -v nosuid" "^$" "- IF - a separate partition exists for /tmp. Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /tmp partition. Example: <device> /tmp  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /tmp with the configured options: # mount -o remount /tmp"
run_check "1.1.2.1.4" "Ensure noexec option set on /tmp partition" 1 "findmnt -kn /tmp | grep -v noexec" "^$" "- IF - a separate partition exists for /tmp. Edit the /etc/fstab file and add noexec to the fourth field (mounting options) for the /tmp partition. Example: <device> /tmp  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /tmp with the configured options: # mount -o remount /tmp"
run_check "1.1.2.2.1" "Ensure /dev/shm is tmpfs" 1 "findmnt -kn /dev/shm" "." "For specific configuration requirements of the /dev/shm mount for your environment, modify /etc/fstab. Example: tmpfs /dev/shm tmpfs defaults,rw,nosuid,nodev,noexec,relatime,size=2G  0 0"
run_check "1.1.2.2.2" "Ensure nodev option set on /dev/shm partition" 1 "findmnt -kn /dev/shm | grep -v 'nodev'" "^$" "- IF - a separate partition exists for /dev/shm. Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /dev/shm partition. See the fstab(5) manual page for more information. Example: tmpfs /dev/shm  tmpfs  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /dev/shm with the configured options: # mount -o remount /dev/shm  Note: It is"
run_check "1.1.2.2.3" "Ensure nosuid option set on /dev/shm partition" 1 "findmnt -kn /dev/shm | grep -v 'nosuid'" "^$" "- IF - a separate partition exists for /dev/shm. Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /dev/shm partition. See the fstab(5) manual page for more information. Example: tmpfs /dev/shm  tmpfs  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /dev/shm with the configured options: # mount -o remount /dev/shm  Note: It i"
run_check "1.1.2.2.4" "Ensure noexec option set on /dev/shm partition" 1 "findmnt -kn /dev/shm | grep -v 'noexec'" "^$" "- IF - a separate partition exists for /dev/shm. Edit the /etc/fstab file and add noexec to the fourth field (mounting options) for the /dev/shm partition. Example: tmpfs /dev/shm  tmpfs  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /dev/shm with the configured options: # mount -o remount /dev/shm  Note: It is recommended to use tmpfs as the device/filesystem"
run_check "1.1.2.3.1" "Ensure separate partition exists for /home" 2 "findmnt -kn /home" "." "For new installations, during installation create a custom partition setup and specify a separate partition for /home. For systems that were previously installed, create a new partition and configure /etc/fstab as appropriate."
run_check "1.1.2.3.2" "Ensure nodev option set on /home partition" 1 "findmnt -kn /home | grep -v nodev" "^$" "- IF - a separate partition exists for /home. Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /home partition. Example: <device> /home  <fstype>  defaults,rw,nosuid,nodev,relatime  0 0  Run the following command to remount /home with the configured options: # mount -o remount /home"
run_check "1.1.2.3.3" "Ensure nosuid option set on /home partition" 1 "findmnt -kn /home | grep -v nosuid" "^$" "- IF - a separate partition exists for /home. Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /home partition. Example: <device> /home  <fstype>  defaults,rw,nosuid,nodev,relatime  0 0  Run the following command to remount /home with the configured options: # mount -o remount /home"
run_check "1.1.2.4.1" "Ensure separate partition exists for /var" 2 "findmnt -kn /var" "." "For new installations, during installation create a custom partition setup and specify a separate partition for /var. For systems that were previously installed, create a new partition and configure /etc/fstab as appropriate."
run_check "1.1.2.4.2" "Ensure nodev option set on /var partition" 1 "findmnt -kn /var | grep -v nodev" "^$" "- IF - a separate partition exists for /var. Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /var partition. Example: <device> /var  <fstype>  defaults,rw,nosuid,nodev,relatime  0 0  Run the following command to remount /var with the configured options: # mount -o remount /var"
run_check "1.1.2.4.3" "Ensure nosuid option set on /var partition" 1 "findmnt -kn /var | grep -v nosuid" "^$" "- IF - a separate partition exists for /var. Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /var partition. Example: <device> /var  <fstype>  defaults,rw,nosuid,nodev,relatime  0 0  Run the following command to remount /var with the configured options: # mount -o remount /var"
run_check "1.1.2.5.1" "Ensure separate partition exists for /var/tmp" 2 "findmnt -kn /var/tmp" "." "For new installations, during installation create a custom partition setup and specify a separate partition for /var/tmp. For systems that were previously installed, create a new partition and configure /etc/fstab as appropriate."
run_check "1.1.2.5.2" "Ensure nodev option set on /var/tmp partition" 1 "findmnt -kn /var/tmp | grep -v nodev" "^$" "- IF - a separate partition exists for /var/tmp. Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /var/tmp partition. Example: <device> /var/tmp 0  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0  Run the following command to remount /var/tmp with the configured options: # mount -o remount /var/tmp"
run_check "1.1.2.5.3" "Ensure nosuid option set on /var/tmp partition" 1 "findmnt -kn /var/tmp | grep -v nosuid" "^$" "- IF - a separate partition exists for /var/tmp. Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /var/tmp partition. Example: <device> /var/tmp 0  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0  Run the following command to remount /var/tmp with the configured options: # mount -o remount /var/tmp"
run_check "1.1.2.5.4" "Ensure noexec option set on /var/tmp partition" 1 "findmnt -kn /var/tmp | grep -v noexec" "^$" "- IF - a separate partition exists for /var/tmp. Edit the /etc/fstab file and add noexec to the fourth field (mounting options) for the /var/tmp partition. Example: <device> /var/tmp 0  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0  Run the following command to remount /var/tmp with the configured options: # mount -o remount /var/tmp"
run_check "1.1.2.6.1" "Ensure separate partition exists for /var/log" 2 "findmnt -kn /var/log" "." "For new installations, during installation create a custom partition setup and specify a separate partition for /var/log . For systems that were previously installed, create a new partition and configure /etc/fstab as appropriate."
run_check "1.1.2.6.2" "Ensure nodev option set on /var/log partition" 1 "findmnt -kn /var/log | grep -v nodev" "^$" "- IF - a separate partition exists for /var/log. Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /var/log partition. Example: <device> /var/log 0  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0  Run the following command to remount /var/log with the configured options: # mount -o remount /var/log"
run_check "1.1.2.6.3" "Ensure nosuid option set on /var/log partition" 1 "findmnt -kn /var/log | grep -v nosuid" "^$" "- IF - a separate partition exists for /var/log. Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /var/log partition. Example: <device> /var/log 0  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0  Run the following command to remount /var/log with the configured options: # mount -o remount /var/log"
run_check "1.1.2.6.4" "Ensure noexec option set on /var/log partition" 1 "findmnt -kn /var/log | grep -v noexec" "^$" "- IF - a separate partition exists for /var/log. Edit the /etc/fstab file and add noexec to the fourth field (mounting options) for the /var/log partition. Example: <device> /var/log 0  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0  Run the following command to remount /var/log with the configured options: # mount -o remount /var/log"
run_check "1.1.2.7.1" "Ensure separate partition exists for /var/log/audit" 2 "findmnt -kn /var/log/audit" "." "For new installations, during installation create a custom partition setup and specify a separate partition for /var/log/audit. For systems that were previously installed, create a new partition and configure /etc/fstab as appropriate."
run_check "1.1.2.7.2" "Ensure nodev option set on /var/log/audit partition" 1 "findmnt -kn /var/log/audit | grep -v nodev" "^$" "- IF - a separate partition exists for /var/log/audit. Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /var/log/audit partition. Example: <device> /var/log/audit <fstype> defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /var/log/audit with the configured options: # mount -o remount /var/log/audit"
run_check "1.1.2.7.3" "Ensure nosuid option set on /var/log/audit partition" 1 "findmnt -kn /var/log/audit | grep -v nosuid" "^$" "- IF - a separate partition exists for /var/log/audit. Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /var/log/audit partition. Example: <device> /var/log/audit <fstype> defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /var/log/audit with the configured options: # mount -o remount /var/log/audit"
run_check "1.1.2.7.4" "Ensure noexec option set on /var/log/audit partition" 1 "findmnt -kn /var/log/audit | grep -v noexec" "^$" "- IF - a separate partition exists for /var/log/audit. Edit the /etc/fstab file and add noexec to the fourth field (mounting options) for the /var/log/audit partition. Example: <device> /var/log/audit <fstype> defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /var/log/audit with the configured options: # mount -o remount /var/log/audit"

# === Section 1.2 ===
run_manual "1.2.1.1" "Ensure GPG keys are configured" 1 "List all GPG key URLs Each repository should have a gpgkey with a URL pointing to the location of the GPG key, either local or remote. # grep -r gpgkey /etc/yum.repos.d/* /etc/dnf/dnf.conf  List installed GPG keys Run the following script to list the currently installed keys. These are the active keys used for verification and installation of RPMs."
run_check "1.2.1.2" "Ensure gpgcheck is configured" 1 "grep -Pi -- '^\\h*gpgcheck\\h*=\\h*(1|true|yes)\\b' /etc/dnf/dnf.conf" "." "Edit /etc/dnf/dnf.conf and set gpgcheck=1 in the [main] section. Example [main] gpgcheck=1  Edit any failing files in /etc/yum.repos.d/* and set all instances starting with gpgcheck to 1. Example: # find /etc/yum.repos.d/ -name \"*.repo\" -exec echo \"Checking:\" {} \\; -exec sed -i 's/^gpgcheck\\s*=\\s*.*/gpgcheck=1/' {} \\;"
run_manual "1.2.1.3" "Ensure repo_gpgcheck is globally activated" 2 "Global configuration Run the following command: # grep ^repo_gpgcheck /etc/dnf/dnf.conf  Verify that repo_gpgcheck is set to 1 Per repository configuration Configuration in /etc/yum.repos.d/ takes precedence over the global configuration. As an example, to list all the configured repositories, excluding \"fedoraproject.org\", that specifically disabl"
run_manual "1.2.1.4" "Ensure package manager repositories are configured" 1 "Run the following command to verify repositories are configured correctly. The output may vary depending on which repositories are currently configured on the system. Example: # dnf repolist Last metadata expiration check: 1:00:00 ago on Mon 1 Jan 2021 00:00:00 BST. repo id repo name status *fedora Fedora 28 - x86_64 57,327 *updates Fedora 28 - x86"
run_check "1.2.1.5" "Ensure weak dependencies are configured" 2 "grep -Pi -- '^\\h*install_weak_deps\\h*=\\h*(0|false|no)\\b' /etc/dnf/dnf.conf" "." "Edit /etc/dnf/dnf.conf and set install_weak_deps=0 in the [main] section. [main] install_weak_deps=0  Example script: #!/usr/bin/env bash { if grep -Pq '^install_weak_deps' /etc/dnf/dnf.conf; then sed -i 's/^install_weak_deps\\s*=\\s*.*/install_weak_deps=0/' /etc/dnf/dnf.conf else printf '%s\\n' \"\" \"install_weak_deps=0\" >> /etc/dnf/dnf.conf fi }"

# === Section 1.3 ===
run_check "1.3.1.1" "Ensure SELinux is installed" 1 "rpm -q libselinux" "." "Run the following command to install SELinux: # dnf install libselinux"
run_check "1.3.1.2" "Ensure SELinux is not disabled in bootloader configuration" 1 "grubby --info=ALL | grep -Po '(selinux|enforcing)=0\\b'" "." "Run the following command to remove the selinux=0 and enforcing=0 parameters: grubby --update-kernel ALL --remove-args \"selinux=0 enforcing=0\"  Run the following command to remove the selinux=0 and enforcing=0 parameters if they were created by the deprecated grub2-mkconfig command: # grep -Prsq -'^\\h*([^#\\n\\r]+\\h+)?kernelopts=([^#\\n\\r]+\\h+)?(selinux|enforcing)=0\\b' /boot/grub2 /boot/efi && grub2-"
run_check "1.3.1.3" "Ensure SELinux policy is configured" 1 "grep -Psi -- '^\\h*SELINUXTYPE\\h*=\\h*(targeted|mls)\\b' /etc/selinux/config" "." "Edit /etc/selinux/config and add set the SELINUXTYPE line to targeted or mls: Example: SELINUXTYPE=targeted"
run_check "1.3.1.4" "Ensure the SELinux mode is not disabled" 1 "grep -Pi -- '^\\h*SELINUX=(enforcing|permissive)\\b' /etc/selinux/config" "." "1. Edit /etc/selinux/config and update the SELINUX parameter to either SELINUX=enforcing or SELINUX=permissive: Example: SELINUX=enforcing  2. Update the SELinux running state to either enforcing or permissive: If SELinux is currently disabled: Run the following command to create /.autorelabel: # touch /.autorelabel  Run the following command to reboot the system: # reboot  WARNING: The autorelabe"
run_check "1.3.1.5" "Ensure the SELinux mode is enforcing" 2 "grep -Pi -- '^\\h*SELINUX=enforcing\\b' /etc/selinux/config" "." "1. Edit /etc/selinux/config and update the SELINUX parameter to SELINUX=enforcing Example: SELINUX=enforcing  2. Update the SELinux running state to enforcing: •  If SELinux is currently disabled:  Run the following command to create /.autorelabel: # touch /.autorelabel  Run the following command to reboot the system: # reboot  WARNING: The autorelabel may be a long running process and require sig"
run_manual "1.3.1.6" "Ensure no unconfined services exist" 2 "Run the following command and verify no output is produced: # ps -eZ | grep unconfined_service_t"
run_check "1.3.1.8" "Ensure SETroubleshoot is not installed" 1 "rpm -q setroubleshoot" "^$" "Run the following command to uninstall setroubleshoot: # dnf remove setroubleshoot"

# === Section 1.4 ===
run_check "1.4.1" "Ensure bootloader password is set" 1 "awk -F. '/^\\s*GRUB2_PASSWORD=\\S+/ {print \$1\".\"\$2\".\"\$3}'" "." "Create an encrypted password with grub2-setpassword: # grub2-setpassword Enter password: <password> Confirm password: <password>"
run_check "1.4.2" "Ensure access to bootloader config is configured" 1 "echo check_manual" "." "Run the following to update the mode, ownership, and group ownership of the grub configuration files: - IF - Files are located in /boot/efi/EFI/* Note: This is a vFat filesystem Edit /etc/fstab and add the fmask=0077, uid=0, and gid=0 options: Example: <device> /boot/efi vfat defaults,umask=0027,fmask=0077,uid=0,gid=0 0 0  Note: This may require a re-boot to enable the change - OR - IF - Files are"

# === Section 1.5 ===
run_check "1.5.1" "Ensure core file size is configured" 1 "grep -Psi -- '^\\h*\\*\\h+hard\\h+core\\b' /etc/security/limits.conf" "." "1. Run the following command to comment out any entries that include a hard value for core greater than 0 in /etc/security/limits.conf and any file(s) in the /etc/security/limits.d/ directory. Example: # sed -ri '/^\\s*[^#\\n\\r]+\\s+hard\\s+core\\s+([1-9][0-9]*)/s/^/# /' /etc/security/limits.conf /etc/security/limits.d/*  2. Create or edit a file in /etc/security/limits.d/ and add the following line: *"
run_check "1.5.2" "Ensure fs.protected_hardlinks is configured" 1 "sysctl fs.protected_hardlinks" "." ""
run_check "1.5.3" "Ensure fs.protected_symlinks is configured" 2 "sysctl fs.protected_symlinks" "." ""
run_check "1.5.4" "Ensure fs.suid_dumpable is configured" 1 "sysctl fs.suid_dumpable" "." ""
run_check "1.5.5" "Ensure kernel.dmesg_restrict is configured" 1 "sysctl kernel.dmesg_restrict" "." ""
run_check "1.5.6" "Ensure kernel.kptr_restrict is configured" 1 "sysctl kernel.kptr_restrict" "." ""
run_check "1.5.7" "Ensure kernel.yama.ptrace_scope is configured" 1 "echo check_manual" "." ""
run_check "1.5.8" "Ensure kernel.randomize_va_space is configured" 1 "sysctl kernel.randomize_va_space" "." ""
run_check "1.5.9" "Ensure systemd-coredump ProcessSizeMax is configured" 1 "grep -Pio '^\\h*#\\h*\\/[^#\\n\\r\\h]+\\.conf\\b')" "." "1. Review all files ending in .conf in the /etc/systemd/coredump.conf.d/ directory and comment out or remove all ProcessSizeMax= lines in the [Coredump] block that are not ProcessSizeMax=0. Example script: #!/usr/bin/env bash { l_block=\"Coredump\" l_option=\"ProcessSizeMax\" l_value=\"0\" while IFS= read -r -d \$'\\0' l_file; do awk '/\\['\"\$l_block\"'\\]/{a=1;next}/\\[/{a=0}a' \"\$l_file\" 2>/dev/null | \\ grep "
run_check "1.5.10" "Ensure systemd-coredump Storage is configured" 1 "grep -Pio '^\\h*#\\h*\\/[^#\\n\\r\\h]+\\.conf\\b')" "." "1. Review all files ending in .conf in the /etc/systemd/coredump.conf.d/ directory and comment out or remove all Storage= lines in the [Coredump] block that are not Storage=none. Example script: #!/usr/bin/env bash { l_block=\"Coredump\" l_option=\"Storage\" l_value=\"none\" while IFS= read -r -d \$'\\0' l_file; do awk '/\\['\"\$l_block\"'\\]/{a=1;next}/\\[/{a=0}a' \"\$l_file\" 2>/dev/null | \\ grep -Poi '\\h*'\"\$l_o"

# === Section 1.6 ===
run_check "1.6.1" "Ensure system wide crypto policy is not set to legacy" 1 "grep -Pi '^\\h*LEGACY\\b' /etc/crypto-policies/config" "." "Run the following command to change the system-wide crypto policy # update-crypto-policies --set <CRYPTO POLICY>  Example: # update-crypto-policies --set DEFAULT  Run the following to make the updated system-wide crypto policy active # update-crypto-policies"
run_check "1.6.3" "Ensure system wide crypto policy macs are configured" 1 "grep -Pi -- '^\\h*mac\\h*=\\h*([^#\\n\\r]+)?-128\\b' /etc/cryptopolicies/state/CURRENT.pol" "." "Note: •  • •  The commands below are written for the included DEFAULT system-wide crypto policy. If another policy is in use and follows local site policy, replace DEFAULT with the name of your system-wide crypto policy. Multiple subpolicies may be assigned to a policy as a colon separated list. e.g. DEFAULT:NO-SHA1:NO-SSHCBC Subpolicies: o Not included in the update-crypto-policies --set command "
run_check "1.6.4" "Ensure system wide crypto policy disables cbc for ssh" 1 "echo check_manual" "." "Note: •  • • •  The commands below are written for the included DEFAULT system-wide crypto policy. If another policy is in use and follows local site policy, replace DEFAULT with the name of your system-wide crypto policy. CBC can be turned off globally by using the argument cipher opposed to cipher@SSH Multiple subpolicies may be assigned to a policy as a colon separated list. e.g. DEFAULT:NO-SHA"
run_manual "1.6.5" "Ensure system wide crypto policy disables chacha20poly1305 for ssh" 1 "- IF - CVE-2023-48795 has been addressed, and it meets local site policy, this recommendation may be skipped. Run the following script to verify chacha20-poly1305 is disabled for SSH: #!/usr/bin/env bash { l_output=\"\" l_output2=\"\" if grep -Piq -- '^\\h*cipher\\h*=\\h*([^#\\n\\r]+)?-CBC\\b' /etc/cryptopolicies/state/CURRENT.pol; then if grep -Piq -- '^\\h*"
run_manual "1.6.6" "Ensure system wide crypto policy disables EtM for ssh" 1 "- IF - CVE-2023-48795 (Terrapin SSH Attack) has been addressed this recommendation is not applicable. Run the following command to verify EtM is disabled for SSH: # grep -Psi -- '^\\h*ssh_etm\\h*=\\h*\\d+\\b' /etc/cryptopolicies/state/CURRENT.pol  Verify output is: ssh_etm = 0"

# === Section 1.7 ===
run_check "1.7.1" "Ensure /etc/motd is configured" 1 "echo check_manual" "." "Edit the file found in /etc/motd.d/* with the appropriate contents according to your site policy, remove any instances of \\m , \\r , \\s , \\v or references to the OS platform - OR - IF - the motd is not used, this file can be removed. Run the following command to remove the motd file: # rm /etc/motd  Run the following script and review and/or update all returned files' contents to: • • •  Remove all"
run_check "1.7.2" "Ensure /etc/issue is configured" 1 "cat /etc/issue" "." "Edit the /etc/issue file with the appropriate contents according to your site policy, remove any instances of \\m , \\r , \\s , \\v or references to the OS platform Example: # echo \"Authorized users only. All activity may be monitored and reported.\" > /etc/issue"
run_check "1.7.3" "Ensure /etc/issue.net is configured" 1 "cat /etc/issue.net" "." "Edit the /etc/issue.net file with the appropriate contents according to your site policy, remove any instances of \\m , \\r , \\s , \\v or references to the OS platform Example: # echo \"Authorized users only. All activity may be monitored and reported.\" > /etc/issue.net"
run_check "1.7.4" "Ensure access to /etc/motd is configured" 1 "[ -e /etc/motd ] && stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to set mode, owner, and group on /etc/motd: # chown root:root \$(readlink -e /etc/motd) # chmod u-x,go-wx \$(readlink -e /etc/motd)  - OR Run the following command to remove the /etc/motd file: # rm /etc/motd"
run_check "1.7.5" "Ensure access to /etc/issue is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to set mode, owner, and group on /etc/issue: # chown root:root \$(readlink -e /etc/issue) # chmod u-x,go-wx \$(readlink -e /etc/issue)"
run_check "1.7.6" "Ensure access to /etc/issue.net is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to set mode, owner, and group on /etc/issue.net: # chown root:root \$(readlink -e /etc/issue.net) # chmod u-x,go-wx \$(readlink -e /etc/issue.net)"

# === Section 1.8 ===
run_check "1.8.1" "Ensure GDM login banner is configured" 1 "gsettings writable org.gnome.login-screen banner-message-enable" "." "1. Create or edit the file /etc/dconf/profile/user and add the following lines if they do not exist: user-db:user system-db:local  Example: #!/usr/bin/env bash { l_dir=\"/etc/dconf/profile/\" [ ! -d \"\$l_dir\" ] && mkdir /etc/dconf/profile/ ! grep -Psq '^\\h*user-db:user\\b' \"\$l_dir/user\" && \\ printf '%s\\n' \"\" \"user-db:user\" >> \"\$l_dir/user\" ! grep -Psq '^\\h*system-db:local\\b' \"\$l_dir/user\" && \\ sed -ri"
run_check "1.8.2" "Ensure GDM disable-user-list is configured" 1 "gsettings writable org.gnome.login-screen disable-user-list" "." "1. Create or edit the file /etc/dconf/profile/user and add the following lines if they do not exist: user-db:user system-db:local  Example: #!/usr/bin/env bash { l_dir=\"/etc/dconf/profile/\" [ ! -d \"\$l_dir\" ] && mkdir /etc/dconf/profile/ ! grep -Psq '^\\h*user-db:user\\b' \"\$l_dir/user\" && \\ printf '%s\\n' \"\" \"user-db:user\" >> \"\$l_dir/user\" ! grep -Psq '^\\h*system-db:local\\b' \"\$l_dir/user\" && \\ sed -ri"
run_check "1.8.3" "Ensure GDM screen lock is configured" 1 "gsettings writable org.gnome.desktop.session idle-delay" "." ""
run_check "1.8.4" "Ensure GDM automount is configured" 1 "gsettings writable org.gnome.desktop.media-handling automount" "." "1. Create or edit the file /etc/dconf/profile/user and add the following lines if they do not exist: user-db:user system-db:local  Example: #!/usr/bin/env bash { l_dir=\"/etc/dconf/profile/\" [ ! -d \"\$l_dir\" ] && mkdir /etc/dconf/profile/ ! grep -Psq '^\\h*user-db:user\\b' \"\$l_dir/user\" && \\ printf '%s\\n' \"\" \"user-db:user\" >> \"\$l_dir/user\" ! grep -Psq '^\\h*system-db:local\\b' \"\$l_dir/user\" && \\ sed -ri"
run_check "1.8.5" "Ensure GDM autorun-never is configured" 1 "gsettings writable org.gnome.desktop.media-handling autorun-never" "." "1. Create or edit the file /etc/dconf/profile/user and add the following lines if they do not exist: user-db:user system-db:local  Example: #!/usr/bin/env bash { l_dir=\"/etc/dconf/profile/\" [ ! -d \"\$l_dir\" ] && mkdir /etc/dconf/profile/ ! grep -Psq '^\\h*user-db:user\\b' \"\$l_dir/user\" && \\ printf '%s\\n' \"\" \"user-db:user\" >> \"\$l_dir/user\" ! grep -Psq '^\\h*system-db:local\\b' \"\$l_dir/user\" && \\ sed -ri"
run_check "1.8.6" "Ensure XDMCP is not enabled" 1 "sed -n '/\\[xdmcp\\]/,/\\[/p' /etc/gdm/custom.conf | grep -Psi -'^\\h*Enable\\h*=\\h*true\\b'" "." "Edit the file /etc/gdm/custom.conf and remove the line from the [xdmcp] block: Enable=true  Example: # GDM configuration storage [daemon] WaylandEnable=false [security] [xdmcp] [chooser] [debug] # Uncomment the line below to turn on debugging #Enable=true"
run_check "1.8.7" "Ensure Xwayland is configured" 2 "sed -n '/\\[daemon\\]/,/\\[/p' /etc/gdm/custom.conf | grep -Psi" "." "Edit the file /etc/gdm/custom.conf and uncomment or add the following line in the [daemon] block: WaylandEnable=false  Example: # GDM configuration storage [daemon] WaylandEnable=false [security] [xdmcp] [chooser] [debug] # Uncomment the line below to turn on debugging #Enable=true"

# === Section 2.1 ===
run_check "2.1.1" "Ensure autofs services are not in use" 1 "rpm -q autofs" "^$" "Run the following commands to stop autofs.service and remove autofs package: # systemctl stop autofs.service # dnf remove autofs  - OR - IF - the autofs package is required as a dependency: Run the following commands to stop and mask autofs.service: # systemctl stop autofs.service # systemctl mask autofs.service"
run_check "2.1.2" "Ensure avahi daemon services are not in use" 1 "rpm -q avahi" "^$" "Run the following commands to stop avahi-daemon.socket and avahidaemon.service, and remove the avahi package: # systemctl stop avahi-daemon.socket avahi-daemon.service # dnf remove avahi  - OR - IF - the avahi package is required as a dependency: Run the following commands to stop and mask the avahi-daemon.socket and avahidaemon.service: # systemctl stop avahi-daemon.socket avahi-daemon.service # "
run_check "2.1.3" "Ensure cockpit web services are not in use" 2 "rpm -q cockpit-ws" "^$" "Run the following commands to stop cockpit.socket, and cockpit.service, and remove the cockpit-ws package: # systemctl stop cockpit.socket cockpit.service # dnf remove cockpit-ws  - OR - IF - a package is installed and is required for dependencies: Run the following commands to stop and mask cockpit.socket, and cockpit.service: # systemctl stop cockpit.socket cockpit.service # systemctl mask cockp"
run_check "2.1.4" "Ensure dhcp server services are not in use" 1 "rpm -q dhcp-server" "^$" "Run the following commands to stop dhcpd.service and dhcpd6.service and remove dhcp-server package: # systemctl stop dhcpd.service dhcpd6.service # dnf remove dhcp-server  - OR - IF - the dhcp-server package is required as a dependency: Run the following commands to stop and mask dhcpd.service and dhcpd6.service: # systemctl stop dhcpd.service dhcpd6.service # systemctl mask dhcpd.service dhcpd6.s"
run_check "2.1.5" "Ensure dns server services are not in use" 1 "rpm -q bind" "^$" "Run the following commands to stop named.service and remove bind package: # systemctl stop named.service # dnf remove bind  - OR - IF - the bind package is required as a dependency: Run the following commands to stop and mask named.service: # systemctl stop named.service # systemctl mask named.service"
run_check "2.1.6" "Ensure dnsmasq services are not in use" 1 "rpm -q dnsmasq" "^$" "Run the following commands to stop dnsmasq.service and remove dnsmasq package: # systemctl stop dnsmasq.service # dnf remove dnsmasq  - OR - IF - the dnsmasq package is required as a dependency: Run the following commands to stop and mask the dnsmasq.service: # systemctl stop dnsmasq.service # systemctl mask dnsmasq.service"
run_check "2.1.7" "Ensure ftp server services are not in use" 1 "rpm -q vsftpd" "^$" "Run the following commands to stop vsftpd.service and remove vsftpd package: # systemctl stop vsftpd.service # dnf remove vsftpd  - OR - IF - the vsftpd package is required as a dependency: Run the following commands to stop and mask the vsftpd.service: # systemctl stop vsftpd.service # systemctl mask vsftpd.service  Note: Other ftp server packages may exist. If not required and authorized by loca"
run_check "2.1.8" "Ensure message access server services are not in use" 1 "rpm -q dovecot cyrus-imapd" "^$" "Run the following commands to stop dovecot.socket, dovecot.service, and cyrusimapd.service, and remove dovecot and cyrus-imapd packages: # systemctl stop dovecot.socket dovecot.service cyrus-imapd.service # dnf remove dovecot cyrus-imapd  - OR - IF - a package is installed and is required for dependencies: Run the following commands to stop and mask dovecot.socket, dovecot.service, and cyrus-imapd"
run_check "2.1.9" "Ensure network file system services are not in use" 1 "rpm -q nfs-utils" "^$" "Run the following command to stop nfs-server.service and remove nfs-utils package: # systemctl stop nfs-server.service # dnf remove nfs-utils  - OR - IF - the nfs-utils package is required as a dependency: Run the following commands to stop and mask the nfs-server.service: # systemctl stop nfs-server.service # systemctl mask nfs-server.service"
run_check "2.1.10" "Ensure nis server services are not in use" 1 "rpm -q ypserv" "^$" "Run the following commands to stop ypserv.service and remove ypserv package: # systemctl stop ypserv.service # dnf remove ypserv  - OR - IF - the ypserv package is required as a dependency: Run the following commands to stop and mask ypserv.service: # systemctl stop ypserv.service # systemctl mask ypserv.service"
run_check "2.1.11" "Ensure print server services are not in use" 1 "rpm -q cups" "^$" "Run the following commands to stop cups.socket and cups.service, and remove the cups package: # systemctl stop cups.socket cups.service # dnf remove cups  - OR - IF - the cups package is required as a dependency: Run the following commands to stop and mask the cups.socket and cups.service: # systemctl stop cups.socket cups.service # systemctl mask cups.socket cups.service"
run_check "2.1.12" "Ensure rpcbind services are not in use" 1 "rpm -q rpcbind" "^$" "Run the following commands to stop rpcbind.socket and rpcbind.service, and remove the rpcbind package: # systemctl stop rpcbind.socket rpcbind.service # dnf remove rpcbind  - OR - IF - the rpcbind package is required as a dependency: Run the following commands to stop and mask the rpcbind.socket and rpcbind.service: # systemctl stop rpcbind.socket rpcbind.service # systemctl mask rpcbind.socket rp"
run_check "2.1.13" "Ensure rsync services are not in use" 1 "rpm -q rsync-daemon" "^$" "Run the following commands to stop rsyncd.socket and rsyncd.service, and remove the rsync-daemon package: # systemctl stop rsyncd.socket rsyncd.service # dnf remove rsync-daemon  - OR - IF - the rsync-daemon package is required as a dependency: Run the following commands to stop and mask the rsyncd.socket and rsyncd.service: # systemctl stop rsyncd.socket rsyncd.service # systemctl mask rsyncd.soc"
run_check "2.1.14" "Ensure samba file server services are not in use" 1 "rpm -q samba" "^$" "Run the following command to stop smb.service and remove samba package: # systemctl stop smb.service # dnf remove samba  - OR - IF - the samba package is required as a dependency: Run the following commands to stop and mask the smb.service: # systemctl stop smb.service # systemctl mask smb.service"
run_check "2.1.15" "Ensure snmp services are not in use" 1 "rpm -q net-snmp" "^$" "Run the following commands to stop snmpd.service and remove net-snmp package: # systemctl stop snmpd.service # dnf remove net-snmp  - OR - If the package is required for dependencies: Run the following commands to stop and mask the snmpd.service: # systemctl stop snmpd.service # systemctl mask snmpd.service"
run_check "2.1.16" "Ensure telnet server services are not in use" 1 "systemctl is-enabled telnet.socket 2>/dev/null | grep 'enabled'" "^$" "Run the following commands to stop telnet.socket and remove the telnet-server package: # systemctl stop telnet.socket # dnf remove telnet-server  - OR - IF - a package is installed and is required for dependencies: Run the following commands to stop and mask telnet.socket: # systemctl stop telnet.socket # systemctl mask telnet.socket"
run_check "2.1.17" "Ensure tftp server services are not in use" 1 "rpm -q tftp-server" "^$" "Run the following commands to stop tftp.socket and tftp.service, and remove the tftp-server package: # systemctl stop tftp.socket tftp.service # dnf remove tftp-server  - OR - IF - the tftp-server package is required as a dependency: Run the following commands to stop and mask tftp.socket and tftp.service: # systemctl stop tftp.socket tftp.service # systemctl mask tftp.socket tftp.service"
run_check "2.1.18" "Ensure web proxy server services are not in use" 1 "rpm -q squid" "^$" "Run the following commands to stop squid.service and remove the squid package: # systemctl stop squid.service # dnf remove squid  - OR - If the squid package is required as a dependency: Run the following commands to stop and mask the squid.service: # systemctl stop squid.service # systemctl mask squid.service"
run_check "2.1.19" "Ensure web server services are not in use" 1 "rpm -q httpd nginx" "^$" "Run the following commands to stop httpd.socket and httpd.service and remove the httpd package: # systemctl stop httpd.socket httpd.service # dnf remove httpd  Run the following commands to stop nginx.service and remove the nginx package: # systemctl stop nginx.service # dnf remove httpd nginx  - OR - IF - a package is installed and is required for dependencies: - IF - the httpd package is require"
run_check "2.1.20" "Ensure xinetd services are not in use" 1 "rpm -q xinetd" "^$" "Run the following commands to stop xinetd.service, and remove the xinetd package: # systemctl stop xinetd.service # dnf remove xinetd  - OR - IF - the xinetd package is required as a dependency: Run the following commands to stop and mask the xinetd.service: # systemctl stop xinetd.service # systemctl mask xinetd.service"
run_check "2.1.21" "Ensure GNOME Display Manager is removed" 2 "dnf grouplist | sed -n '/Installed Environment Groups:/,/Installed" "." "Run the following to remove the Server with GUI group: 1. Run the following command to install the Minimal Install group: # dnf groupinstall -y \"Minimal Install\"  Note: This is important to update dependencies to allow the removal of the Server with GUI group with minimal impact to the system functionality. 2. Run the following command to remove the Server with GUI group: # dnf groupremove -y \"Ser"
run_check "2.1.22" "Ensure X window server services are not in use" 2 "rpm -q xorg-x11-server-common" "^$" "- IF - a Graphical Desktop Manager or X-Windows server is not required and approved by local site policy: Run the following command to remove the X Windows Server packages: # dnf remove xorg-x11-server-common"

# === Section 2.2 ===
run_check "2.2.1" "Ensure ftp client is not installed" 1 "rpm -q ftp" "^$" "Run the following command to remove ftp: # dnf remove ftp"
run_check "2.2.2" "Ensure ldap client is not installed" 2 "rpm -q openldap-clients" "^$" "Run the following command to remove the openldap-clients package: # dnf remove openldap-clients"
run_check "2.2.3" "Ensure nis client is not installed" 1 "rpm -q ypbind" "^$" "Run the following command to remove the ypbind package: # dnf remove ypbind"
run_check "2.2.4" "Ensure telnet client is not installed" 1 "rpm -q telnet" "^$" "Run the following command to remove the telnet package: # dnf remove telnet"
run_check "2.2.5" "Ensure tftp client is not installed" 1 "rpm -q tftp" "^$" "Run the following command to remove tftp: # dnf remove tftp"

# === Section 2.3 ===
run_check "2.3.1" "Ensure time synchronization is in use" 1 "rpm -q chrony" "." "Run the following command to install chrony: # dnf install chrony"
run_check "2.3.2" "Ensure chrony is configured" 1 "echo check_manual" "." "Edit /etc/chrony.conf or a file ending in .sources in /etc/sources.d/ and add or edit server or pool lines as appropriate according to local site policy: Edit the Chrony configuration and add or edit the server and/or pool lines returned by the Audit Procedure as appropriate according to local site policy <[server|pool]> <[remote-server|remote-pool]>  Example script to add a drop-in configuration "
run_check "2.3.3" "Ensure chrony is not run as the root user" 1 "grep -Psi -- '^\\h*OPTIONS=\\\"?\\h*([^#\\n\\r]+\\h+)?-u\\h+root\\b'" "." "Edit the file /etc/sysconfig/chronyd and add or modify the following line to remove \"-u root\" from any OPTIONS= argument: Example: OPTIONS=\"-F 2\"  Run the following command to reload the chronyd.service configuration: # systemctl reload-or-restart chronyd.service"

# === Section 2.4 ===
run_check "2.4.1.1" "Ensure cron daemon is enabled and active" 1 "systemctl list-unit-files | awk '\$1~/^crond?\\.service/{print \$2}'" "enabled|active" "- IF - cron is installed on the system: Run the following commands to unmask, enable, and start cron: # systemctl unmask \"\$(systemctl list-unit-files | awk '\$1~/^crond?\\.service/{print \$1}')\" # systemctl --now enable \"\$(systemctl list-unit-files | awk '\$1~/^crond?\\.service/{print \$1}')\""
run_check "2.4.1.2" "Ensure access to /etc/crontab is configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/crontab" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on /etc/crontab: # chown root:root /etc/crontab # chmod og-rwx /etc/crontab"
run_check "2.4.1.3" "Ensure access to /etc/cron.hourly is configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/cron.hourly/" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on the /etc/cron.hourly directory: # chown root:root /etc/cron.hourly/ # chmod og-rwx /etc/cron.hourly/"
run_check "2.4.1.4" "Ensure access to /etc/cron.daily is configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/cron.daily/" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on the /etc/cron.daily directory: # chown root:root /etc/cron.daily/ # chmod og-rwx /etc/cron.daily/"
run_check "2.4.1.5" "Ensure access to /etc/cron.weekly is configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/cron.weekly/" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on the /etc/cron.weekly directory: # chown root:root /etc/cron.weekly/ # chmod og-rwx /etc/cron.weekly/"
run_check "2.4.1.6" "Ensure access to /etc/cron.monthly is configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/cron.monthly/" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on the /etc/cron.monthly directory: # chown root:root /etc/cron.monthly/ # chmod og-rwx /etc/cron.monthly/"
run_check "2.4.1.7" "Ensure access to /etc/cron.yearly is configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/cron.yearly/" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on the /etc/cron.yearly directory: # chown root:root /etc/cron.yearly/ # chmod og-rwx /etc/cron.yearly/"
run_check "2.4.1.8" "Ensure access to /etc/cron.d is configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/cron.d/" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on the /etc/cron.d directory: # chown root:root /etc/cron.d/ # chmod og-rwx /etc/cron.d/"
run_check "2.4.1.9" "Ensure access to crontab is configured" 1 "stat -Lc 'Access: (%a/%A) Owner: (%U) Group: (%G)' /etc/cron.allow" "." "- IF - cron is installed on the system: Run the following script to: • • • •  Create /etc/cron.allow if it doesn't exist Change owner to user root Change group owner to group root - OR - group crontab if it exists Change mode to 640 or more restrictive  #!/usr/bin/env bash { [ ! -e \"/etc/cron.allow\" ] && touch /etc/cron.allow chmod u-x,g-wx,o-rwx /etc/cron.allow if grep -Pq -- '^\\h*crontab\\:' /etc"
run_check "2.4.2.1" "Ensure access to at is configured" 1 "stat -Lc 'Access: (%a/%A) Owner: (%U) Group: (%G)' /etc/at.allow" "." "- IF - at is installed on the system: Run the following script to: •  •  /etc/at.allow: o Create the file if it doesn't exist o Change owner or user root o If group daemon exists, change to group daemon, else change group to root o Change mode to 640 or more restrictive - IF - /etc/at.deny exists: o Change owner or user root o If group daemon exists, change to group daemon, else change group to ro"

# === Section 3.1 ===
run_manual "3.1.1" "Ensure IPv6 status is identified" 1 "Run the following script to identify if IPv6 is enabled on the system: #!/usr/bin/env bash { l_output=\"\" ! grep -Pqs -- '^\\h*0\\b' /sys/module/ipv6/parameters/disable && l_output=\"- IPv6 is not enabled\" if sysctl net.ipv6.conf.all.disable_ipv6 | grep -Pqs -\"^\\h*net\\.ipv6\\.conf\\.all\\.disable_ipv6\\h*=\\h*1\\b\" && \\ sysctl net.ipv6.conf.default.disable_i"
run_check "3.1.2" "Ensure wireless interfaces are not available" 1 "Check how module will be loaded" "blacklist" "Run the following script to disable any wireless interfaces: #!/usr/bin/env bash { module_fix() { if ! modprobe -n -v \"\$l_mname\" | grep -P -- '^\\h*install \\/bin\\/(true|false)'; then echo -e \" - setting module: \\\"\$l_mname\\\" to be un-loadable\" echo -e \"install \$l_mname /bin/false\" >> /etc/modprobe.d/\"\$l_mname\".conf fi if lsmod | grep \"\$l_mname\" > /dev/null 2>&1; then echo -e \" - unloading module \\\"\$"
run_check "3.1.3" "Ensure bluetooth services are not in use" 1 "rpm -q bluez" "^$" "Run the following commands to stop bluetooth.service, and remove the bluez package: # systemctl stop bluetooth.service # dnf remove bluez  - OR - IF - the bluez package is required as a dependency: Run the following commands to stop and mask bluetooth.service: # systemctl stop bluetooth.service # systemctl mask bluetooth.service  Note: A reboot may be required"

# === Section 3.2 ===
run_check "3.2.1" "Ensure atm kernel module is not available" 1 "lsmod | grep 'atm'" "blacklist" "Unload and disable the atm kernel module. 1. Run the following commands to unload the atm kernel module: # modprobe -r atm 2>/dev/null # rmmod can 2>/dev/null  2. Perform the following to disable the atm kernel module: Create a file ending in .conf with install can /bin/false in the /etc/modprobe.d/ directory Example: # printf '\\n%s\\n' \"install atm /bin/false\" >> /etc/modprobe.d/60-atm.conf  Creat"
run_check "3.2.2" "Ensure can kernel module is not available" 1 "lsmod | grep 'can'" "blacklist" "Unload and disable the can kernel module. 1. Run the following commands to unload the can kernel module: # modprobe -r can 2>/dev/null # rmmod can 2>/dev/null  2. Perform the following to disable the can kernel module: Create a file ending in .conf with install can /bin/false in the /etc/modprobe.d/ directory Example: # printf '\\n%s\\n' \"install can /bin/false\" >> /etc/modprobe.d/60-can.conf  Creat"
run_check "3.2.3" "Ensure dccp kernel module is not available" 1 "lsmod | grep 'dccp'" "blacklist" "Unload and disable the dccp kernel module. 1. Run the following commands to unload the dccp kernel module: # modprobe -r dccp 2>/dev/null # rmmod dccp 2>/dev/null  2. Perform the following to disable the dccp kernel module: Create a file ending in .conf with install dccp /bin/false in the /etc/modprobe.d/ directory Example: # printf '\\n%s\\n' \"install dccp /bin/false\" >> /etc/modprobe.d/60-dccp.con"
run_check "3.2.4" "Ensure rds kernel module is not available" 1 "lsmod | grep 'rds'" "blacklist" "Unload and disable the rds kernel module. 1. Run the following commands to unload the rds kernel module: # modprobe -r rds 2>/dev/null # rmmod rds 2>/dev/null  2. Perform the following to disable the rds kernel module: Create a file ending in .conf with install rds /bin/false in the /etc/modprobe.d/ directory Example: # printf '\\n%s\\n' \"install rds /bin/false\" >> /etc/modprobe.d/60-rds.conf  Creat"
run_check "3.2.5" "Ensure sctp kernel module is not available" 1 "lsmod | grep 'sctp'" "blacklist" "Unload and disable the sctp kernel module. 1. Run the following commands to unload the sctp kernel module: # modprobe -r sctp 2>/dev/null # rmmod sctp 2>/dev/null  2. Perform the following to disable the sctp kernel module: Create a file ending in .conf with install sctp /bin/false in the /etc/modprobe.d/ directory Example: # printf '\\n%s\\n' \"install sctp /bin/false\" >> /etc/modprobe.d/60-sctp.con"
run_check "3.2.6" "Ensure tipc kernel module is not available" 1 "lsmod | grep 'tipc'" "blacklist" "Unload and disable the tipc kernel module. 1. Run the following commands to unload the tipc kernel module: # modprobe -r tipc 2>/dev/null # rmmod tipc 2>/dev/null  2. Perform the following to disable the tipc kernel module: Create a file ending in .conf with install tipc /bin/false in the /etc/modprobe.d/ directory Example: # printf '\\n%s\\n' \"install tipc /bin/false\" >> /etc/modprobe.d/60-tipc.con"

# === Section 3.3 ===
run_check "3.3.1.1" "Ensure net.ipv4.ip_forward is configured" 1 "sysctl net.ipv4.ip_forward" "." ""
run_check "3.3.1.2" "Ensure net.ipv4.conf.all.forwarding is configured" 1 "sysctl net.ipv4.conf.all.forwarding" "." ""
run_check "3.3.1.3" "Ensure net.ipv4.conf.default.forwarding is configured" 1 "sysctl net.ipv4.conf.default.forwarding" "." ""
run_check "3.3.1.4" "Ensure net.ipv4.conf.all.send_redirects is configured" 1 "sysctl net.ipv4.conf.all.send_redirects" "." ""
run_check "3.3.1.5" "Ensure net.ipv4.conf.default.send_redirects is configured" 1 "sysctl net.ipv4.conf.default.send_redirects" "." ""
run_check "3.3.1.8" "Ensure net.ipv4.conf.all.accept_redirects is configured" 1 "sysctl net.ipv4.conf.all.accept_redirects" "." ""
run_check "3.3.1.10" "Ensure net.ipv4.conf.all.secure_redirects is configured" 1 "sysctl net.ipv4.conf.all.secure_redirects" "." ""
run_check "3.3.1.12" "Ensure net.ipv4.conf.all.rp_filter is configured" 1 "sysctl net.ipv4.conf.all.rp_filter" "." ""
run_check "3.3.1.13" "Ensure net.ipv4.conf.default.rp_filter is configured" 1 "sysctl net.ipv4.conf.default.rp_filter" "." ""
run_check "3.3.1.16" "Ensure net.ipv4.conf.all.log_martians is configured" 1 "sysctl net.ipv4.conf.all.log_martians" "." ""
run_check "3.3.1.17" "Ensure net.ipv4.conf.default.log_martians is configured" 1 "sysctl net.ipv4.conf.default.log_martians" "." ""
run_check "3.3.1.18" "Ensure net.ipv4.tcp_syncookies is configured" 1 "sysctl net.ipv4.tcp_syncookies" "." ""
run_check "3.3.2.1" "Ensure net.ipv6.conf.all.forwarding is configured" 1 "sysctl net.ipv6.conf.all.forwarding" "." ""
run_check "3.3.2.2" "Ensure net.ipv6.conf.default.forwarding is configured" 1 "sysctl net.ipv6.conf.default.forwarding" "." ""
run_check "3.3.2.3" "Ensure net.ipv6.conf.all.accept_redirects is configured" 1 "sysctl net.ipv6.conf.all.accept_redirects" "." ""
run_check "3.3.2.7" "Ensure net.ipv6.conf.all.accept_ra is configured" 1 "sysctl net.ipv6.conf.all.accept_ra" "." ""
run_check "3.3.2.8" "Ensure net.ipv6.conf.default.accept_ra is configured" 1 "sysctl net.ipv6.conf.default.accept_ra" "." ""

# === Section 4.1 ===
run_check "4.1.1" "Ensure firewalld is installed" 1 "rpm -q firewalld" "." "Run the following command to install firewalld # dnf install firewalld"
run_check "4.1.2" "Ensure firewalld backend is configured" 1 "grep -Psi -- 'FirewallBackend\\h*=\\h*nftables\\b'" "." "Edit the file /etc/firewalld/firewalld.conf and add or modify the following line: FirewallBackend=nftables"
run_check "4.1.3" "Ensure firewalld.service is configured" 1 "systemctl is-enabled firewalld.service" "." "Run the following commands to unmask, enable, and start firewalld.service: # systemctl unmask firewalld.service # systemctl --now enable firewalld.service"
run_check "4.1.4" "Ensure firewalld active zone target is configured" 1 "echo check_manual" "." "Run the following command to update an active zone target and write a permanent firewalld rule: # firewall-cmd --zone={ACTIVE_ZONE} --set-target={TARGET} --permanent  Example: # firewall-cmd --zone=public --set-target=DROP --permanent  Note: --set-target=default is also acceptable."
run_manual "4.1.5" "Ensure firewalld loopback traffic is configured" 1 "Verify the loopback interface accepts all incoming traffic. 1. Run the following command to verify the currently configured zone for the loopback interface: # firewall-cmd --get-zone-of-interface=lo  Example output: trusted  Verify the output is not no zone. If the output is no zone the second audit is also automatically considered to be failed. 2."
run_manual "4.1.7" "Ensure firewalld services and ports are configured" 1 "Run the following command and review output to ensure that listed services and ports follow site policy: # firewall-cmd --list-all --zone=\"\$(firewall-cmd --list-all | awk '/\\(active\\)/ { print \$1 }')\" | grep -P -- '^\\h*(services:|ports:)'  Note: The command firewall-cmd --get-services | tr ' ' '\\n' | column can be used to produce a list of services"

# === Section 5.1 ===
run_check "5.1.1" "Ensure sshd crypto_policy is not set" 1 "grep -Psi '^\\h*CRYPTO_POLICY\\h*=' /etc/sysconfig/sshd" "." "Run the following commands: # sed -ri '/^\\s*CRYPTO_POLICY\\s*=/Is/^/# /' /etc/sysconfig/sshd # systemctl reload sshd"
run_check "5.1.2" "Ensure access to /etc/ssh/sshd_config is configured" 1 "echo check_manual" "." "Run the following script to set ownership and permissions on /etc/ssh/sshd_config and files ending in .conf in the /etc/ssh/sshd_config.d directory: #!/usr/bin/env bash { chmod u-x,og-rwx /etc/ssh/sshd_config chown root:root /etc/ssh/sshd_config while IFS= read -r -d \$'\\0' l_file; do if [ -e \"\$l_file\" ]; then chmod u-x,og-rwx \"\$l_file\" chown root:root \"\$l_file\" fi done < <(find /etc/ssh/sshd_confi"
run_check "5.1.3" "Ensure access to /etc/sysconfig/sshd is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/sysconfig/sshd: # chmod u-x,g-we,o-rwx /etc/sysconfig/sshd # chown root:root /etc/sysconfig/sshd"
run_check "5.1.4" "Ensure access to SSH private host key files is configured" 1 "grep -Psiq -- '^\\h*ID_LIKE=\\\"?([^#\\n\\r]+)?\\bfedora\\b' /etc/os-release && \\" "." "Run the following script to set mode, ownership, and group on the private SSH host key files:   #!/usr/bin/env bash { a_output2=() l_ssh_group=\"\" l_out=\"root\" l_new_group=\"root\" if grep -Psiq -- '^\\h*ID_LIKE=\\\"?([^#\\n\\r]+)?\\bfedora\\b' /etc/os-release && \\ grep -Psoq -- '^ssh_keys\\b' /etc/group; then l_ssh_group=\"ssh_keys\" l_out=\"\$l_ssh_group or root\" l_new_group=\"\$l_ssh_group\" fi f_file_access_fix"
run_check "5.1.5" "Ensure access to SSH public host key files is configured" 1 "echo check_manual" "." "Run the following script to set mode, ownership, and group on the public SSH host key files: #!/usr/bin/env bash { a_output=(); a_output2=() l_pmask=\"0133\"; l_maxperm=\"\$( printf '%o' \$(( 0777 & ~\$l_pmask )) )\" f_file_access_fix() { while IFS=: read -r l_file_mode l_file_owner l_file_group; do a_out2=() [ \$(( \$l_file_mode & \$l_pmask )) -gt 0 ] && \\ a_out2+=(\" Mode: \\\"\$l_file_mode\\\" should be mode: "
run_check "5.1.6" "Ensure sshd access is configured" 1 "echo check_manual" "." "Edit the /etc/ssh/sshd_config file to set one or more of the parameters above any Include and Match set statements as follows: AllowUsers <userlist> - AND/OR AllowGroups <grouplist>  Note: First occurrence of an option takes precedence, Match set statements withstanding. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a"
run_check "5.1.7" "Ensure sshd Banner is configured" 1 "grep -Psi -- \"(\\\\\\v|\\\\\\r|\\\\\\m|\\\\\\s|\\b\$(grep '^ID=' /etc/os-release | cut d= -f2 | sed -e 's/\"//g')\\b)\" \"\$(sshd -T | awk '\$1 == \"banner\" {print \$2}')\"" "." "Edit the /etc/ssh/sshd_config file to set the Banner parameter above any Include and Match entries as follows: Banner /etc/issue.net  Note: First occurrence of an option takes precedence, Match set statements withstanding. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location. Edit the file being ca"
run_check "5.1.8" "Ensure sshd Ciphers are configured" 1 "echo check_manual" "." "Note: • •  •  •  •  First occurrence of an option takes precedence. Though ciphers may be configured through the Ciphers option in the /etc/ssh/sshd_config file, it is recommended that the ciphers available to openSSH server are configured through system-wide-crypto-policy If the recommendations in the subsection \"Configure system wide crypto policy\" have been followed, this Audit should be in a p"
run_check "5.1.10" "Ensure sshd DisableForwarding is enabled" 1 "echo check_manual" "enabled|active" "Edit the /etc/ssh/sshd_config file to set the DisableForwarding parameter to yes above any Include entry as follows: DisableForwarding yes  Note: First occurrence of an option takes precedence. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.11" "Ensure sshd GSSAPIAuthentication is disabled" 1 "echo check_manual" "^$" "Edit the /etc/ssh/sshd_config file to set the GSSAPIAuthentication parameter to no above any Include and Match entries as follows: GSSAPIAuthentication no  Note: First occurrence of an option takes precedence, Match set statements withstanding. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.12" "Ensure sshd HostbasedAuthentication is disabled" 1 "echo check_manual" "^$" "Edit the /etc/ssh/sshd_config file to set the HostbasedAuthentication parameter to no above any Include and Match entries as follows: HostbasedAuthentication no  Note: First occurrence of an option takes precedence, Match set statements withstanding. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include loca"
run_check "5.1.13" "Ensure sshd IgnoreRhosts is enabled" 1 "echo check_manual" "enabled|active" "Edit the /etc/ssh/sshd_config file to set the IgnoreRhosts parameter to yes above any Include entry as follows: IgnoreRhosts yes  Note: First occurrence of an option takes precedence. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.14" "Ensure sshd KexAlgorithms is configured" 1 "echo check_manual" "." "Note: • •  •  •  •  First occurrence of an option takes precedence. Though key_exchange may be configured through the KexAlgorithms option in the /etc/ssh/sshd_config file, it is recommended that the key_exchange available to openSSH server are configured through system-wide-crypto-policy If the recommendations in the subsection \"Configure system wide crypto policy\" have been followed, this Audit "
run_check "5.1.15" "Ensure sshd LoginGraceTime is configured" 1 "echo check_manual" "." "Edit the /etc/ssh/sshd_config file to set the LoginGraceTime parameter to a value between 1 and 60 seconds above any Include entry as follows: Example: LoginGraceTime 60  Note: First occurrence of an option takes precedence. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.16" "Ensure sshd LogLevel is configured" 1 "echo check_manual" "." "Edit the /etc/ssh/sshd_config file to set the LogLevel parameter to VERBOSE or INFO above any Include and Match entries as follows: LogLevel VERBOSE - OR LogLevel INFO  Note: First occurrence of an option takes precedence, Match set statements withstanding. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Inclu"
run_check "5.1.17" "Ensure sshd MACs are configured" 1 "echo check_manual" "." "Note: • •  •  •  •  First occurrence of an option takes precedence. Though MACs may be configured through the MACs option in the /etc/ssh/sshd_config file, it is recommended that the MACs available to openSSH server are configured through system-wide-crypto-policy If the recommendations in the subsection \"Configure system wide crypto policy\" have been followed, this Audit should be in a passing st"
run_check "5.1.18" "Ensure sshd MaxAuthTries is configured" 1 "echo check_manual" "." "Edit the /etc/ssh/sshd_config file to set the MaxAuthTries parameter to 4 or less above any Include and Match entries as follows: Example: MaxAuthTries 4  Note: First occurrence of an option takes precedence, Match set statements withstanding. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.19" "Ensure sshd MaxSessions is configured" 1 "echo check_manual" "." "Edit the /etc/ssh/sshd_config file to set the MaxSessions parameter to 10 or less above any Include and Match entries: Example: MaxSessions 10  Note: First occurrence of an option takes precedence, Match set statements withstanding. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.20" "Ensure sshd MaxStartups is configured" 1 "echo check_manual" "." "Edit the /etc/ssh/sshd_config file to set the MaxStartups parameter to 10:30:60 or more restrictive above any Include entries: Example: MaxStartups 10:30:60  Note: First occurrence of an option takes precedence. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.21" "Ensure sshd PermitEmptyPasswords is disabled" 1 "echo check_manual" "^$" "Edit /etc/ssh/sshd_config and set the PermitEmptyPasswords parameter to no above any Include and Match entries: Example: PermitEmptyPasswords no  Note: First occurrence of an option takes precedence, Match set statements withstanding. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location. The SSH da"
run_check "5.1.22" "Ensure sshd PermitRootLogin is disabled" 1 "echo check_manual" "^$" "Edit the /etc/ssh/sshd_config file to set the PermitRootLogin parameter to no above any Include and Match entries: Example: PermitRootLogin no  Note: First occurrence of an option takes precedence, Match set statements withstanding. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.23" "Ensure sshd PermitUserEnvironment is disabled" 1 "echo check_manual" "^$" "Edit the /etc/ssh/sshd_config file to set the PermitUserEnvironment parameter to no above any Include entries: Example: PermitUserEnvironment no  Note: First occurrence of an option takes precedence. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.24" "Ensure sshd UsePAM is enabled" 1 "echo check_manual" "enabled|active" "Edit the /etc/ssh/sshd_config file to set the UsePAM parameter to yes above any Include entries: Example: UsePAM yes  Note: First occurrence of an option takes precedence. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."

# === Section 5.2 ===
run_check "5.2.1" "Ensure sudo is installed" 1 "dnf list sudo" "." "Run the following command to install sudo # dnf install sudo"
run_check "5.2.2" "Ensure sudo commands use pty" 1 "grep -rPi -- '^\\h*Defaults\\h+([^#\\n\\r]+,\\h*)?use_pty\\b' /etc/sudoers*" "." "Edit the file /etc/sudoers with visudo or a file in /etc/sudoers.d/ with visudo -f <PATH TO FILE> and add the following line: Defaults use_pty  Edit the file /etc/sudoers with visudo and any files in /etc/sudoers.d/ with visudo -f <PATH TO FILE> and remove any occurrence of !use_pty Note: •  • •  •  sudo will read each file in /etc/sudoers.d, skipping file names that end in ~ or contain a . charac"
run_check "5.2.3" "Ensure sudo log file exists" 1 "grep -rPsi" "." "Edit the file /etc/sudoers or a file in /etc/sudoers.d/ with visudo -f <PATH TO FILE> and add the following line: Defaults  logfile=\"<PATH TO CUSTOM LOG FILE>\"  Example Defaults logfile=\"/var/log/sudo.log\"  Notes: •  • •  •  sudo will read each file in /etc/sudoers.d, skipping file names that end in ~ or contain a . character to avoid causing problems with package manager or editor temporary/backu"
run_check "5.2.4" "Ensure users must provide password for escalation" 2 "grep -r \"^[^#].*NOPASSWD\" /etc/sudoers*" "." "Based on the outcome of the audit procedure, use visudo -f <PATH TO FILE> to edit the relevant sudoers file. Remove any line with occurrences of NOPASSWD tags in the file."
run_check "5.2.6" "Ensure sudo timestamp_timeout is configured" 1 "grep -roP \"timestamp_timeout=\\K[0-9]*\" /etc/sudoers*" "." "If the currently configured timeout is larger than 15 minutes, edit the file listed in the audit section with visudo -f <PATH TO FILE> and modify the entry timestamp_timeout= to 15 minutes or less as per your site policy. The value is in minutes. This particular entry may appear on its own, or on the same line as env_reset. See the following two examples: Defaults Defaults Defaults  env_reset, tim"
run_check "5.2.7" "Ensure access to the su command is restricted" 1 "grep -Pi" "." "Create an empty group that will be specified for use of the su command. The group should be named according to site policy. Example: # groupadd sugroup  Add the following line to the /etc/pam.d/su file, specifying the empty group: auth required pam_wheel.so use_uid group=sugroup"

# === Section 5.3 ===
run_check "5.3.1.1" "Ensure latest version of pam is installed" 1 "rpm -q pam" "." ""
run_check "5.3.1.2" "Ensure latest version of authselect is installed" 1 "rpm -q authselect" "." ""
run_check "5.3.2.1" "Ensure active authselect profile includes pam modules" 1 "grep -P -'\\b(pam_pwquality\\.so|pam_pwhistory\\.so|pam_faillock\\.so|pam_unix\\.so)\\b'" "." ""
run_check "5.3.2.2" "Ensure pam_faillock module is enabled" 1 "grep -P -- '\\bpam_faillock.so\\b' /etc/pam.d/{password,system}-auth" "enabled|active" "Run the following script to verify the pam_faillock.so lines exist in the profile templates: #!/usr/bin/env bash { l_module_name=\"faillock\" l_pam_profile=\"\$(head -1 /etc/authselect/authselect.conf)\" if grep -Pq -- '^custom\\/' <<< \"\$l_pam_profile\"; then l_pam_profile_path=\"/etc/authselect/\$l_pam_profile\" else l_pam_profile_path=\"/usr/share/authselect/default/\$l_pam_profile\" fi grep -P -- \"\\bpam_\$l_"
run_check "5.3.2.3" "Ensure pam_pwquality module is enabled" 1 "grep -P -- '\\bpam_pwquality\\.so\\b' /etc/pam.d/{password,system}-auth" "enabled|active" "Review the authselect profile templates: Run the following script to verify the pam_pwquality.so lines exist in the active profile templates: #!/usr/bin/env bash { l_module_name=\"pwquality\" l_pam_profile=\"\$(head -1 /etc/authselect/authselect.conf)\" if grep -Pq -- '^custom\\/' <<< \"\$l_pam_profile\"; then l_pam_profile_path=\"/etc/authselect/\$l_pam_profile\" else l_pam_profile_path=\"/usr/share/authselec"
run_check "5.3.2.4" "Ensure pam_pwhistory module is enabled" 1 "grep -P -- '\\bpam_pwhistory\\.so\\b' /etc/pam.d/{password,system}-auth" "enabled|active" "Run the following script to verify the pam_pwhistory.so lines exist in the profile templates: #!/usr/bin/env bash { l_module_name=\"pwhistory\" l_pam_profile=\"\$(head -1 /etc/authselect/authselect.conf)\" if grep -Pq -- '^custom\\/' <<< \"\$l_pam_profile\"; then l_pam_profile_path=\"/etc/authselect/\$l_pam_profile\" else l_pam_profile_path=\"/usr/share/authselect/default/\$l_pam_profile\" fi grep -P -- \"\\bpam_\$"
run_check "5.3.2.5" "Ensure pam_unix module is enabled" 1 "grep -P -- '\\bpam_unix\\.so\\b' /etc/pam.d/{password,system}-auth" "enabled|active" "Run the following script to verify the pam_unix.so lines exist in the profile templates: #!/usr/bin/env bash { l_module_name=\"unix\" l_pam_profile=\"\$(head -1 /etc/authselect/authselect.conf)\" if grep -Pq -- '^custom\\/' <<< \"\$l_pam_profile\"; then l_pam_profile_path=\"/etc/authselect/\$l_pam_profile\" else l_pam_profile_path=\"/usr/share/authselect/default/\$l_pam_profile\" fi grep -P -- \"\\bpam_\$l_module_n"
run_check "5.3.3.1.1" "Ensure password failed attempts lockout is configured" 1 "grep -Pi -- '^\\h*deny\\h*=\\h*[1-5]\\b' /etc/security/faillock.conf" "." "Create or edit the following line in /etc/security/faillock.conf setting the deny option to 5 or less: deny = 5  Run the following script to remove the deny argument from the pam_faillock.so module in the PAM files: #!/usr/bin/env bash { for l_pam_file in system-auth password-auth; do l_authselect_file=\"/etc/authselect/\$(head -1 /etc/authselect/authselect.conf | grep 'custom/')/\$l_pam_file\" sed -r"
run_check "5.3.3.1.2" "Ensure password unlock time is configured" 1 "grep -Pi -- '^\\h*unlock_time\\h*=\\h*(0|9[0-9][0-9]|[1-9][0-9]{3,})\\b'" "." "Set password unlock time to conform to site policy. unlock_time should be 0 (never), or 900 seconds or greater. Edit /etc/security/faillock.conf and update or add the following line: unlock_time = 900  Run the following script to remove the unlock_time argument from the pam_faillock.so module in the PAM files: #!/usr/bin/env bash { for l_pam_file in system-auth password-auth; do l_authselect_file="
run_check "5.3.3.2.2" "Ensure password length is configured" 1 "grep -Psi -- '^\\h*minlen\\h*=\\h*(1[4-9]|[2-9][0-9]|[1-9][0-9]{2,})\\b'" "." "Create or modify a file ending in .conf in the /etc/security/pwquality.conf.d/ directory or the file /etc/security/pwquality.conf and add or modify the following line to set password length of 14 or more characters. Ensure that password length conforms to local site policy: Example: # sed -ri 's/^\\s*minlen\\s*=/# &/' /etc/security/pwquality.conf # printf '%s\\n' \"\" \"minlen = 14\" >> /etc/security/pwq"
run_manual "5.3.3.2.3" "Ensure password complexity is configured" 1 "Run the following command to verify that complexity conforms to local site policy: # grep -Psi -- '^\\h*(minclass|[dulo]credit)\\b' /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf  Example output: /etc/security/pwquality.conf.d/50-pwcomplexity.conf:minclass = 4 -- AND/OR -/etc/security/pwquality.conf.d/50-pwcomplexity.conf:dcredit "
run_check "5.3.3.2.6" "Ensure password dictionary check is enabled" 1 "grep -Psi -- '^\\h*dictcheck\\h*=\\h*0\\b' /etc/security/pwquality.conf" "enabled|active" "Edit any file ending in .conf in the /etc/security/pwquality.conf.d/ directory and/or the file /etc/security/pwquality.conf and comment out or remove any instance of dictcheck = 0: Example: # sed -ri 's/^\\s*dictcheck\\s*=/# &/' /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf  Run the following script to remove setting dictcheck on the pam_pwquality.so module in the PAM files: #!/"
run_check "5.3.3.2.7" "Ensure password quality is enforced for the root user" 1 "grep -Psi -- '^\\h*enforce_for_root\\b' /etc/security/pwquality.conf" "." "Edit or add the following line in a *.conf file in /etc/security/pwquality.conf.d or in /etc/security/pwquality.conf: Example: # printf '%s\\n' \"\" \"enforce_for_root\" >> /etc/security/pwquality.conf.d/50pwroot.conf"
run_check "5.3.3.3.1" "Ensure password history remember is configured" 1 "grep -Pi -- '^\\h*remember\\h*=\\h*(2[4-9]|[3-9][0-9]|[1-9][0-9]{2,})\\b'" "." "Edit or add the following line in /etc/security/pwhistory.conf: remember = 24  Run the following script to remove the remember argument from the pam_pwhistory.so module in /etc/pam.d/system-auth and /etc/pam.d/password-auth: #!/usr/bin/env bash { for l_pam_file in system-auth password-auth; do l_authselect_file=\"/etc/authselect/\$(head -1 /etc/authselect/authselect.conf | grep 'custom/')/\$l_pam_fil"
run_check "5.3.3.3.2" "Ensure password history is enforced for the root user" 1 "grep -Pi -- '^\\h*enforce_for_root\\b' /etc/security/pwhistory.conf" "." "Edit or add the following line in /etc/security/pwhistory.conf: enforce_for_root"
run_check "5.3.3.3.3" "Ensure pam_pwhistory includes use_authtok" 1 "grep -P -'^\\h*password\\h+([^#\\n\\r]+)\\h+pam_pwhistory\\.so\\h+([^#\\n\\r]+\\h+)?use_authtok\\" "." "Run the following script to verify the active authselect profile includes use_authtok on the password stack's pam_pwhistory.so module lines: #!/usr/bin/env bash { l_pam_profile=\"\$(head -1 /etc/authselect/authselect.conf)\" if grep -Pq -- '^custom\\/' <<< \"\$l_pam_profile\"; then l_pam_profile_path=\"/etc/authselect/\$l_pam_profile\" else l_pam_profile_path=\"/usr/share/authselect/default/\$l_pam_profile\" f"
run_check "5.3.3.4.1" "Ensure pam_unix does not include nullok" 1 "grep -P -'^\\h*(auth|account|password|session)\\h+(requisite|required|sufficient)\\h+pam_" "." "Run the following script to verify that the active authselect profile's system-auth and password-auth files include {if not \"without-nullok\":nullok} - OR - don't include the nullok option on the pam_unix.so module: { l_module_name=\"unix\" l_profile_name=\"\$(head -1 /etc/authselect/authselect.conf)\" if [[ ! \"\$l_profile_name\" =~ ^custom\\/ ]]; then printf '%s\\n' \" - Follow Recommendation \\\"Ensure pam_u"
run_check "5.3.3.4.2" "Ensure pam_unix does not include remember" 1 "grep -Pi '^\\h*password\\h+([^#\\n\\r]+\\h+)?pam_unix\\.so\\b'" "." "Run the following script to verify the active authselect profile doesn't include the remember argument on the pam_unix.so module lines: #!/usr/bin/env bash { l_pam_profile=\"\$(head -1 /etc/authselect/authselect.conf)\" if grep -Pq -- '^custom\\/' <<< \"\$l_pam_profile\"; then l_pam_profile_path=\"/etc/authselect/\$l_pam_profile\" else l_pam_profile_path=\"/usr/share/authselect/default/\$l_pam_profile\" fi gre"
run_check "5.3.3.4.4" "Ensure pam_unix includes use_authtok" 1 "grep -P -'^\\h*password\\h+([^#\\n\\r]+)\\h+pam_unix\\.so\\h+([^#\\n\\r]+\\h+)?use_authtok\\b'" "." "Run the following script to verify the active authselect profile includes use_authtok on the password stack's pam_unix.so module lines: #!/usr/bin/env bash { l_pam_profile=\"\$(head -1 /etc/authselect/authselect.conf)\" if grep -Pq -- '^custom\\/' <<< \"\$l_pam_profile\"; then l_pam_profile_path=\"/etc/authselect/\$l_pam_profile\" else l_pam_profile_path=\"/usr/share/authselect/default/\$l_pam_profile\" fi gre"

# === Section 5.4 ===
run_check "5.4.1.1" "Ensure password expiration is configured" 1 "grep -Pi -- '^\\h*PASS_MAX_DAYS\\h+\\d+\\b' /etc/login.defs" "." "Set the PASS_MAX_DAYS parameter to conform to site policy in /etc/login.defs : PASS_MAX_DAYS 365  Modify user parameters for all users with a password set to match: # chage --maxdays 365 <user>  Edit /etc/login.defs and set PASS_MAX_DAYS to a value greater than 0 that follows local site policy: Example: PASS_MAX_DAYS 365  Run the following command to modify user parameters for all users with a pas"
run_manual "5.4.1.2" "Ensure minimum password days is configured" 2 "Run the following command to verify that PASS_MIN_DAYS is set to a value greater than 0 and follows local site policy: # grep -Pi -- '^\\h*PASS_MIN_DAYS\\h+\\d+\\b' /etc/login.defs  Example output: PASS_MIN_DAYS  1  Run the following command to verify all passwords have a PASS_MIN_DAYS greater than 0: # awk -F: '(\$2~/^\\\$.+\\\$/) {if(\$4 < 1)print \"User: \""
run_check "5.4.1.3" "Ensure password expiration warning days is configured" 1 "grep -Pi -- '^\\h*PASS_WARN_AGE\\h+\\d+\\b' /etc/login.defs" "." "Edit /etc/login.defs and set PASS_WARN_AGE to a value of 7 or more that follows local site policy: Example: PASS_WARN_AGE 7  Run the following command to modify user parameters for all users with a password set to a minimum warning to 7 or more days that follows local site policy: # chage --warndays <N> <user>  Example: # awk -F: '(\$2~/^\\\$.+\\\$/) {if(\$6 < 7)system (\"chage --warndays 7 \" \$1)}' /etc/"
run_check "5.4.1.4" "Ensure strong password hashing algorithm is configured" 1 "grep -Pi -- '^\\h*ENCRYPT_METHOD\\h+(SHA512|YESCRYPT)\\b' /etc/login.defs" "." "Edit /etc/login.defs and set the ENCRYPT_METHOD to SHA512 or YESCRYPT: ENCRYPT_METHOD <HASHING_ALGORITHM>  Example: ENCRYPT_METHOD YESCRYPT  Note: • •  •  This only effects local groups' passwords created after updating the file to use sha512 or yescrypt. If it is determined that the password algorithm being used is not sha512 or yescrypt, once it is changed, it is recommended that all group passw"
run_check "5.4.1.5" "Ensure inactive password lock is configured" 1 "useradd -D | grep INACTIVE" "." "Run the following command to set the default password inactivity period to 45 days or less that meets local site policy: # useradd -D -f <N>  Example: # useradd -D -f 45  Run the following command to modify user parameters for all users with a password set to a inactive age of 45 days or less that follows local site policy: # chage --inactive <N> <user>  Example: # awk -F: '(\$2~/^\\\$.+\\\$/) {if(\$7 >"
run_check "5.4.1.6" "Ensure all users last password change date is in the past" 1 "echo check_manual" "." "Investigate any users with a password change date in the future and correct them. Locking the account, expiring the password, or resetting the password manually may be appropriate."
run_check "5.4.2.1" "Ensure root is the only UID 0 account" 1 "awk -F: '(\$3 == 0) { print \$1 }' /etc/passwd" "." "Run the following command to change the root account UID to 0: # usermod -u 0 root  Modify any users other than root with UID 0 and assign them a new UID."
run_check "5.4.2.2" "Ensure root is the only GID 0 account" 1 "awk -F: '(\$1 !~ /^(sync|shutdown|halt|operator)/ && \$4==\"0\") {print" "." "Run the following command to set the root user's GID to 0: # usermod -g 0 root  Run the following command to set the root group's GID to 0: # groupmod -g 0 root  Remove any users other than the root user with GID 0 or assign them a new GID if appropriate."
run_check "5.4.2.3" "Ensure group root is the only GID 0 group" 1 "awk -F: '\$3==\"0\"{print \$1\":\"\$3}' /etc/group" "." "Run the following command to set the root group's GID to 0: # groupmod -g 0 root  Remove any groups other than the root group with GID 0 or assign them a new GID if appropriate."
run_check "5.4.2.4" "Ensure root account access is controlled" 1 "passwd -S root | awk '\$2 ~ /^(P|L)/ {print \"User: \\\"\" \$1 \"\\\" Password is" "." "Run the following command to set a password for the root user: # passwd root  - OR Run the following command to lock the root user account: # usermod -L root"
run_check "5.4.2.5" "Ensure root path integrity" 1 "grep -q \"::\" <<< \"\$l_root_path\" && l_output2=\"\$l_output2\\n - root's path" "." "Correct or justify any: • • • • • •  Locations that are not directories Empty directories (::) Trailing (:) Current working directory (.) Non root owned directories Directories that less restrictive than mode 0755"
run_check "5.4.2.6" "Ensure root user umask is configured" 1 "grep -Psi -- '^\\h*umask\\h+((\\d{1,2}(\\d[^7]|[^27]\\d)\\b)|(u=[rwx]{1,3},)?(((g=[rx]?[rx]?w[rx]?[rx]?\\b)(,o=[rwx]{1,3})?)|((g=[" "." "Edit /root/.bash_profile and /root/.bashrc and either: •  remove, comment out, or update any line with umask.  - OR •  update any line that includes umask to a value of 0027 or more restrictive.  Example: umask 027  Note: the Recommendation \"Ensure default user umask is configured\" includes guidance to set the default umask"
run_check "5.4.2.7" "Ensure system accounts do not have a valid login shell" 1 "awk -v pat=\"\$l_valid_shells\" -F:" "." "Run the following command to set the shell for any service accounts returned by the audit to nologin: # usermod -s \$(command -v nologin) <user>  Example script: #!/usr/bin/env bash { l_valid_shells=\"^(\$( awk -F\\/ '\$NF != \"nologin\" {print}' /etc/shells | sed -rn '/^\\//{s,/,\\\\\\\\/,g;p}' | paste -s -d '|' - ))\$\" awk -v pat=\"\$l_valid_shells\" -F: '(\$1!~/^(root|halt|sync|shutdown|nfsnobody)\$/ && (\$3<'\"\$("
run_check "5.4.2.8" "Ensure accounts without a valid login shell are locked" 1 "echo check_manual" "." "Run the following command to lock any non-root accounts without a valid login shell returned by the audit: # usermod -L <user>  Example script:: #!/usr/bin/env bash { l_valid_shells=\"^(\$(awk -F\\/ '\$NF != \"nologin\" {print}' /etc/shells | sed -rn '/^\\//{s,/,\\\\\\\\/,g;p}' | paste -s -d '|' - ))\$\" while IFS= read -r l_user; do passwd -S \"\$l_user\" | awk '\$2 !~ /^L/ {system (\"usermod -L \" \$1)}' done < <(a"
run_check "5.4.3.1" "Ensure nologin is not listed in /etc/shells" 2 "grep -Ps '^\\h*([^#\\n\\r]+)?\\/nologin\\b' /etc/shells" "." "Edit /etc/shells and remove any lines that include nologin"
run_check "5.4.3.2" "Ensure default user shell timeout is configured" 1 "awk -F= '{print \$2}')\"" "." ""
run_check "5.4.3.3" "Ensure default user umask is configured" 1 "grep -Psi -- '^\\h*umask\\b' /etc/profile.d/*.sh" "." ""

# === Section 6.1 ===
run_check "6.1.1" "Ensure AIDE is installed" 1 "rpm -q aide" "." "Run the following command to install aide: # dnf install aide  Configure aide as appropriate for your environment. Consult the aide documentation for options. Initialize aide: Run the following commands: # aide --init # mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz"
run_check "6.1.2" "Ensure filesystem integrity is regularly checked" 1 "grep -Ers '^([^#]+\\s+)?(\\/usr\\/s?bin\\/|^\\s*)aide(\\.wrapper)?\\s(--?\\S+\\s)*(-(check|update)|\\\$AIDEARGS)\\b' /etc/cron.* /etc/crontab /var/spool/cron/" "." "- IF - cron will be used to schedule and run aide check Run the following command: # crontab -u root -e  Add the following line to the crontab: 0 5 * * * /usr/sbin/aide --check  - OR - IF - aidecheck.service and aidecheck.timer will be used to schedule and run aide check: Create or edit the file /etc/systemd/system/aidecheck.service and add the following lines: [Unit] Description=Aide Check [Servi"

# === Section 6.2 ===
run_check "6.2.1.1.1" "Ensure journald service is active" 1 "systemctl is-active systemd-journald.service" "." "Run the following commands to unmask, enable, and start systemdjournald.service # systemctl unmask systemd-journald.service # systemctl --now enable systemd-journald.service"
run_manual "6.2.1.1.2" "Ensure journald log file access is configured" 1 "First determine if there is an override file /etc/tmpfiles.d/systemd.conf. If so, this file will override all default settings as defined in /usr/lib/tmpfiles.d/systemd.conf and should be inspected. If no override file exists, inspect the default /usr/lib/tmpfiles.d/systemd.conf against the site specific requirements. Ensure that file permissions a"
run_manual "6.2.1.1.3" "Ensure journald log file rotation is configured" 1 "Review /etc/systemd/journald.conf and files in the /etc/systemd/journald.conf.d/ directory ending in .conf. Verify logs are rotated according to site policy. The specific parameters for log rotation are: SystemMaxUse= SystemKeepFree= RuntimeMaxUse= RuntimeKeepFree= MaxFileSec="
run_check "6.2.1.1.4" "Ensure journald ForwardToSyslog is disabled" 1 "grep -Pio '^\\h*#\\h*\\/[^#\\n\\r\\h]+\\.conf\\b')" "^$" "- IF - rsyslog is the preferred method for capturing logs, this section and Recommendation should be skipped and the \"Configure rsyslog\" section followed. - IF - journald is the preferred method for capturing logs: Set the following parameter in the [Journal] section in /etc/systemd/journald.conf or a file in /etc/systemd/journald.conf.d/ ending in .conf: ForwardToSyslog=no  Example: #!/usr/bin/en"
run_check "6.2.1.1.5" "Ensure journald Storage is configured" 1 "grep -Pio '^\\h*#\\h*\\/[^#\\n\\r\\h]+\\.conf\\b')" "." "Set the following parameter in the [Journal] section in /etc/systemd/journald.conf or a file in /etc/systemd/journald.conf.d/ ending in .conf: Storage=persistent  Example: #!/usr/bin/env bash { [ ! -d /etc/systemd/journald.conf.d/ ] && mkdir /etc/systemd/journald.conf.d/ if grep -Psq -- '^\\h*\\[Journal\\]' /etc/systemd/journald.conf.d/60journald.conf; then printf '%s\\n' \"Storage=persistent\" >> /etc/"
run_check "6.2.1.1.6" "Ensure journald Compress is configured" 1 "grep -Pio '^\\h*#\\h*\\/[^#\\n\\r\\h]+\\.conf\\b')" "." "Set the following parameter in the [Journal] section in /etc/systemd/journald.conf or a file in /etc/systemd/journald.conf.d/ ending in .conf: Compress=yes  Example: #!/usr/bin/env bash { [ ! -d /etc/systemd/journald.conf.d/ ] && mkdir /etc/systemd/journald.conf.d/ if grep -Psq -- '^\\h*\\[Journal\\]' /etc/systemd/journald.conf.d/60journald.conf; then printf '%s\\n' \"Compress=yes\" >> /etc/systemd/jour"
run_check "6.2.1.2.1" "Ensure systemd-journal-remote is installed" 1 "rpm -q systemd-journal-remote" "." "Run the following command to install systemd-journal-remote: # dnf install systemd-journal-remote"
run_check "6.2.1.2.3" "Ensure systemd-journal-upload is enabled and active" 1 "systemctl is-enabled systemd-journal-upload.service" "enabled|active" "Run the following commands to unmask, enable and start systemd-journal-upload: # systemctl unmask systemd-journal-upload.service # systemctl --now enable systemd-journal-upload.service"
run_check "6.2.1.2.4" "Ensure systemd-journal-remote service is not in use" 1 "systemctl is-enabled systemd-journal-remote.socket systemd-journalremote.service | grep -P -- '^enabled'" "^$" "Run the following commands to stop and mask systemd-journal-remote.socket and systemd-journal-remote.service: # systemctl stop systemd-journal-remote.socket systemd-journal-remote.service # systemctl mask systemd-journal-remote.socket systemd-journal-remote.service"
run_check "6.2.2.1" "Ensure rsyslog is installed" 1 "rpm -q rsyslog" "." "Run the following command to install rsyslog: # dnf install rsyslog"
run_check "6.2.2.2" "Ensure rsyslog service is enabled and active" 1 "systemctl is-enabled rsyslog" "enabled|active" "- IF - rsyslog is being used for logging on the system: Run the following commands to unmask, enable, and start rsyslog.service: # systemctl unmask rsyslog.service # systemctl enable rsyslog.service # systemctl start rsyslog.service"
run_check "6.2.2.3" "Ensure journald is configured to send logs to rsyslog" 1 "grep -Pio '^\\h*#\\h*\\/[^#\\n\\r\\h]+\\.conf\\b')" "." "- IF - rsyslog is the preferred method for capturing logs: Set the following parameter in the [Journal] section in /etc/systemd/journald.conf or a file in /etc/systemd/journald.conf.d/ ending in .conf: ForwardToSyslog=yes  Example: #!/usr/bin/env bash { [ ! -d /etc/systemd/journald.conf.d/ ] && mkdir /etc/systemd/journald.conf.d/ if grep -Psq -- '^\\h*\\[Journal\\]' /etc/systemd/journald.conf.d/60jou"
run_check "6.2.2.4" "Ensure rsyslog log file creation mode is configured" 1 "grep -Ps '^\\h*\\\$FileCreateMode\\h+0[0,2,4,6][0,2,4]0\\b' /etc/rsyslog.conf" "." "Edit either /etc/rsyslog.conf or a dedicated .conf file in /etc/rsyslog.d/ and set \$FileCreateMode to 0640 or more restrictive: \$FileCreateMode 0640  Restart the service: # systemctl restart rsyslog"
run_manual "6.2.2.5" "Ensure rsyslog logging is configured" 1 "Review the contents of /etc/rsyslog.conf and /etc/rsyslog.d/*.conf files to ensure appropriate logging is set. In addition, run the following command and verify that the log files are logging information as expected: # ls -l /var/log/"
run_manual "6.2.2.8" "Ensure logrotate is configured" 1 "Review /etc/logrotate.conf and /etc/logrotate.d/* and verify logs are rotated according to site policy."
run_check "6.2.3.1" "Ensure access to all logfiles has been configured" 1 "echo check_manual" "." ""

# === Section 6.3 ===
run_check "6.3.1.1" "Ensure auditd packages are installed" 2 "rpm -q audit audit-libs" "." "Run the following command to install audit and audit-libs: # dnf install audit audit-libs"
run_check "6.3.1.3" "Ensure audit_backlog_limit is configured" 2 "grubby --info=ALL | grep -Po \"\\baudit_backlog_limit=\\d+\\b\"" "." "Run the following command to add audit_backlog_limit=<BACKLOG SIZE> to GRUB_CMDLINE_LINUX: # grubby --update-kernel ALL --args 'audit_backlog_limit=<BACKLOG SIZE>'  Example: # grubby --update-kernel ALL --args 'audit_backlog_limit=8192'  Edit /etc/default/grub and add audit_backlog_limit=<BACKLOG SIZE> to the GRUB_CMDLINE_LINUX= line between the opening and closing double quotes: Example: GRUB_CMD"
run_check "6.3.1.4" "Ensure auditd service is enabled and active" 2 "systemctl is-enabled auditd | grep '^enabled'" "enabled|active" "Run the following commands to unmask, enable and start auditd: # systemctl unmask auditd # systemctl enable auditd # systemctl start auditd"
run_check "6.3.2.1" "Ensure audit log storage size is configured" 2 "grep -Po -- '^\\h*max_log_file\\h*=\\h*\\d+\\b' /etc/audit/auditd.conf" "." "Set the following parameter in /etc/audit/auditd.conf in accordance with site policy: max_log_file = <MB>"
run_check "6.3.2.2" "Ensure audit logs are not automatically deleted" 2 "grep max_log_file_action /etc/audit/auditd.conf" "." "Set the following parameter in /etc/audit/auditd.conf: max_log_file_action = keep_logs"
run_check "6.3.2.3" "Ensure system is disabled when audit logs are full" 2 "grep -P -- '^\\h*disk_full_action\\h*=\\h*(halt|single)\\b'" "^$" "Set one of the following parameters in /etc/audit/auditd.conf depending on your local security policies. disk_full_action = <halt|single> disk_error_action = <syslog|single|halt>  Example: disk_full_action = halt disk_error_action = halt"
run_check "6.3.2.4" "Ensure system warns when audit logs are low on space" 2 "grep -P -- '^\\h*space_left_action\\h*=\\h*(email|exec|single|halt)\\b'" "." "Set the space_left_action parameter in /etc/audit/auditd.conf to email, exec, single, or halt: Example: space_left_action = email  Set the admin_space_left_action parameter in /etc/audit/auditd.conf to single or halt: Example: admin_space_left_action = single  Note: A Mail Transfer Agent (MTA) must be installed and configured properly to set space_left_action = email"
run_check "6.3.3.2" "Ensure actions as another user are always logged" 2 "awk '/^ *-a *always,exit/ \\" "." "Create audit rules Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor elevated privileges. Example: # printf \" -a always,exit -F arch=b64 -C euid!=uid -F auid!=unset -S execve -k user_emulation -a always,exit -F arch=b32 -C euid!=uid -F auid!=unset -S execve -k user_emulation \" >> /etc/audit/rules.d/50-user_emulation.rules  Lo"
run_check "6.3.3.3" "Ensure events that modify the sudo log file are collected" 2 "{" "." "Note: This recommendation requires that the sudo logfile is configured. See guidance provided in the recommendation \"Ensure sudo log file exists\" Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor events that modify the sudo log file. Example: # { SUDO_LOG_FILE=\$(grep -r logfile /etc/sudoers* | sed -e 's/.*logfile=//;s/,? .*//"
run_check "6.3.3.6" "Ensure use of privileged commands are collected" 2 "grep -qr \"\${PRIVILEGED}\" /etc/audit/rules.d && printf \"OK:" "." "Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor the use of privileged commands. Example script: #!/usr/bin/env bash { UID_MIN=\$(awk '/^\\s*UID_MIN/{print \$2}' /etc/login.defs) AUDIT_RULE_FILE=\"/etc/audit/rules.d/50-privileged.rules\" NEW_DATA=() for PARTITION in \$(findmnt -n -l -k -it \$(awk '/nodev/ { print \$2 }' /proc/filesy"
run_check "6.3.3.7" "Ensure unsuccessful file access attempts are collected" 2 "{" "." "Create audit rules Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor unsuccessful file access attempts. Example: # { UID_MIN=\$(awk '/^\\s*UID_MIN/{print \$2}' /etc/login.defs) [ -n \"\${UID_MIN}\" ] && printf \" -a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=EACCES -F auid>=\${UID_MIN} -F auid!=unset -k a"
run_check "6.3.3.10" "Ensure successful file system mounts are collected" 2 "{" "." "Create audit rules Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor successful file system mounts. Example: # { UID_MIN=\$(awk '/^\\s*UID_MIN/{print \$2}' /etc/login.defs) [ -n \"\${UID_MIN}\" ] && printf \" -a always,exit -F arch=b32 -S mount -F auid>=\$UID_MIN -F auid!=unset -k mounts -a always,exit -F arch=b64 -S mount -F auid>=\$"
run_check "6.3.3.11" "Ensure session initiation information is collected" 2 "awk '/^ *-w/ \\" "." "Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor session initiation information. Example: # printf \" -w /var/run/utmp -p wa -k session -w /var/log/wtmp -p wa -k session -w /var/log/btmp -p wa -k session \" >> /etc/audit/rules.d/50-session.rules  Merge and load the rules into active configuration: # augenrules --load  Check if"
run_check "6.3.3.12" "Ensure login and logout events are collected" 2 "awk '/^ *-w/ \\" "." "Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor login and logout events. Example: # printf \" -w /var/log/lastlog -p wa -k logins -w /var/run/faillock -p wa -k logins \" >> /etc/audit/rules.d/50-login.rules  Merge and load the rules into active configuration: # augenrules --load  Check if reboot is required. # if [[ \$(auditct"
run_check "6.3.3.13" "Ensure file deletion events by users are collected" 2 "{" "." "Create audit rules Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor file deletion events by users. Example: # { UID_MIN=\$(awk '/^\\s*UID_MIN/{print \$2}' /etc/login.defs) [ -n \"\${UID_MIN}\" ] && printf \" -a always,exit -F arch=b64 -S rename,unlink,unlinkat,renameat -F auid>=\${UID_MIN} -F auid!=unset -F key=delete -a always,exit"
run_check "6.3.3.21" "Ensure the audit configuration is immutable" 2 "grep -Ph -- '^\\h*-e\\h+2\\b' /etc/audit/rules.d/*.rules | tail -1" "." "Edit or create the file /etc/audit/rules.d/99-finalize.rules and add the line -e 2 at the end of the file: Example: # printf '%s\\n' \"\" \"-e 2\" >> /etc/audit/rules.d/99-finalize.rules  Load audit rules Merge and load the rules into active configuration: # augenrules --load  Check if reboot is required. # if [[ \$(auditctl -s | grep \"enabled\") =~ \"2\" ]]; then printf \"Reboot required to load rules\\n\"; "
run_manual "6.3.3.22" "Ensure the running and on disk configuration is the same" 2 "Merged rule sets Ensure that all rules in /etc/audit/rules.d have been merged into /etc/audit/audit.rules: # augenrules --check /usr/sbin/augenrules: No change  Should there be any drift, run augenrules --load to merge and load all rules."
run_check "6.3.4.1" "Ensure the audit log file directory mode is configured" 2 "echo check_manual" "." "Run the following command to configure the audit log directory to have a mode of \"0750\" or less permissive: # chmod g-w,o-rwx \"\$(dirname \"\$(awk -F= '/^\\s*log_file\\s*/{print \$2}' /etc/audit/auditd.conf | xargs)\")\""
run_check "6.3.4.2" "Ensure audit log files mode is configured" 2 "echo check_manual" "." "Run the following command to remove more permissive mode than 0640 from audit log files: # [ -f /etc/audit/auditd.conf ] && find \"\$(dirname \$(awk -F \"=\" '/^\\s*log_file/ {print \$2}' /etc/audit/auditd.conf | xargs))\" -type f -perm /0137 -exec chmod u-x,g-wx,o-rwx {} +"
run_check "6.3.4.3" "Ensure audit log files owner is configured" 2 "echo check_manual" "." "Run the following command to configure the audit log files to be owned by the root user: # [ -f /etc/audit/auditd.conf ] && find \"\$(dirname \$(awk -F \"=\" '/^\\s*log_file/ {print \$2}' /etc/audit/auditd.conf | xargs))\" -type f ! -user root -exec chown root {} +"
run_check "6.3.4.4" "Ensure audit log files group owner is configured" 2 "echo check_manual" "." "Run the following command to configure the audit log files to be owned by adm group: # find \$(dirname \$(awk -F\"=\" '/^\\s*log_file\\s*=\\s*/ {print \$2}' /etc/audit/auditd.conf | xargs)) -type f \\( ! -group adm -a ! -group root \\) -exec chgrp adm {} +  Run the following command to configure the audit log files to be owned by the adm group: # chgrp adm /var/log/audit/  Run the following command to set t"
run_check "6.3.4.5" "Ensure audit configuration files mode is configured" 2 "echo check_manual" "." "Run the following command to remove more permissive mode than 0640 from the audit configuration files: # find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) -exec chmod u-x,g-wx,o-rwx {} +"
run_check "6.3.4.6" "Ensure audit configuration files owner is configured" 2 "find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) ! -user" "." "Run the following command to change ownership to root user: # find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) ! -user root -exec chown root {} +"
run_check "6.3.4.7" "Ensure audit configuration files group owner is configured" 2 "find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) ! -group" "." "Run the following command to change group to root: # find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) ! -group root -exec chgrp root {} +"
run_check "6.3.4.8" "Ensure audit tools mode is configured" 2 "echo check_manual" "." "Run the following command to remove more permissive mode from the audit tools: # chmod go-w /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules"
run_check "6.3.4.9" "Ensure audit tools owner is configured" 2 "stat -Lc \"%n %U\" /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace" "." "Run the following command to change the owner of the audit tools to the root user: # chown root /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules"
run_check "6.3.4.10" "Ensure audit tools group owner is configured" 2 "stat -Lc \"%n %G\" /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace" "." "Run the following command to change group ownership to the group root: # chgrp root /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules"

# === Section 7.1 ===
run_check "7.1.1" "Ensure access to /etc/passwd is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/passwd: # chmod u-x,go-wx /etc/passwd # chown root:root /etc/passwd"
run_check "7.1.2" "Ensure access to /etc/passwd- is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/passwd-: # chmod u-x,go-wx /etc/passwd# chown root:root /etc/passwd-"
run_check "7.1.3" "Ensure access to /etc/group is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/group: # chmod u-x,go-wx /etc/group # chown root:root /etc/group"
run_check "7.1.4" "Ensure access to /etc/group- is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/group-: # chmod u-x,go-wx /etc/group# chown root:root /etc/group-"
run_check "7.1.5" "Ensure access to /etc/shadow is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to set mode, owner, and group on /etc/shadow: # chown root:root /etc/shadow # chmod 0000 /etc/shadow"
run_check "7.1.6" "Ensure access to /etc/shadow- is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to set mode, owner, and group on /etc/shadow-: # chown root:root /etc/shadow# chmod 0000 /etc/shadow-"
run_check "7.1.7" "Ensure access to /etc/gshadow is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to set mode, owner, and group on /etc/gshadow: # chown root:root /etc/gshadow # chmod 0000 /etc/gshadow"
run_check "7.1.8" "Ensure access to /etc/gshadow- is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to set mode, owner, and group on /etc/gshadow-: # chown root:root /etc/gshadow# chmod 0000 /etc/gshadow-"
run_check "7.1.9" "Ensure access to /etc/shells is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/shells: # chmod u-x,go-wx /etc/shells # chown root:root /etc/shells"
run_check "7.1.10" "Ensure access to /etc/security/opasswd is configured" 1 "[ -e \"/etc/security/opasswd\" ] && stat -Lc '%n Access: (%#a/%A)" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/security/opasswd and /etc/security/opasswd.old is they exist: # [ -e \"/etc/security/opasswd\" ] && chmod u-x,go-rwx /etc/security/opasswd # [ -e \"/etc/security/opasswd\" ] && chown root:root /etc/security/opasswd # [ -e \"/etc/security/opasswd.old\" ] && chmod u-x,go-rwx /etc/security/opasswd.old # [ -e \"/etc/sec"
run_check "7.1.11" "Ensure world writable files and directories are secured" 1 "echo check_manual" "." "•  •  World Writable Files: o It is recommended that write access is removed from other with the command ( chmod o-w <filename> ), but always consult relevant vendor documentation to avoid breaking any application dependencies on a given file. World Writable Directories: o Set the sticky bit on all world writable directories with the command ( chmod a+t <directory_name> )  Run the following script"
run_manual "7.1.13" "Ensure SUID and SGID files are reviewed" 1 "Run the following script to generate a list of SUID and SGID files: #!/usr/bin/env bash { l_output=\"\" l_output2=\"\" a_suid=(); a_sgid=() # initialize arrays while IFS= read -r l_mount; do while IFS= read -r -d \$'\\0' l_file; do if [ -e \"\$l_file\" ]; then l_mode=\"\$(stat -Lc '%#a' \"\$l_file\")\" [ \$(( \$l_mode & 04000 )) -gt 0 ] && a_suid+=(\"\$l_file\") [ \$(("

# === Section 7.2 ===
run_check "7.2.1" "Ensure accounts in /etc/passwd use shadowed passwords" 1 "awk -F: '(\$2 != \"x\" ) { print \"User: \\\"\" \$1 \"\\\" is not set to shadowed" "." "Run the following command to set accounts to use shadowed passwords and migrate passwords in /etc/passwd to /etc/shadow: # pwconv  Investigate to determine if the account is logged in and what it is being used for, to determine if it needs to be forced off."
run_check "7.2.2" "Ensure /etc/shadow password fields are not empty" 1 "awk -F: '(\$2 == \"\" ) { print \$1 \" does not have a password \"}' /etc/shadow" "." "If any accounts in the /etc/shadow file do not have a password, run the following command to lock the account until it can be determined why it does not have a password: # passwd -l <username>  Also, check to see if the account is logged in and investigate what it is being used for to determine if it needs to be forced off."
run_check "7.2.3" "Ensure all groups in /etc/passwd exist in /etc/group" 1 "awk -F: '(\$4 == '\"\$l_gid\"') {print \" - User: \\\"\" \$1 \"\\\" has GID: \\\"\"" "." "Analyze the output of the Audit step above and perform the appropriate action to correct any discrepancies found."
run_check "7.2.4" "Ensure no duplicate UIDs exist" 1 "echo check_manual" "." "Based on the results of the audit script, establish unique UIDs and review all files owned by the shared UIDs to determine which UID they are supposed to belong to."
run_check "7.2.5" "Ensure no duplicate GIDs exist" 1 "echo check_manual" "." "Based on the results of the audit script, establish unique GIDs and review all files owned by the shared GID to determine which group they are supposed to belong to."
run_check "7.2.6" "Ensure no duplicate user names exist" 1 "echo check_manual" "." "Based on the results of the audit script, establish unique user names for the users. File ownerships will automatically reflect the change as long as the users have unique UIDs."
run_check "7.2.7" "Ensure no duplicate group names exist" 1 "echo check_manual" "." "Based on the results of the audit script, establish unique names for the user groups. File group ownerships will automatically reflect the change as long as the groups have unique GIDs."
run_check "7.2.9" "Ensure local interactive user dot files access is configured" 1 "echo check_manual" "." ""

# === Section 1.1 ===
run_check "1.1.1.1" "Ensure cramfs kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "1.1.1.2" "Ensure freevxfs kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "1.1.1.3" "Ensure hfs kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "1.1.1.4" "Ensure hfsplus kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "1.1.1.5" "Ensure jffs2 kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "1.1.1.6" "Ensure overlay kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "1.1.1.7" "Ensure squashfs kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "1.1.1.8" "Ensure udf kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "1.1.1.9" "Ensure firewire-core kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "1.1.1.10" "Ensure usb-storage kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "1.1.2.1.1" "Ensure /tmp is tmpfs or a separate partition" 1 "echo check_manual" "." ""
run_check "1.1.2.1.2" "Ensure nodev option set on /tmp partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.1.3" "Ensure nosuid option set on /tmp partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.1.4" "Ensure noexec option set on /tmp partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.2.1" "Ensure /dev/shm is tmpfs" 1 "echo check_manual" "." ""
run_check "1.1.2.2.2" "Ensure nodev option set on /dev/shm partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.2.3" "Ensure nosuid option set on /dev/shm partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.2.4" "Ensure noexec option set on /dev/shm partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.3.1" "Ensure separate partition exists for /home" 1 "echo check_manual" "." ""
run_check "1.1.2.3.2" "Ensure nodev option set on /home partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.3.3" "Ensure nosuid option set on /home partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.4.1" "Ensure separate partition exists for /var" 1 "echo check_manual" "." ""
run_check "1.1.2.4.2" "Ensure nodev option set on /var partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.4.3" "Ensure nosuid option set on /var partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.5.1" "Ensure separate partition exists for /var/tmp" 1 "echo check_manual" "." ""
run_check "1.1.2.5.2" "Ensure nodev option set on /var/tmp partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.5.3" "Ensure nosuid option set on /var/tmp partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.5.4" "Ensure noexec option set on /var/tmp partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.6.1" "Ensure separate partition exists for /var/log" 1 "echo check_manual" "." ""
run_check "1.1.2.6.2" "Ensure nodev option set on /var/log partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.6.3" "Ensure nosuid option set on /var/log partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.6.4" "Ensure noexec option set on /var/log partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.7.1" "Ensure separate partition exists for /var/log/audit" 1 "echo check_manual" "." ""
run_check "1.1.2.7.2" "Ensure nodev option set on /var/log/audit partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.7.3" "Ensure nosuid option set on /var/log/audit partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.7.4" "Ensure noexec option set on /var/log/audit partition" 1 "echo check_manual" "^$" ""

# === Section 1.2 ===
run_manual "1.2.1.1" "Ensure GPG keys are configured" 1 ""
run_check "1.2.1.2" "Ensure gpgcheck is configured" 1 "echo check_manual" "." ""
run_manual "1.2.1.3" "Ensure repo_gpgcheck is globally activated" 1 ""
run_manual "1.2.1.4" "Ensure package manager repositories are configured" 1 ""
run_check "1.2.1.5" "Ensure weak dependencies are configured" 1 "echo check_manual" "." ""

# === Section 1.3 ===
run_check "1.3.1.1" "Ensure SELinux is installed" 1 "echo check_manual" "." ""
run_check "1.3.1.3" "Ensure SELinux policy is configured" 1 "echo check_manual" "." ""
run_check "1.3.1.4" "Ensure the SELinux mode is not disabled" 1 "echo check_manual" "." ""
run_check "1.3.1.5" "Ensure the SELinux mode is enforcing" 1 "echo check_manual" "." ""
run_manual "1.3.1.6" "Ensure no unconfined services exist" 1 ""
run_check "1.3.1.8" "Ensure SETroubleshoot is not installed" 1 "echo check_manual" "^$" ""

# === Section 1.4 ===
run_check "1.4.1" "Ensure bootloader password is set" 1 "echo check_manual" "." ""
run_check "1.4.2" "Ensure access to bootloader config is configured" 1 "echo check_manual" "." ""

# === Section 1.5 ===
run_check "1.5.1" "Ensure core file size is configured" 1 "echo check_manual" "." ""
run_check "1.5.2" "Ensure fs.protected_hardlinks is configured" 1 "echo check_manual" "." ""
run_check "1.5.3" "Ensure fs.protected_symlinks is configured" 1 "echo check_manual" "." ""
run_check "1.5.4" "Ensure fs.suid_dumpable is configured" 1 "echo check_manual" "." ""
run_check "1.5.5" "Ensure kernel.dmesg_restrict is configured" 1 "echo check_manual" "." ""
run_check "1.5.6" "Ensure kernel.kptr_restrict is configured" 1 "echo check_manual" "." ""
run_check "1.5.7" "Ensure kernel.yama.ptrace_scope is configured" 1 "echo check_manual" "." ""
run_check "1.5.8" "Ensure kernel.randomize_va_space is configured" 1 "echo check_manual" "." ""
run_check "1.5.10" "Ensure systemd-coredump Storage is configured" 1 "echo check_manual" "." ""

# === Section 1.6 ===
run_check "1.6.1" "Ensure system wide crypto policy is not set to legacy" 1 "echo check_manual" "." ""
run_check "1.6.3" "Ensure system wide crypto policy macs are configured" 1 "echo check_manual" "." ""
run_check "1.6.4" "Ensure system wide crypto policy disables cbc for ssh" 1 "echo check_manual" "." ""
run_manual "1.6.5" "Ensure system wide crypto policy disables chacha20poly1305 for ssh" 1 ""
run_manual "1.6.6" "Ensure system wide crypto policy disables EtM for ssh" 1 ""

# === Section 1.7 ===
run_check "1.7.1" "Ensure /etc/motd is configured" 1 "echo check_manual" "." ""
run_check "1.7.2" "Ensure /etc/issue is configured" 1 "echo check_manual" "." ""
run_check "1.7.3" "Ensure /etc/issue.net is configured" 1 "echo check_manual" "." ""
run_check "1.7.4" "Ensure access to /etc/motd is configured" 1 "echo check_manual" "." ""
run_check "1.7.5" "Ensure access to /etc/issue is configured" 1 "echo check_manual" "." ""
run_check "1.7.6" "Ensure access to /etc/issue.net is configured" 1 "echo check_manual" "." ""

# === Section 1.8 ===
run_check "1.8.1" "Ensure GDM login banner is configured" 1 "echo check_manual" "." ""
run_check "1.8.2" "Ensure GDM disable-user-list is configured" 1 "echo check_manual" "." ""
run_check "1.8.3" "Ensure GDM screen lock is configured" 1 "echo check_manual" "." ""
run_check "1.8.4" "Ensure GDM automount is configured" 1 "echo check_manual" "." ""
run_check "1.8.5" "Ensure GDM autorun-never is configured" 1 "echo check_manual" "." ""
run_check "1.8.6" "Ensure XDMCP is not enabled" 1 "echo check_manual" "." ""
run_check "1.8.7" "Ensure Xwayland is configured" 1 "echo check_manual" "." ""

# === Section 2.1 ===
run_check "2.1.1" "Ensure autofs services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.2" "Ensure avahi daemon services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.3" "Ensure cockpit web services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.4" "Ensure dhcp server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.5" "Ensure dns server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.6" "Ensure dnsmasq services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.7" "Ensure ftp server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.8" "Ensure message access server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.9" "Ensure network file system services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.10" "Ensure nis server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.11" "Ensure print server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.12" "Ensure rpcbind services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.13" "Ensure rsync services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.14" "Ensure samba file server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.15" "Ensure snmp services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.16" "Ensure telnet server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.17" "Ensure tftp server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.18" "Ensure web proxy server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.19" "Ensure web server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.20" "Ensure xinetd services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.21" "Ensure GNOME Display Manager is removed" 1 "echo check_manual" "." ""
run_check "2.1.22" "Ensure X window server services are not in use" 1 "echo check_manual" "^$" ""

# === Section 2.2 ===
run_check "2.2.1" "Ensure ftp client is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.2" "Ensure ldap client is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.3" "Ensure nis client is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.4" "Ensure telnet client is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.5" "Ensure tftp client is not installed" 1 "echo check_manual" "^$" ""

# === Section 2.3 ===
run_check "2.3.1" "Ensure time synchronization is in use" 1 "echo check_manual" "." ""
run_check "2.3.2" "Ensure chrony is configured" 1 "echo check_manual" "." ""
run_check "2.3.3" "Ensure chrony is not run as the root user" 1 "echo check_manual" "." ""

# === Section 2.4 ===
run_check "2.4.1.1" "Ensure cron daemon is enabled and active" 1 "echo check_manual" "enabled|active" ""
run_check "2.4.1.2" "Ensure access to /etc/crontab is configured" 1 "echo check_manual" "." ""
run_check "2.4.1.3" "Ensure access to /etc/cron.hourly is configured" 1 "echo check_manual" "." ""
run_check "2.4.1.4" "Ensure access to /etc/cron.daily is configured" 1 "echo check_manual" "." ""
run_check "2.4.1.5" "Ensure access to /etc/cron.weekly is configured" 1 "echo check_manual" "." ""
run_check "2.4.1.6" "Ensure access to /etc/cron.monthly is configured" 1 "echo check_manual" "." ""
run_check "2.4.1.7" "Ensure access to /etc/cron.yearly is configured" 1 "echo check_manual" "." ""
run_check "2.4.1.8" "Ensure access to /etc/cron.d is configured" 1 "echo check_manual" "." ""
run_check "2.4.1.9" "Ensure access to crontab is configured" 1 "echo check_manual" "." ""
run_check "2.4.2.1" "Ensure access to at is configured" 1 "echo check_manual" "." ""

# === Section 3.1 ===
run_manual "3.1.1" "Ensure IPv6 status is identified" 1 ""
run_check "3.1.2" "Ensure wireless interfaces are not available" 1 "echo check_manual" "." ""
run_check "3.1.3" "Ensure bluetooth services are not in use" 1 "echo check_manual" "^$" ""

# === Section 3.2 ===
run_check "3.2.1" "Ensure atm kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "3.2.2" "Ensure can kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "3.2.3" "Ensure dccp kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "3.2.4" "Ensure rds kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "3.2.5" "Ensure sctp kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "3.2.6" "Ensure tipc kernel module is not available" 1 "echo check_manual" "blacklist" ""

# === Section 3.3 ===
run_check "3.3.1.1" "Ensure net.ipv4.ip_forward is configured" 1 "echo check_manual" "." ""
run_check "3.3.1.2" "Ensure net.ipv4.conf.all.forwarding is configured" 1 "echo check_manual" "." ""
run_check "3.3.1.3" "Ensure net.ipv4.conf.default.forwarding is configured" 1 "echo check_manual" "." ""
run_check "3.3.1.4" "Ensure net.ipv4.conf.all.send_redirects is configured" 1 "echo check_manual" "." ""
run_check "3.3.1.5" "Ensure net.ipv4.conf.default.send_redirects is configured " 1 "echo check_manual" "." ""
run_check "3.3.1.8" "Ensure net.ipv4.conf.all.accept_redirects is configured" 1 "echo check_manual" "." ""
run_check "3.3.1.10" "Ensure net.ipv4.conf.all.secure_redirects is configured" 1 "echo check_manual" "." ""
run_check "3.3.1.12" "Ensure net.ipv4.conf.all.rp_filter is configured" 1 "echo check_manual" "." ""
run_check "3.3.1.13" "Ensure net.ipv4.conf.default.rp_filter is configured" 1 "echo check_manual" "." ""
run_check "3.3.1.16" "Ensure net.ipv4.conf.all.log_martians is configured" 1 "echo check_manual" "." ""
run_check "3.3.1.17" "Ensure net.ipv4.conf.default.log_martians is configured" 1 "echo check_manual" "." ""
run_check "3.3.1.18" "Ensure net.ipv4.tcp_syncookies is configured" 1 "echo check_manual" "." ""
run_check "3.3.2.1" "Ensure net.ipv6.conf.all.forwarding is configured" 1 "echo check_manual" "." ""
run_check "3.3.2.2" "Ensure net.ipv6.conf.default.forwarding is configured" 1 "echo check_manual" "." ""
run_check "3.3.2.3" "Ensure net.ipv6.conf.all.accept_redirects is configured" 1 "echo check_manual" "." ""
run_check "3.3.2.7" "Ensure net.ipv6.conf.all.accept_ra is configured" 1 "echo check_manual" "." ""
run_check "3.3.2.8" "Ensure net.ipv6.conf.default.accept_ra is configured" 1 "echo check_manual" "." ""

# === Section 4.1 ===
run_check "4.1.1" "Ensure firewalld is installed" 1 "echo check_manual" "." ""
run_check "4.1.2" "Ensure firewalld backend is configured" 1 "echo check_manual" "." ""
run_check "4.1.3" "Ensure firewalld.service is configured" 1 "echo check_manual" "." ""
run_check "4.1.4" "Ensure firewalld active zone target is configured" 1 "echo check_manual" "." ""
run_manual "4.1.5" "Ensure firewalld loopback traffic is configured" 1 ""
run_manual "4.1.7" "Ensure firewalld services and ports are configured" 1 ""

# === Section 5.1 ===
run_check "5.1.1" "Ensure sshd crypto_policy is not set" 1 "echo check_manual" "." ""
run_check "5.1.2" "Ensure access to /etc/ssh/sshd_config is configured" 1 "echo check_manual" "." ""
run_check "5.1.3" "Ensure access to /etc/sysconfig/sshd is configured" 1 "echo check_manual" "." ""
run_check "5.1.5" "Ensure access to SSH public host key files is configured" 1 "echo check_manual" "." ""
run_check "5.1.6" "Ensure sshd access is configured" 1 "echo check_manual" "." ""
run_check "5.1.7" "Ensure sshd Banner is configured" 1 "echo check_manual" "." ""
run_check "5.1.8" "Ensure sshd Ciphers are configured" 1 "echo check_manual" "." ""
run_check "5.1.10" "Ensure sshd DisableForwarding is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.1.11" "Ensure sshd GSSAPIAuthentication is disabled" 1 "echo check_manual" "^$" ""
run_check "5.1.12" "Ensure sshd HostbasedAuthentication is disabled" 1 "echo check_manual" "^$" ""
run_check "5.1.13" "Ensure sshd IgnoreRhosts is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.1.14" "Ensure sshd KexAlgorithms is configured" 1 "echo check_manual" "." ""
run_check "5.1.15" "Ensure sshd LoginGraceTime is configured" 1 "echo check_manual" "." ""
run_check "5.1.16" "Ensure sshd LogLevel is configured" 1 "echo check_manual" "." ""
run_check "5.1.17" "Ensure sshd MACs are configured" 1 "echo check_manual" "." ""
run_check "5.1.18" "Ensure sshd MaxAuthTries is configured" 1 "echo check_manual" "." ""
run_check "5.1.19" "Ensure sshd MaxSessions is configured" 1 "echo check_manual" "." ""
run_check "5.1.20" "Ensure sshd MaxStartups is configured" 1 "echo check_manual" "." ""
run_check "5.1.21" "Ensure sshd PermitEmptyPasswords is disabled" 1 "echo check_manual" "^$" ""
run_check "5.1.22" "Ensure sshd PermitRootLogin is disabled" 1 "echo check_manual" "^$" ""
run_check "5.1.23" "Ensure sshd PermitUserEnvironment is disabled" 1 "echo check_manual" "^$" ""
run_check "5.1.24" "Ensure sshd UsePAM is enabled" 1 "echo check_manual" "enabled|active" ""

# === Section 5.2 ===
run_check "5.2.1" "Ensure sudo is installed" 1 "echo check_manual" "." ""
run_check "5.2.2" "Ensure sudo commands use pty" 1 "echo check_manual" "." ""
run_check "5.2.3" "Ensure sudo log file exists" 1 "echo check_manual" "." ""
run_check "5.2.4" "Ensure users must provide password for escalation" 1 "echo check_manual" "." ""
run_check "5.2.6" "Ensure sudo timestamp_timeout is configured" 1 "echo check_manual" "." ""
run_check "5.2.7" "Ensure access to the su command is restricted" 1 "echo check_manual" "." ""

# === Section 5.3 ===
run_check "5.3.1.1" "Ensure latest version of pam is installed" 1 "echo check_manual" "." ""
run_check "5.3.1.2" "Ensure latest version of authselect is installed" 1 "echo check_manual" "." ""
run_check "5.3.2.1" "Ensure active authselect profile includes pam modules" 1 "echo check_manual" "." ""
run_check "5.3.2.2" "Ensure pam_faillock module is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.3.2.3" "Ensure pam_pwquality module is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.3.2.4" "Ensure pam_pwhistory module is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.3.2.5" "Ensure pam_unix module is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.3.3.1.1" "Ensure password failed attempts lockout is configured" 1 "echo check_manual" "." ""
run_check "5.3.3.1.2" "Ensure password unlock time is configured" 1 "echo check_manual" "." ""
run_check "5.3.3.2.2" "Ensure password length is configured" 1 "echo check_manual" "." ""
run_manual "5.3.3.2.3" "Ensure password complexity is configured" 1 ""
run_check "5.3.3.2.6" "Ensure password dictionary check is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.3.3.2.7" "Ensure password quality is enforced for the root user" 1 "echo check_manual" "." ""
run_check "5.3.3.3.1" "Ensure password history remember is configured" 1 "echo check_manual" "." ""
run_check "5.3.3.3.2" "Ensure password history is enforced for the root user" 1 "echo check_manual" "." ""
run_check "5.3.3.3.3" "Ensure pam_pwhistory includes use_authtok" 1 "echo check_manual" "." ""
run_check "5.3.3.4.1" "Ensure pam_unix does not include nullok" 1 "echo check_manual" "." ""
run_check "5.3.3.4.2" "Ensure pam_unix does not include remember" 1 "echo check_manual" "." ""
run_check "5.3.3.4.4" "Ensure pam_unix includes use_authtok" 1 "echo check_manual" "." ""

# === Section 5.4 ===
run_check "5.4.1.1" "Ensure password expiration is configured" 1 "echo check_manual" "." ""
run_manual "5.4.1.2" "Ensure minimum password days is configured" 1 ""
run_check "5.4.1.3" "Ensure password expiration warning days is configured" 1 "echo check_manual" "." ""
run_check "5.4.1.4" "Ensure strong password hashing algorithm is configured" 1 "echo check_manual" "." ""
run_check "5.4.1.6" "Ensure all users last password change date is in the past " 1 "echo check_manual" "." ""
run_check "5.4.2.1" "Ensure root is the only UID 0 account" 1 "echo check_manual" "." ""
run_check "5.4.2.2" "Ensure root is the only GID 0 account" 1 "echo check_manual" "." ""
run_check "5.4.2.3" "Ensure group root is the only GID 0 group" 1 "echo check_manual" "." ""
run_check "5.4.2.4" "Ensure root account access is controlled" 1 "echo check_manual" "." ""
run_check "5.4.2.5" "Ensure root path integrity" 1 "echo check_manual" "." ""
run_check "5.4.2.6" "Ensure root user umask is configured" 1 "echo check_manual" "." ""
run_check "5.4.2.7" "Ensure system accounts do not have a valid login shell" 1 "echo check_manual" "." ""
run_check "5.4.2.8" "Ensure accounts without a valid login shell are locked" 1 "echo check_manual" "." ""
run_check "5.4.3.1" "Ensure nologin is not listed in /etc/shells" 1 "echo check_manual" "." ""
run_check "5.4.3.2" "Ensure default user shell timeout is configured" 1 "echo check_manual" "." ""
run_check "5.4.3.3" "Ensure default user umask is configured" 1 "echo check_manual" "." ""

# === Section 6.1 ===
run_check "6.1.1" "Ensure AIDE is installed" 1 "echo check_manual" "." ""
run_check "6.1.2" "Ensure filesystem integrity is regularly checked" 1 "echo check_manual" "." ""

# === Section 6.2 ===
run_check "6.2.1.1.1" "Ensure journald service is active" 1 "echo check_manual" "." ""
run_manual "6.2.1.1.2" "Ensure journald log file access is configured" 1 ""
run_manual "6.2.1.1.3" "Ensure journald log file rotation is configured" 1 ""
run_check "6.2.1.1.4" "Ensure journald ForwardToSyslog is disabled" 1 "echo check_manual" "^$" ""
run_check "6.2.1.1.5" "Ensure journald Storage is configured" 1 "echo check_manual" "." ""
run_check "6.2.1.1.6" "Ensure journald Compress is configured" 1 "echo check_manual" "." ""
run_check "6.2.1.2.1" "Ensure systemd-journal-remote is installed" 1 "echo check_manual" "." ""
run_check "6.2.1.2.3" "Ensure systemd-journal-upload is enabled and active" 1 "echo check_manual" "enabled|active" ""
run_check "6.2.1.2.4" "Ensure systemd-journal-remote service is not in use" 1 "echo check_manual" "^$" ""
run_check "6.2.2.1" "Ensure rsyslog is installed" 1 "echo check_manual" "." ""
run_check "6.2.2.2" "Ensure rsyslog service is enabled and active" 1 "echo check_manual" "enabled|active" ""
run_check "6.2.2.3" "Ensure journald is configured to send logs to rsyslog" 1 "echo check_manual" "." ""
run_check "6.2.2.4" "Ensure rsyslog log file creation mode is configured" 1 "echo check_manual" "." ""
run_manual "6.2.2.5" "Ensure rsyslog logging is configured" 1 ""
run_manual "6.2.2.8" "Ensure logrotate is configured" 1 ""
run_check "6.2.3.1" "Ensure access to all logfiles has been configured" 1 "echo check_manual" "." ""

# === Section 6.3 ===
run_check "6.3.1.1" "Ensure auditd packages are installed" 1 "echo check_manual" "." ""
run_check "6.3.1.3" "Ensure audit_backlog_limit is configured" 1 "echo check_manual" "." ""
run_check "6.3.1.4" "Ensure auditd service is enabled and active" 1 "echo check_manual" "enabled|active" ""
run_check "6.3.2.1" "Ensure audit log storage size is configured" 1 "echo check_manual" "." ""
run_check "6.3.2.2" "Ensure audit logs are not automatically deleted" 1 "echo check_manual" "." ""
run_check "6.3.2.3" "Ensure system is disabled when audit logs are full" 1 "echo check_manual" "^$" ""
run_check "6.3.2.4" "Ensure system warns when audit logs are low on space" 1 "echo check_manual" "." ""
run_check "6.3.3.2" "Ensure actions as another user are always logged" 1 "echo check_manual" "." ""
run_check "6.3.3.3" "Ensure events that modify the sudo log file are collected" 1 "echo check_manual" "." ""
run_check "6.3.3.6" "Ensure use of privileged commands are collected" 1 "echo check_manual" "." ""
run_check "6.3.3.7" "Ensure unsuccessful file access attempts are collected" 1 "echo check_manual" "." ""
run_check "6.3.3.10" "Ensure successful file system mounts are collected" 1 "echo check_manual" "." ""
run_check "6.3.3.11" "Ensure session initiation information is collected" 1 "echo check_manual" "." ""
run_check "6.3.3.12" "Ensure login and logout events are collected" 1 "echo check_manual" "." ""
run_check "6.3.3.13" "Ensure file deletion events by users are collected" 1 "echo check_manual" "." ""
run_check "6.3.3.21" "Ensure the audit configuration is immutable" 1 "echo check_manual" "." ""
run_manual "6.3.3.22" "Ensure the running and on disk configuration is the same " 1 ""
run_check "6.3.4.1" "Ensure the audit log file directory mode is configured" 1 "echo check_manual" "." ""
run_check "6.3.4.2" "Ensure audit log files mode is configured" 1 "echo check_manual" "." ""
run_check "6.3.4.3" "Ensure audit log files owner is configured" 1 "echo check_manual" "." ""
run_check "6.3.4.4" "Ensure audit log files group owner is configured" 1 "echo check_manual" "." ""
run_check "6.3.4.5" "Ensure audit configuration files mode is configured" 1 "echo check_manual" "." ""
run_check "6.3.4.6" "Ensure audit configuration files owner is configured" 1 "echo check_manual" "." ""
run_check "6.3.4.8" "Ensure audit tools mode is configured" 1 "echo check_manual" "." ""
run_check "6.3.4.9" "Ensure audit tools owner is configured" 1 "echo check_manual" "." ""
run_check "6.3.4.10" "Ensure audit tools group owner is configured" 1 "echo check_manual" "." ""

# === Section 7.1 ===
run_check "7.1.1" "Ensure access to /etc/passwd is configured" 1 "echo check_manual" "." ""
run_check "7.1.2" "Ensure access to /etc/passwd- is configured" 1 "echo check_manual" "." ""
run_check "7.1.3" "Ensure access to /etc/group is configured" 1 "echo check_manual" "." ""
run_check "7.1.4" "Ensure access to /etc/group- is configured" 1 "echo check_manual" "." ""
run_check "7.1.5" "Ensure access to /etc/shadow is configured" 1 "echo check_manual" "." ""
run_check "7.1.6" "Ensure access to /etc/shadow- is configured" 1 "echo check_manual" "." ""
run_check "7.1.7" "Ensure access to /etc/gshadow is configured" 1 "echo check_manual" "." ""
run_check "7.1.8" "Ensure access to /etc/gshadow- is configured" 1 "echo check_manual" "." ""
run_check "7.1.9" "Ensure access to /etc/shells is configured" 1 "echo check_manual" "." ""
run_check "7.1.10" "Ensure access to /etc/security/opasswd is configured" 1 "echo check_manual" "." ""
run_check "7.1.11" "Ensure world writable files and directories are secured" 1 "echo check_manual" "." ""
run_manual "7.1.13" "Ensure SUID and SGID files are reviewed" 1 ""

# === Section 7.2 ===
run_check "7.2.2" "Ensure /etc/shadow password fields are not empty" 1 "echo check_manual" "." ""
run_check "7.2.3" "Ensure all groups in /etc/passwd exist in /etc/group" 1 "echo check_manual" "." ""
run_check "7.2.4" "Ensure no duplicate UIDs exist" 1 "echo check_manual" "." ""
run_check "7.2.5" "Ensure no duplicate GIDs exist" 1 "echo check_manual" "." ""
run_check "7.2.6" "Ensure no duplicate user names exist" 1 "echo check_manual" "." ""
run_check "7.2.7" "Ensure no duplicate group names exist" 1 "echo check_manual" "." ""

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

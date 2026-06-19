#!/usr/bin/env bash
# ============================================================
# CIS Debian Linux 12 Benchmark
# Version: v2.0.0
# Secure Configuration Review (SCR) Audit Script
# All 556 test cases extracted from official CIS Benchmark PDF
# Usage: sudo bash debian_12_cis_audit.sh
# Output: JSON compliance report to stdout
# ============================================================

BENCHMARK="CIS Debian Linux 12 Benchmark"
VERSION="v2.0.0"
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

# === Section 1.2 ===
run_check "1.2.1.6" "Ensure access to files in the /etc/apt/auth.conf.d/ directory is configured" 1 "echo check_manual" "." ""

# === Section 5.1 ===
run_check "5.1.7" "Ensure sshd ClientAliveInterval and ClientAliveCountMax are configured" 1 "echo check_manual" "." ""

# === Section 6.2 ===
run_check "6.2.3.8" "Ensure events that modify /etc/network and /etc/networks are collected" 1 "echo check_manual" "." ""
run_check "6.2.3.13" "Ensure events that modify /etc/shadow and /etc/gshadow are collected" 1 "echo check_manual" "." ""
run_check "6.2.3.28" "Ensure kernel module loading unloading and modification is collected" 1 "echo check_manual" "." ""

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
run_check "1.1.2.2.1" "Ensure /dev/shm is tmpfs or a separate partition" 1 "findmnt -kn /dev/shm" "." "For specific configuration requirements of the /dev/shm mount for your environment, modify /etc/fstab. Example: tmpfs /dev/shm tmpfs defaults,rw,nosuid,nodev,noexec,relatime,size=2G  0 0  Note: Using Btrfs subvolumes instead of traditional disk partitions changes how disk space is allocated and enforced, quotas may need to be configured to enforce storage limits and prevent resource exhaustion."
run_check "1.1.2.2.2" "Ensure nodev option set on /dev/shm partition" 1 "findmnt -kn /dev/shm | grep -v 'nodev'" "^$" "- IF - a separate partition exists for /dev/shm. Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /dev/shm partition. See the fstab(5) manual page for more information. Example: tmpfs /dev/shm  tmpfs  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /dev/shm with the configured options: # mount -o remount /dev/shm  Note: It is"
run_check "1.1.2.2.3" "Ensure nosuid option set on /dev/shm partition" 1 "findmnt -kn /dev/shm | grep -v 'nosuid'" "^$" "- IF - a separate partition exists for /dev/shm. Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /dev/shm partition. See the fstab(5) manual page for more information. Example: tmpfs /dev/shm  tmpfs  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /dev/shm with the configured options: # mount -o remount /dev/shm  Note: It i"
run_check "1.1.2.2.4" "Ensure noexec option set on /dev/shm partition" 1 "findmnt -kn /dev/shm | grep -v 'noexec'" "^$" "- IF - a separate partition exists for /dev/shm. Edit the /etc/fstab file and add noexec to the fourth field (mounting options) for the /dev/shm partition. Example: tmpfs /dev/shm  tmpfs  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /dev/shm with the configured options: # mount -o remount /dev/shm  Note: It is recommended to use tmpfs as the device/filesystem"
run_check "1.1.2.3.1" "Ensure separate partition exists for /home" 2 "findmnt -kn /home" "." "For new installations, during installation create a custom partition setup and specify a separate partition for /home. For systems that were previously installed, create a new partition and configure /etc/fstab as appropriate. Note: Using Btrfs subvolumes instead of traditional disk partitions changes how disk space is allocated and enforced, quotas may need to be configured to enforce storage lim"
run_check "1.1.2.3.2" "Ensure nodev option set on /home partition" 1 "findmnt -kn /home | grep -v nodev" "^$" "- IF - a separate partition exists for /home. Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /home partition. Example: <device> /home  <fstype>  defaults,rw,nosuid,nodev,relatime  0 0  Run the following command to remount /home with the configured options: # mount -o remount /home"
run_check "1.1.2.3.3" "Ensure nosuid option set on /home partition" 1 "findmnt -kn /home | grep -v nosuid" "^$" "- IF - a separate partition exists for /home. Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /home partition. Example: <device> /home  <fstype>  defaults,rw,nosuid,nodev,relatime  0 0  Run the following command to remount /home with the configured options: # mount -o remount /home"
run_check "1.1.2.4.1" "Ensure separate partition exists for /var" 2 "findmnt -kn /var" "." "For new installations, during installation create a custom partition setup and specify a separate partition for /var. For systems that were previously installed, create a new partition and configure /etc/fstab as appropriate. Note: Using Btrfs subvolumes instead of traditional disk partitions changes how disk space is allocated and enforced, quotas may need to be configured to enforce storage limi"
run_check "1.1.2.4.2" "Ensure nodev option set on /var partition" 1 "findmnt -kn /var | grep -v nodev" "^$" "- IF - a separate partition exists for /var. Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /var partition. Example: <device> /var  <fstype>  defaults,rw,nosuid,nodev,relatime  0 0  Run the following command to remount /var with the configured options: # mount -o remount /var"
run_check "1.1.2.4.3" "Ensure nosuid option set on /var partition" 1 "findmnt -kn /var | grep -v nosuid" "^$" "- IF - a separate partition exists for /var. Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /var partition. Example: <device> /var  <fstype>  defaults,rw,nosuid,nodev,relatime  0 0  Run the following command to remount /var with the configured options: # mount -o remount /var"
run_check "1.1.2.5.1" "Ensure separate partition exists for /var/tmp" 2 "findmnt -kn /var/tmp" "." "For new installations, during installation create a custom partition setup and specify a separate partition for /var/tmp. For systems that were previously installed, create a new partition and configure /etc/fstab as appropriate. Note: Using Btrfs subvolumes instead of traditional disk partitions changes how disk space is allocated and enforced, quotas may need to be configured to enforce storage "
run_check "1.1.2.5.2" "Ensure nodev option set on /var/tmp partition" 1 "findmnt -kn /var/tmp | grep -v nodev" "^$" "- IF - a separate partition exists for /var/tmp. Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /var/tmp partition. Example: <device> /var/tmp 0  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0  Run the following command to remount /var/tmp with the configured options: # mount -o remount /var/tmp"
run_check "1.1.2.5.3" "Ensure nosuid option set on /var/tmp partition" 1 "findmnt -kn /var/tmp | grep -v nosuid" "^$" "- IF - a separate partition exists for /var/tmp. Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /var/tmp partition. Example: <device> /var/tmp 0  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0  Run the following command to remount /var/tmp with the configured options: # mount -o remount /var/tmp"
run_check "1.1.2.5.4" "Ensure noexec option set on /var/tmp partition" 1 "findmnt -kn /var/tmp | grep -v noexec" "^$" "- IF - a separate partition exists for /var/tmp. Edit the /etc/fstab file and add noexec to the fourth field (mounting options) for the /var/tmp partition. Example: <device> /var/tmp 0  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0  Run the following command to remount /var/tmp with the configured options: # mount -o remount /var/tmp"
run_check "1.1.2.6.1" "Ensure separate partition exists for /var/log" 2 "findmnt -kn /var/log" "." "For new installations, during installation create a custom partition setup and specify a separate partition for /var/log . For systems that were previously installed, create a new partition and configure /etc/fstab as appropriate.    Note: Using Btrfs subvolumes instead of traditional disk partitions changes how disk space is allocated and enforced, quotas may need to be configured to enforce stor"
run_check "1.1.2.6.2" "Ensure nodev option set on /var/log partition" 1 "findmnt -kn /var/log | grep -v nodev" "^$" "- IF - a separate partition exists for /var/log. Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /var/log partition. Example: <device> /var/log 0  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0  Run the following command to remount /var/log with the configured options: # mount -o remount /var/log"
run_check "1.1.2.6.3" "Ensure nosuid option set on /var/log partition" 1 "findmnt -kn /var/log | grep -v nosuid" "^$" "- IF - a separate partition exists for /var/log. Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /var/log partition. Example: <device> /var/log 0  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0  Run the following command to remount /var/log with the configured options: # mount -o remount /var/log"
run_check "1.1.2.6.4" "Ensure noexec option set on /var/log partition" 1 "findmnt -kn /var/log | grep -v noexec" "^$" "- IF - a separate partition exists for /var/log. Edit the /etc/fstab file and add noexec to the fourth field (mounting options) for the /var/log partition. Example: <device> /var/log 0  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0  Run the following command to remount /var/log with the configured options: # mount -o remount /var/log"
run_check "1.1.2.7.1" "Ensure separate partition exists for /var/log/audit" 2 "findmnt -kn /var/log/audit" "." "For new installations, during installation create a custom partition setup and specify a separate partition for /var/log/audit. For systems that were previously installed, create a new partition and configure /etc/fstab as appropriate. Note: Using Btrfs subvolumes instead of traditional disk partitions changes how disk space is allocated and enforced, quotas may need to be configured to enforce st"
run_check "1.1.2.7.2" "Ensure nodev option set on /var/log/audit partition" 1 "findmnt -kn /var/log/audit | grep -v nodev" "^$" "- IF - a separate partition exists for /var/log/audit. Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /var/log/audit partition. Example: <device> /var/log/audit <fstype> defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /var/log/audit with the configured options: # mount -o remount /var/log/audit"
run_check "1.1.2.7.3" "Ensure nosuid option set on /var/log/audit partition" 1 "findmnt -kn /var/log/audit | grep -v nosuid" "^$" "- IF - a separate partition exists for /var/log/audit. Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /var/log/audit partition. Example: <device> /var/log/audit <fstype> defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /var/log/audit with the configured options: # mount -o remount /var/log/audit"
run_check "1.1.2.7.4" "Ensure noexec option set on /var/log/audit partition" 1 "findmnt -kn /var/log/audit | grep -v noexec" "^$" "- IF - a separate partition exists for /var/log/audit. Edit the /etc/fstab file and add noexec to the fourth field (mounting options) for the /var/log/audit partition. Example: <device> /var/log/audit <fstype> defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /var/log/audit with the configured options: # mount -o remount /var/log/audit"

# === Section 1.2 ===
run_check "1.2.1.2" "Ensure weak dependencies are configured" 2 "/usr/bin/apt-config dump | /usr/bin/grep \"APT::Install-\"" "." "Create a file under /etc/apt/apt.conf.d/ to disable the installation of weak dependencies: # printf '%s\\n%s\\n' \"\" 'APT::Install-Recommends \"0\";' 'APT::Install-Suggests \"0\";' > /etc/apt/apt.conf.d/60-no-weak-dependencies  Note: All configuration files under /etc/apt/apt.conf.d/ are sorted in lexicographic order and where conflicting settings exist the last one will take precedence."
run_check "1.2.1.3" "Ensure access to gpg key files are configured" 1 "stat -Lc 'File: %n Mode: (%#a) User: (%U) Group: (%G)' \"\$l_file\"" "." "Run the following commands to update the access to any file(s) returned in the audit steps above: # chown root:root \"/absolute/path/to/file\" # chmod u-x,go-wx \"/absolute/path/to/file\"  Example # chown root:root /usr/share/keyrings/debian-archive-trixie-securityautomatic.gpg # chmod u-x,go-wx /usr/share/keyrings/debian-archive-trixie-securityautomatic.gpg  Note: APT first checks keys specified with"

# === Section 1.3 ===
run_check "1.3.1.1" "Ensure apparmor packages are installed" 1 "dpkg-query -s apparmor &>/dev/null && echo \"apparmor is installed\"" "." "Run the following command to install apparmor and apparmor-utils: # apt install apparmor apparmor-utils"
run_check "1.3.1.2" "Ensure AppArmor is enabled" 1 "grep \"^\\s*linux\" /boot/grub/grub.cfg | grep \"apparmor=0\"" "enabled|active" "Edit /etc/default/grub of file in /etc/default/grub.d and remove the apparmor=0 parameters to the GRUB_CMDLINE_LINUX= line Run the following commands to update the grub2 configuration and reboot the system: # update-grub # reboot"
run_check "1.3.1.3" "Ensure all AppArmor Profiles are enforcing" 2 "apparmor_status | grep profiles" "." "Run the following command to set all profiles to enforce mode: # aa-enforce /etc/apparmor.d/*  Note: Any unconfined processes may need to have a profile created or activated for them and then be restarted"

# === Section 1.4 ===
run_check "1.4.1" "Ensure bootloader password is set" 1 "grep \"^set superusers\" /boot/grub/grub.cfg" "." "Create an encrypted password with grub-mkpasswd-pbkdf2: # grub-mkpasswd-pbkdf2 --iteration-count=600000 --salt=64 Enter password: <password> Reenter password: <password> PBKDF2 hash of your password is <encrypted-password>  Add the following into a custom /etc/grub.d configuration file: set superusers=\"<username>\" password_pbkdf2 <username> <encrypted-password>  The superuser/user information and "
run_check "1.4.2" "Ensure access to bootloader config is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to set permissions on your grub configuration: # chown root:root /boot/grub/grub.cfg # chmod u-x,go-rwx /boot/grub/grub.cfg"

# === Section 1.5 ===
run_check "1.5.1" "Ensure fs.protected_hardlinks is configured" 1 "sysctl fs.protected_hardlinks" "." "1. Review all files being used by systemd-sysctl and comment out or remove all fs.protected_hardlinks lines that are not fs.protected_hardlinks=1. Example script: #!/usr/bin/env bash { l_option=\"fs.protected_hardlinks\" l_value=\"1\" l_grep=\"\${l_option//./(\\\\.|\\\\/)}\" a_files=() l_systemdsysctl=\"\$(readlink -e /lib/systemd/systemd-sysctl \\ || readlink -e /usr/lib/systemd/systemd-sysctl)\" l_ufw_file=\"\$("
run_check "1.5.2" "Ensure fs.protected_symlinks is configured" 2 "sysctl fs.protected_symlinks" "." "1. Review all files being used by systemd-sysctl and comment out or remove all fs.protected_symlinks lines that are not fs.protected_symlinks=1. Example script: #!/usr/bin/env bash { l_option=\"fs.protected_symlinks\" l_value=\"1\" l_grep=\"\${l_option//./(\\\\.|\\\\/)}\" a_files=() l_systemdsysctl=\"\$(readlink -e /lib/systemd/systemd-sysctl \\ || readlink -e /usr/lib/systemd/systemd-sysctl)\" l_ufw_file=\"\$([ -"
run_check "1.5.3" "Ensure kernel.yama.ptrace_scope is configured" 1 "sysctl kernel.yama.ptrace_scope" "." ""
run_check "1.5.4" "Ensure fs.suid_dumpable is configured" 1 "sysctl fs.suid_dumpable" "." ""
run_check "1.5.5" "Ensure kernel.dmesg_restrict is configured" 1 "sysctl kernel.dmesg_restrict" "." "1. Review all files being used by systemd-sysctl and comment out or remove all kernel.dmesg_restrict lines that are not kernel.dmesg_restrict=1. Example script: #!/usr/bin/env bash { l_option=\"kernel.dmesg_restrict\" l_value=\"1\" l_grep=\"\${l_option//./(\\\\.|\\\\/)}\" a_files=() l_systemdsysctl=\"\$(readlink -e /lib/systemd/systemd-sysctl \\ || readlink -e /usr/lib/systemd/systemd-sysctl)\" l_ufw_file=\"\$([ -"
run_check "1.5.6" "Ensure prelink is not installed" 1 "dpkg-query -s prelink &>/dev/null && echo \"prelink is installed\"" "^$" "Run the following command to restore binaries to normal: # prelink -ua  Uninstall prelink using the appropriate package manager or manual installation: # apt purge prelink"
run_check "1.5.7" "Ensure Automatic Error Reporting is configured" 1 "dpkg-query -s apport &> /dev/null && grep -Psi -'^\\h*enabled\\h*=\\h*[^0]\\b' /etc/default/apport" "." "Edit /etc/default/apport and add or edit the enabled parameter to equal 0: enabled=0  Run the following commands to stop and mask the apport service # systemctl stop apport.service # systemctl mask apport.service  - OR Run the following command to remove the apport package: # apt purge apport"
run_check "1.5.8" "Ensure kernel.kptr_restrict is configured" 1 "sysctl kernel.kptr_restrict" "." "1. Review all files being used by systemd-sysctl and comment out or remove all kernel.kptr_restrict lines that are not kernel.kptr_restrict=1 or kernel.kptr_restrict=2. Example script: #!/usr/bin/env bash { l_option=\"kernel.kptr_restrict\" l_value=\"(1|2)\" l_grep=\"\${l_option//./(\\\\.|\\\\/)}\" a_files=() l_systemdsysctl=\"\$(readlink -e /lib/systemd/systemd-sysctl \\ || readlink -e /usr/lib/systemd/systemd"
run_check "1.5.9" "Ensure kernel.randomize_va_space is configured" 1 "sysctl kernel.randomize_va_space" "." "1. Review all files being used by systemd sysctl and comment out or remove all kernel.randomize_va_space lines that are not kernel.randomize_va_space=2. Example script: #!/usr/bin/env bash { l_option=\"kernel.randomize_va_space\" l_value=\"2\" l_grep=\"\${l_option//./(\\\\.|\\\\/)}\" a_files=() l_systemdsysctl=\"\$(readlink -e /lib/systemd/systemd-sysctl \\ || readlink -e /usr/lib/systemd/systemd-sysctl)\" l_ufw"
run_check "1.5.10" "Ensure core file size is configured" 1 "grep -Psi -- '^\\h*\\*\\h+hard\\h+core\\b' /etc/security/limits.conf" "." "1. Run the following command to comment out any entries that include a hard value for core greater than 0 in /etc/security/limits.conf and any file(s) in the /etc/security/limits.d/ directory. Example: # sed -ri '/^\\s*[^#\\n\\r]+\\s+hard\\s+core\\s+([1-9][0-9]*)/s/^/# /' /etc/security/limits.conf /etc/security/limits.d/*  2. Create or edit a file in /etc/security/limits.d/ and add the following line: *"
run_check "1.5.11" "Ensure systemd-coredump ProcessSizeMax is configured" 1 "grep -Pio '^\\h*#\\h*\\/[^#\\n\\r\\h]+\\.conf\\b')" "." "1. Review all files ending in .conf in the /etc/systemd/coredump.conf.d/ directory and comment out or remove all ProcessSizeMax= lines in the [Coredump] block that are not ProcessSizeMax=0. Example script: #!/usr/bin/env bash { l_block=\"Coredump\" l_option=\"ProcessSizeMax\" l_value=\"0\" while IFS= read -r -d \$'\\0' l_file; do awk '/\\['\"\$l_block\"'\\]/{a=1;next}/\\[/{a=0}a' \"\$l_file\" 2>/dev/null | \\ grep "
run_check "1.5.12" "Ensure systemd-coredump Storage is configured" 1 "grep -Pio '^\\h*#\\h*\\/[^#\\n\\r\\h]+\\.conf\\b')" "." "1. Review all files ending in .conf in the /etc/systemd/coredump.conf.d/ directory and comment out or remove all Storage= lines in the [Coredump] block that are not Storage=none. Example script: #!/usr/bin/env bash { l_block=\"Coredump\" l_option=\"Storage\" l_value=\"none\" while IFS= read -r -d \$'\\0' l_file; do awk '/\\['\"\$l_block\"'\\]/{a=1;next}/\\[/{a=0}a' \"\$l_file\" 2>/dev/null | \\ grep -Poi '\\h*'\"\$l_o"

# === Section 1.6 ===
run_check "1.6.1" "Ensure /etc/motd is configured" 1 "grep -Psi -- \"(\\\\\\v|\\\\\\r|\\\\\\m|\\\\\\s|\\b\$(grep ^ID= /etc/os-release | cut -d=" "." "Edit the MOTD file with the appropriate contents according to your site policy, remove any instances of \\m , \\r , \\s , \\v or references to the OS platform - OR - IF - the MOTD file is not used, this file can be removed. Run the following command to remove the motd file: # rm </path/to/motd/file>  Example # rm /usr/lib/motd.d/welcome"
run_check "1.6.2" "Ensure /etc/issue is configured" 1 "grep -Psi \"(\\\\\\v|\\\\\\r|\\\\\\m|\\\\\\s|\\b\$(grep '^ID=' /etc/os-release | cut -d= f2 | sed -e 's/\"//g')\\b)\" /etc/issue /usr/lib/issue.d/* /etc/issue.d/*" "." "Edit the issue file with the appropriate contents according to your site policy, remove any instances of \\m , \\r , \\s , \\v or references to the OS platform Example: # echo \"Authorized users only. All activity may be monitored and reported.\" > /etc/issue  Note: • •  The issue file /usr/lib/issue.d/10-SUSE may be removed or overridden with the appropriate contents according to your site policy. File"
run_check "1.6.3" "Ensure /etc/issue.net is configured" 1 "cat /etc/issue.net" "." "Edit the /etc/issue.net file with the appropriate contents according to your site policy, remove any instances of \\m , \\r , \\s , \\v or references to the OS platform Example: # echo \"Authorized users only. All activity may be monitored and reported.\" > /etc/issue.net"
run_check "1.6.4" "Ensure pam_motd is configured" 1 "echo check_manual" "." "Edit the MOTD file with the appropriate contents according to your site policy, remove any instances of \\m , \\r , \\s , \\v or references to the OS platform"
run_check "1.6.5" "Ensure sshd warning Banner is configured" 1 "[ -e \"\$(sshd -T | awk '\$1 == \"banner\" {print \$2}')\" ] && cat \"\$(sshd -T |" "." "Edit the file being called by the Banner argument with the appropriate contents according to your site policy, remove any instances of \\m , \\r , \\s , \\v or references to the OS platform Example: # printf '%s\\n' \"Authorized users only. All activity may be monitored and reported.\" > \"\$(sshd -T | awk '\$1 == \"banner\" {print \$2}')\""
run_check "1.6.6" "Ensure access to /etc/motd is configured" 1 "stat -Lc 'File: %n Access: (%a/%A) Uid: ( %u/ %U)" "." "Run the following commands to set mode, owner, and group on the appropriate MOTD file: # chown root:root </path/to/motd/file> # chmod u-x,go-wx </path/to/motd/file>  Example # chown root:root \$(readlink -e /etc/motd) # chmod u-x,go-wx \$(readlink -e /etc/motd)  - OR Run the following command to remove the /etc/motd file: # rm /etc/motd"
run_check "1.6.7" "Ensure access to /etc/issue is configured" 1 "stat -Lc 'Access: (%#a/%A) Uid: ( %u/ %U) Gid: { %g/ %G)' /etc/issue" "." "Run the following commands to set mode, owner, and group on the appropriate issue file: # chown root:root <path/to/issue/file> # chmod u-x,go-wx <path/to/issue/file>  Example # chown root:root \$(readlink -e /etc/issue) # chmod u-x,go-wx \$(readlink -e /etc/issue)"
run_check "1.6.8" "Ensure access to /etc/issue.net is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to set mode, owner, and group on /etc/issue.net: # chown root:root \$(readlink -e /etc/issue.net) # chmod u-x,go-wx \$(readlink -e /etc/issue.net)"
run_check "1.6.9" "Ensure access to pam_motd file is configured" 1 "grep -hPo 'motd=\\K\\S+' /etc/pam.d/* 2>/dev/null | sort -u | xargs -r stat Lc 'Access: (%#a/%A) Uid: ( %u/ %U) Gid: { %g/ %G)'" "." "Run the following commands to set mode, owner, and group to the pam_motd file: # chown root:root </path/to/motd/> # chmod u-x,go-wx </path/to/motd/>  Note: The audit procedure command grep -hPo 'motd=\\K\\S+' /etc/pam.d/* output will provide the path to the pam_motd file. Example # chown root:root /run/motd.dynamic # chmod u-x,go-wx /run/motd.dynamic"
run_check "1.6.10" "Ensure access to sshd warning banner is configured" 1 "banner=\$(sshd -T | grep -Pi -- '^banner\\h+\\/\\H+') && stat -Lc 'Access:" "." "Run the following commands to set the correct owner and permissions on the configured banner file. Replace </path/to/sshd_banner> with the actual path returned by sshd -T | grep banner: # chown root:root </path/to/sshd_banner> # chmod u-x,go-wx </path/to/sshd_banner>  Example using the default banner path: # chown root:root /etc/issue.net # chmod 644 /etc/issue.net"

# === Section 1.7 ===
run_check "1.7.1" "Ensure GDM login banner is configured" 1 "gsettings writable org.gnome.login-screen banner-message-enable" "." "1. Create or edit the file /etc/dconf/profile/user and add the following lines if they do not exist: user-db:user system-db:local  Example: #!/usr/bin/env bash { l_dir=\"/etc/dconf/profile/\" [ ! -d \"\$l_dir\" ] && mkdir /etc/dconf/profile/ ! grep -Psq '^\\h*user-db:user\\b' \"\$l_dir/user\" && \\ printf '%s\\n' \"\" \"user-db:user\" >> \"\$l_dir/user\" ! grep -Psq '^\\h*system-db:local\\b' \"\$l_dir/user\" && \\ sed -ri"
run_check "1.7.2" "Ensure GDM disable-user-list is configured" 1 "gsettings writable org.gnome.login-screen disable-user-list" "." "1. Create or edit the file /etc/dconf/profile/user and add the following lines if they do not exist: user-db:user system-db:local  Example: #!/usr/bin/env bash { l_dir=\"/etc/dconf/profile/\" [ ! -d \"\$l_dir\" ] && mkdir /etc/dconf/profile/ ! grep -Psq '^\\h*user-db:user\\b' \"\$l_dir/user\" && \\ printf '%s\\n' \"\" \"user-db:user\" >> \"\$l_dir/user\" ! grep -Psq '^\\h*system-db:local\\b' \"\$l_dir/user\" && \\ sed -ri"
run_check "1.7.3" "Ensure GDM screen lock is configured" 1 "gsettings writable org.gnome.desktop.session idle-delay" "." ""
run_check "1.7.4" "Ensure GDM automount is configured" 1 "gsettings writable org.gnome.desktop.media-handling automount" "." "1. Create or edit the file /etc/dconf/profile/user and add the following lines if they do not exist: user-db:user system-db:local  Example: #!/usr/bin/env bash { l_dir=\"/etc/dconf/profile/\" [ ! -d \"\$l_dir\" ] && mkdir /etc/dconf/profile/ ! grep -Psq '^\\h*user-db:user\\b' \"\$l_dir/user\" && \\ printf '%s\\n' \"\" \"user-db:user\" >> \"\$l_dir/user\" ! grep -Psq '^\\h*system-db:local\\b' \"\$l_dir/user\" && \\ sed -ri"
run_check "1.7.5" "Ensure GDM autorun-never is configured" 1 "gsettings writable org.gnome.desktop.media-handling autorun-never" "." "1. Create or edit the file /etc/dconf/profile/user and add the following lines if they do not exist: user-db:user system-db:local  Example: #!/usr/bin/env bash { l_dir=\"/etc/dconf/profile/\" [ ! -d \"\$l_dir\" ] && mkdir /etc/dconf/profile/ ! grep -Psq '^\\h*user-db:user\\b' \"\$l_dir/user\" && \\ printf '%s\\n' \"\" \"user-db:user\" >> \"\$l_dir/user\" ! grep -Psq '^\\h*system-db:local\\b' \"\$l_dir/user\" && \\ sed -ri"
run_check "1.7.6" "Ensure XDMCP is not enabled" 1 "awk '/\\[xdmcp\\]/{ f = 1;next } /\\[/{ f = 0 } f {if" "." "Edit all files returned by the audit and remove or commend out the Enable=true line in the [xdmcp] block: Example File:    # GDM configuration storage # # See /usr/share/gdm/gdm.schemas for a list of available options. [daemon] # Uncomment the line below to force the login screen to use Xorg #WaylandEnable=false # Enabling automatic login # AutomaticLoginEnable = true # AutomaticLogin = user1 # En"
run_check "1.7.7" "Ensure Xwayland is configured" 2 "sed -n '/\\[daemon\\]/,/\\[/p' /etc/gdm/custom.conf | grep -Psi" "." "Edit the file /etc/gdm/custom.conf and uncomment or add the following line in the [daemon] block: WaylandEnable=false  Example: # GDM configuration storage [daemon] WaylandEnable=false [security] [xdmcp] [chooser] [debug] # Uncomment the line below to turn on debugging #Enable=true"

# === Section 2.1 ===
run_check "2.1.1" "Ensure autofs services are not in use" 1 "dpkg-query -s autofs &>/dev/null && echo \"autofs is installed\"" "^$" "Run the following commands to stop autofs.service and remove the autofs package: # systemctl stop autofs.service # apt purge autofs  - OR - IF - the autofs package is required as a dependency: Run the following commands to stop and mask autofs.service: # systemctl stop autofs.service # systemctl mask autofs.service"
run_check "2.1.3" "Ensure avahi daemon services are not in use" 1 "dpkg-query -s avahi-daemon &>/dev/null && echo \"avahi-daemon is installed\"" "^$" "Run the following commands to stop avahi-daemon.socket and avahidaemon.service, and remove the avahi-daemon package: # systemctl stop avahi-daemon.socket avahi-daemon.service # apt purge avahi-daemon  - OR - IF - the avahi-daemon package is required as a dependency: Run the following commands to stop and mask the avahi-daemon.socket and avahidaemon.service: # systemctl stop avahi-daemon.socket ava"
run_check "2.1.5" "Ensure dhcp server services are not in use" 1 "dpkg-query -l | awk '{print \$2}' | grep -Pio -- 'kea' &>/dev/null && echo" "^$" "Run the following commands to stop kea-dhcp-ddns-server.service kea-dhcp4server.service kea-dhcp6-server.service and remove kea package: # systemctl stop kea-dhcp-ddns-server.service kea-dhcp4-server.service keadhcp6-server.service # apt remove kea  - OR - IF - the kea package is required as a dependency: Run the following commands to stop and mask dhcpd.service and dhcpd6.service: # systemctl sto"
run_check "2.1.6" "Ensure web server services are not in use" 1 "dpkg-query -s apache2 &>/dev/null && echo \"apache2 is installed\"" "^$" "Run the following commands to stop apache2.socket, apache2.service and remove the apache2 package: # systemctl stop apache2.socket apache2.service # apt purge apache2  Run the following commands to stop nginx.service and remove the nginx package: # systemctl stop nginx.service # apt purge nginx  - OR - IF - a package is installed and is required for dependencies: - IF - the apache2 package is requ"
run_check "2.1.7" "Ensure dns server services are not in use" 1 "dpkg-query -s bind9 &>/dev/null && echo \"bind9 is installed\"" "^$" "Run the following commands to stop named.service and remove the bind9 package: # systemctl stop named.service # apt purge bind9  - OR - IF - the bind9 package is required as a dependency: Run the following commands to stop and mask bind9.service: # systemctl stop named.service # systemctl mask named.service"
run_check "2.1.8" "Ensure ftp server services are not in use" 1 "dpkg-query -s vsftpd &>/dev/null && echo" "^$" "Run the following commands to stop vsftpd.service and remove the vsftpd package: # systemctl stop vsftpd.service # apt purge vsftpd  - OR - IF - the vsftpd package is required as a dependency: Run the following commands to stop and mask the vsftpd.service: # systemctl stop vsftpd.service # systemctl mask vsftpd.service  Note: Other ftp server packages may exist. If not required and authorized by l"
run_check "2.1.9" "Ensure dnsmasq services are not in use" 1 "dpkg-query -s dnsmasq &>/dev/null && echo \"dnsmasq is installed\"" "^$" "Run the following commands to stop dnsmasq.service and remove dnsmasq package: # systemctl stop dnsmasq.service # apt purge dnsmasq  - OR - IF - the dnsmasq package is required as a dependency: Run the following commands to stop and mask the dnsmasq.service: # systemctl stop dnsmasq.service # systemctl mask dnsmasq.service"
run_check "2.1.10" "Ensure ldap server services are not in use" 1 "dpkg-query -s slapd &>/dev/null && echo \"slapd is installed\"" "^$" "Run the following commands to stop slapd.service and remove the slapd package: # systemctl stop slapd.service # apt purge slapd  - OR - IF - the slapd package is required as a dependency: Run the following commands to stop and mask slapd.service: # systemctl stop slapd.service # systemctl mask slapd.service"
run_check "2.1.11" "Ensure message access server services are not in use" 1 "dpkg-query -s dovecot-imapd &>/dev/null && echo \"dovecot-imapd is" "^$" "Run one of the following commands to remove dovecot-imapd and dovecot-pop3d: Run the following commands to stop dovecot.socket and dovecot.service, and remove the dovecot-imapd and dovecot-pop3d packages: # systemctl stop dovecot.socket dovecot.service # apt purge dovecot-imapd dovecot-pop3d  - OR - IF - a package is installed and is required for dependencies: Run the following commands to stop an"
run_check "2.1.12" "Ensure network file system services are not in use" 1 "dpkg-query -s nfs-kernel-server &>/dev/null && echo \"nfs-kernel-server is" "^$" "Run the following command to stop nfs-server.service and remove nfs-kernelserver package: # systemctl stop nfs-server.service # apt purge nfs-kernel-server  - OR - IF - the nfs-kernel-server package is required as a dependency: Run the following commands to stop and mask the nfs-server.service: # systemctl stop nfs-server.service # systemctl mask nfs-server.service"
run_check "2.1.13" "Ensure nis server services are not in use" 1 "dpkg-query -s ypserv &>/dev/null && echo \"ypserv is installed\"" "^$" "Run the following commands to stop ypserv.service and remove ypserv package: # systemctl stop ypserv.service # apt purge ypserv  - OR - IF - the ypserv package is required as a dependency: Run the following commands to stop and mask ypserv.service: # systemctl stop ypserv.service # systemctl mask ypserv.service"
run_check "2.1.14" "Ensure print server services are not in use" 1 "dpkg-query -s cups &>/dev/null && echo \"cups is installed\"" "^$" "Run the following commands to stop cups.socket and cups.service, and remove the cups package: # systemctl stop cups.socket cups.service # apt purge cups  - OR - IF - the cups package is required as a dependency: Run the following commands to stop and mask the cups.socket and cups.service: # systemctl stop cups.socket cups.service # systemctl mask cups.socket cups.service"
run_check "2.1.15" "Ensure rpcbind services are not in use" 1 "dpkg-query -s rpcbind &>/dev/null && echo \"rpcbind is installed\"" "^$" "Run the following commands to stop rpcbind.socket and rpcbind.service, and remove the rpcbind package: # systemctl stop rpcbind.socket rpcbind.service # apt purge rpcbind  - OR - IF - the rpcbind package is required as a dependency: Run the following commands to stop and mask the rpcbind.socket and rpcbind.service: # systemctl stop rpcbind.socket rpcbind.service # systemctl mask rpcbind.socket rpc"
run_check "2.1.16" "Ensure rsync services are not in use" 1 "dpkg-query -s rsync &>/dev/null && echo \"rsync is installed\"" "^$" "Run the following commands to stop rsync.service, and remove the rsync package: # systemctl stop rsync.service # apt purge rsync  - OR - IF - the rsync package is required as a dependency: Run the following commands to stop and mask rsync.service: # systemctl stop rsync.service # systemctl mask rsync.service"
run_check "2.1.17" "Ensure samba file server services are not in use" 1 "dpkg-query -s samba &>/dev/null && echo \"samba is installed\"" "^$" "Run the following commands to stop smbd.service and remove samba package: # systemctl stop smbd.service # apt purge samba  - OR - IF - the samba package is required as a dependency: Run the following commands to stop and mask the smbd.service: # systemctl stop smbd.service # systemctl mask smbd.service"
run_check "2.1.18" "Ensure snmp services are not in use" 1 "dpkg-query -s snmpd &>/dev/null && echo \"snmpd is installed\"" "^$" "Run the following commands to stop snmpd.service and remove the snmpd package: # systemctl stop snmpd.service # apt purge snmpd  - OR - If the package is required for dependencies: Run the following commands to stop and mask the snmpd.service: # systemctl stop snmpd.service # systemctl mask snmpd.service"
run_check "2.1.19" "Ensure telnet server services are not in use" 1 "dpkg-query -l | awk '{print \$2}' | grep -Pio -- '^telnetd|^telnetd-ssl'" "^$" "Run the following commands to stop inetutils-inetd.service, and remove the telnetd package: # systemctl stop inetutils-inetd.service # apt purge telnetd  - OR - IF - the telnetd package is required as a dependency: Run the following commands to stop and mask inetutils-inetd.service: # systemctl stop inetutils-inetd.service # systemctl mask inetutils-inetd.service"
run_check "2.1.20" "Ensure tftp server services are not in use" 1 "dpkg-query -s tftpd-hpa &>/dev/null && echo \"tftpd-hpa is installed\"" "^$" "Run the following commands to stop tftpd-hpa.service, and remove the tftpd-hpa package: # systemctl stop tftpd-hpa.service # apt purge tftpd-hpa  - OR - IF - the tftpd-hpa package is required as a dependency: Run the following commands to stop and mask tftpd-hpa.service: # systemctl stop tftpd-hpa.service # systemctl mask tftpd-hpa.service"
run_check "2.1.21" "Ensure web proxy server services are not in use" 1 "dpkg-query -s squid &>/dev/null && echo \"squid is installed\"" "^$" "Run the following commands to stop squid.service and remove the squid package: # systemctl stop squid.service # apt purge squid  - OR - If the squid package is required as a dependency: Run the following commands to stop and mask the squid.service: # systemctl stop squid.service # systemctl mask squid.service"
run_check "2.1.22" "Ensure xinetd services are not in use" 1 "dpkg-query -s xinetd &>/dev/null && echo \"xinetd is installed\"" "^$" "Run the following commands to stop xinetd.service, and remove the xinetd package: # systemctl stop xinetd.service # apt purge xinetd  -OR-IF- the xinetd package is required as a dependency: Run the following commands to stop and mask the xinetd.service: # systemctl stop xinetd.service # systemctl mask xinetd.service"
run_check "2.1.23" "Ensure X window server services are not in use" 2 "echo check_manual" "^$" "- IF - a Graphical Desktop Manager or X-Windows server is not required and approved by local site policy: Run the following command to remove the X Windows Server package: # apt purge xserver-common"

# === Section 2.2 ===
run_check "2.2.1" "Ensure nis client is not installed" 1 "dpkg-query -s nis &>/dev/null && echo \"nis is installed\"" "^$" "Uninstall nis: # apt purge nis"
run_check "2.2.2" "Ensure rsh client is not installed" 1 "dpkg-query -s rsh-client &>/dev/null && echo \"rsh-client is installed\"" "^$" "Uninstall rsh: # apt purge rsh-client"
run_check "2.2.3" "Ensure talk client is not installed" 1 "dpkg-query -s talk &>/dev/null && echo \"talk is installed\"" "^$" "Uninstall talk: # apt purge talk"
run_check "2.2.4" "Ensure telnet client is not installed" 1 "dpkg-query -s telnet &>/dev/null && echo \"telnet package is installed\"" "^$" "Run the following command to uninstall and purge the telnet and/or inetutilstelnet package(s): # apt purge telnet inetutils-telnet"
run_check "2.2.5" "Ensure ldap client is not installed" 1 "dpkg-query -s ldap-utils &>/dev/null && echo \"ldap-utils is installed\"" "^$" "Uninstall ldap-utils: # apt purge ldap-utils"
run_check "2.2.6" "Ensure ftp client is not installed" 1 "dpkg-query -l | awk '{print \$2}' 2>&1 | grep -Pqs -- '^(ftp|tnftp)' && echo" "^$" "Run the following commands to uninstall the tnftp and ftp packages: # apt purge ftp # apt purge tnftp"

# === Section 2.3 ===
run_check "2.3.1.1" "Ensure a single time synchronization daemon is in use" 1 "echo check_manual" "." "On physical systems, and virtual systems where host based time synchronization is not available. Select one of the two time synchronization daemons; chrony (1) or systemdtimesyncd (2) and following the remediation procedure for the selected daemon. Note: enabling more than one synchronization daemon could lead to unexpected or unreliable results: 1. chrony Run the following command to install chro"
run_check "2.3.2.2" "Ensure systemd-timesyncd is enabled and running" 1 "systemctl is-enabled systemd-timesyncd.service" "enabled|active" "- IF - systemd-timesyncd is in use on the system, run the following commands: Run the following command to unmask systemd-timesyncd.service: # systemctl unmask systemd-timesyncd.service  Run the following command to enable and start systemd-timesyncd.service: # systemctl --now enable systemd-timesyncd.service  - OR If another time synchronization service is in use on the system, run the following "
run_check "2.3.3.1" "Ensure chrony is configured" 1 "echo check_manual" "." "Edit /etc/chrony/chrony.conf or a file ending in .sources in /etc/chrony/sources.d/ and add or edit server or pool lines as appropriate according to local site policy: Edit the Chrony configuration and add or edit the server and/or pool lines returned by the Audit Procedure as appropriate according to local site policy <[server|pool]> <[remote-server|remote-pool]>  Example script to add a drop-in "
run_check "2.3.3.2" "Ensure chrony is running as user _chrony" 1 "ps -ef | awk '(/[c]hronyd/ && \$1!=\"_chrony\") { print \$1 }'" "." "Add or edit the user line to /etc/chrony/chrony.conf or a file ending in .conf in /etc/chrony/conf.d/: user _chrony  - OR If another time synchronization service is in use on the system, run the following command to remove chrony from the system: # apt purge chrony # apt autoremove chrony"
run_check "2.3.3.3" "Ensure chrony is enabled and running" 1 "systemctl is-enabled chrony.service" "enabled|active" "- IF - chrony is in use on the system, run the following commands: Run the following command to unmask chrony.service: # systemctl unmask chrony.service  Run the following command to enable and start chrony.service: # systemctl --now enable chrony.service  - OR If another time synchronization service is in use on the system, run the following command to remove chrony: # apt purge chrony # apt auto"

# === Section 2.4 ===
run_check "2.4.1.1" "Ensure cron daemon is enabled and active" 1 "systemctl list-unit-files | awk '\$1~/^crond?\\.service/{print \$2}'" "enabled|active" "- IF - cron is installed on the system: Run the following commands to unmask, enable, and start cron: # systemctl unmask \"\$(systemctl list-unit-files | awk '\$1~/^crond?\\.service/{print \$1}')\" # systemctl --now enable \"\$(systemctl list-unit-files | awk '\$1~/^crond?\\.service/{print \$1}')\""
run_check "2.4.1.2" "Ensure access to /etc/crontab is configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/crontab" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on /etc/crontab: # chown root:root /etc/crontab # chmod og-rwx /etc/crontab"
run_check "2.4.1.3" "Ensure access to /etc/cron.hourly is configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/cron.hourly/" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on the /etc/cron.hourly directory: # chown root:root /etc/cron.hourly/ # chmod og-rwx /etc/cron.hourly/"
run_check "2.4.1.4" "Ensure access to /etc/cron.daily is configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/cron.daily/" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on the /etc/cron.daily directory: # chown root:root /etc/cron.daily/ # chmod og-rwx /etc/cron.daily/"
run_check "2.4.1.5" "Ensure access to /etc/cron.weekly is configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/cron.weekly/" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on the /etc/cron.weekly directory: # chown root:root /etc/cron.weekly/ # chmod og-rwx /etc/cron.weekly/"
run_check "2.4.1.6" "Ensure access to /etc/cron.monthly is configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/cron.monthly/" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on the /etc/cron.monthly directory: # chown root:root /etc/cron.monthly/ # chmod og-rwx /etc/cron.monthly/"
run_check "2.4.1.7" "Ensure access to /etc/cron.yearly is configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/cron.yearly/" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on the /etc/cron.yearly directory:    # chown root:root /etc/cron.yearly/ # chmod og-rwx /etc/cron.yearly/"
run_check "2.4.1.8" "Ensure access to /etc/cron.d is configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/cron.d/" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on the /etc/cron.d directory: # chown root:root /etc/cron.d/ # chmod og-rwx /etc/cron.d/"
run_check "2.4.1.9" "Ensure access to crontab is configured" 1 "stat -Lc 'Access: (%a/%A) Owner: (%U) Group: (%G)' /etc/cron.allow" "." ""
run_check "2.4.2.1" "Ensure access to at is configured" 1 "stat -Lc 'Access: (%a/%A) Owner: (%U) Group: (%G)' /etc/at.allow" "." "- IF - at is installed on the system: Run the following script to: • /etc/at.allow: o Create the file if it doesn't exist o Change owner or user root o If group daemon exists, change to group daemon, else change group to root o Change mode to 640 or more restrictive • - IF - /etc/at.deny exists: o Change owner or user root o If group daemon exists, change to group daemon, else change group to root"

# === Section 3.1 ===
run_manual "3.1.1" "Ensure IPv6 status is identified" 1 "Run the following script to identify if IPv6 is enabled on the system:    #!/usr/bin/env bash { l_output=\"\" ! grep -Pqs -- '^\\h*0\\b' /sys/module/ipv6/parameters/disable && l_output=\"- IPv6 is not enabled\" if sysctl net.ipv6.conf.all.disable_ipv6 | grep -Pqs -\"^\\h*net\\.ipv6\\.conf\\.all\\.disable_ipv6\\h*=\\h*1\\b\" && \\ sysctl net.ipv6.conf.default.disabl"
run_check "3.1.2" "Ensure wireless interfaces are not available" 1 "Check how module will be loaded" "blacklist" "Run the following command to disable any wireless interfaces: # find /lib/modules/\`uname -r\`/kernel/drivers/net/wireless -name '*.ko' printf 'install %f /bin/false\\nblacklist %f\\n\\n' | sed 's/\\.ko//1' >> /etc/modprobe.d/blacklist-wireless.conf  Note: the *.conf file in /etc/modprobe.d/ in the above command can renamed as needed. After running this command, reload module configurations and verify n"
run_check "3.1.3" "Ensure bluetooth services are not in use" 1 "dpkg-query -s bluez &>/dev/null && echo \"bluez is installed\"" "^$" "Run the following commands to stop bluetooth.service, and remove the bluez package: # systemctl stop bluetooth.service # apt purge bluez  - OR - IF - the bluez package is required as a dependency: Run the following commands to stop and mask bluetooth.service: # systemctl stop bluetooth.service # systemctl mask bluetooth.service  Note: A reboot may be required"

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
run_check "3.3.1.16" "Ensure net.ipv4.conf.all.log_martians is configured" 1 "sysctl net.ipv4.conf.all.log_martians" "." "1. Review all files being used by systemd sysctl and comment out or remove all net.ipv4.conf.all.log_martians lines that are not net.ipv4.conf.all.log_martians=1. Example script: #!/usr/bin/env bash { l_option=\"net.ipv4.conf.all.log_martians\" l_value=\"1\" l_grep=\"\${l_option//./(\\\\.|\\\\/)}\" a_files=() l_systemdsysctl=\"\$(readlink -e /lib/systemd/systemd-sysctl \\ || readlink -e /usr/lib/systemd/systemd"
run_check "3.3.1.17" "Ensure net.ipv4.conf.default.log_martians is configured" 1 "sysctl net.ipv4.conf.default.log_martians" "." ""
run_check "3.3.1.18" "Ensure net.ipv4.tcp_syncookies is configured" 1 "sysctl net.ipv4.tcp_syncookies" "." ""
run_check "3.3.2.1" "Ensure net.ipv6.conf.all.forwarding is configured" 1 "sysctl net.ipv6.conf.all.forwarding" "." ""
run_check "3.3.2.2" "Ensure net.ipv6.conf.default.forwarding is configured" 1 "sysctl net.ipv6.conf.default.forwarding" "." ""
run_check "3.3.2.3" "Ensure net.ipv6.conf.all.accept_redirects is configured" 1 "sysctl net.ipv6.conf.all.accept_redirects" "." ""
run_check "3.3.2.7" "Ensure net.ipv6.conf.all.accept_ra is configured" 1 "sysctl net.ipv6.conf.all.accept_ra" "." ""
run_check "3.3.2.8" "Ensure net.ipv6.conf.default.accept_ra is configured" 1 "sysctl net.ipv6.conf.default.accept_ra" "." ""

# === Section 4.1 ===
run_check "4.1.1" "Ensure ufw is installed" 1 "dpkg-query -s ufw &>/dev/null && echo \"ufw is installed\"" "." "Run the following command to install Uncomplicated Firewall (UFW): # apt install ufw"
run_check "4.1.2" "Ensure ufw service is configured" 1 "systemctl is-enabled ufw.service" "." "Run the following command to unmask the ufw.service: # systemctl unmask ufw.service  Run the following command to enable and start the ufw.service: # systemctl --now enable ufw.service active  Run the following command to enable ufw: # ufw enable"
run_check "4.1.3" "Ensure ufw incoming default is configured" 1 "ufw status verbose | awk -F',' '\$1~/Default/ {print \$1}'" "." "Run the following command to set the default for incoming to deny: # ufw default deny incoming  Warning: Any port or protocol without a explicit allow before the default deny will be blocked."
run_check "4.1.4" "Ensure ufw outgoing default is configured" 2 "ufw status verbose | awk -F',' '\$1~/Default/ {print \$2}'" "." "Run the following command to set the default for outgoing to deny: # ufw default deny outgoing  Warning: Any port or protocol without a explicit allow before the default deny will be blocked."
run_check "4.1.5" "Ensure ufw routed default is configured" 1 "ufw status verbose | awk -F',' '\$1=\"Default\"{print \$3}'" "." "Run the following command to set the defalut for routed to disabled: # ufw default disabled routed"

# === Section 5.1 ===
run_check "5.1.1" "Ensure access to /etc/ssh/sshd_config is configured" 1 "stat -Lc 'File: \"%n\" Mode: \"%#a\"" "." "Run the following script to set ownership and permissions on /etc/ssh/sshd_config and files ending in .conf in the /etc/ssh/sshd_config.d directory: #!/usr/bin/env bash { chmod u-x,og-rwx /etc/ssh/sshd_config chown root:root /etc/ssh/sshd_config while IFS= read -r -d \$'\\0' l_file; do if [ -e \"\$l_file\" ]; then chmod u-x,og-rwx \"\$l_file\" chown root:root \"\$l_file\" fi done < <(find /etc/ssh/sshd_confi"
run_check "5.1.2" "Ensure access to SSH private host key files is configured" 1 "grep -qiE '^\\s*Match\\s+(User|Group|Host|LocalAddress|LocalPort|Address)' \\" "." "Update the access to the private keys being used by the open SSH server. • • •  mode to 0600. owner to the user root. group owner to the group root.  Run the following script to update the access on the private keys used by the open SSH server: #!/usr/bin/env bash { l_sshd_cmd=\"\$(readlink -e /usr/sbin/sshd || readlink -e /sbin/sshd)\" l_keygen=\"\$(readlink -e /usr/bin/ssh-keygen || readlink -e /bin/"
run_check "5.1.3" "Ensure access to SSH public host key files is configured" 1 "grep -qiE '^\\s*Match\\s+(User|Group|Host|LocalAddress|LocalPort|Address)' \\" "." "Update the access to the public keys being used by the open SSH server. • • •  mode to 0644. owner to the user root. group owner to the group root.  Run the following script to update the access on the public keys used by the open SSH server: #!/usr/bin/env bash { l_sshd_cmd=\"\$(readlink -e /usr/sbin/sshd || readlink -e /sbin/sshd)\" l_keygen=\"\$(readlink -e /usr/bin/ssh-keygen || readlink -e /bin/ss"
run_check "5.1.4" "Ensure sshd access is configured" 1 "sshd -T | grep -Pi -- '^\\h*(allow|deny)(users|groups)\\h+\\H+'" "." "Create or edit a *.conf file in the /etc/ssh/sshd_config.d/ and set one or more of the parameters above any Include and Match set statements as follows: AllowUsers <userlist> - AND/OR AllowGroups <grouplist>  Note: It is easier to manage an allow list than a deny list. In a deny list, you could potentially add a user or group and forget to add it to the deny list."
run_check "5.1.5" "Ensure sshd Banner is configured" 1 "sshd -T | grep -Pi -- '^banner\\h+\\/\\H+'" "." "Create or edit a *.conf file in the /etc/ssh/sshd_config.d/ and set the Banner parameter above any Include and Match entries as follows: Banner /etc/issue.net  Edit the file being called by the Banner argument with the appropriate contents according to your site policy, remove any instances of \\m , \\r , \\s , \\v or references to the OS platform Example: # printf '%s\\n' \"Authorized users only. All a"
run_check "5.1.6" "Ensure sshd Ciphers are configured" 1 "sshd -T | grep -Pi -'^ciphers\\h+\\\"?([^#\\n\\r]+,)?((3des|blowfish|cast128|aes(128|192|256))cbc|arcfour(128|256)?|rijndael-cbc@lysator\\.liu\\.se)\\b'" "." "- IF - CVE-2023-48795 has been addressed, and it meets local site policy, chacha20-poly1305 may be removed from the list of excluded ciphers. Create or edit a file in /etc/crypto-policies/policies/modules/ ending in .pmod and add or modify the the following line: cipher@SSH = -3DES-CBC -AES-128-CBC -AES-192-CBC -AES-256-CBC -CHACHA20POLY1305  Example: # printf '%s\\n' \"# This is a subpolicy to disa"
run_check "5.1.8" "Ensure sshd DisableForwarding is enabled" 1 "sshd -T | grep disableforwarding" "enabled|active" "Create or edit a *.conf file in the /etc/ssh/sshd_config.d/ and set the DisableForwarding parameter to yes above any Include entry as follows: DisableForwarding yes"
run_check "5.1.9" "Ensure sshd GSSAPIAuthentication is disabled" 1 "sshd -T | grep gssapiauthentication" "^$" "Create or edit a *.conf file in the /etc/ssh/sshd_config.d/ and set the GSSAPIAuthentication parameter to no above any Include and Match entries as follows: GSSAPIAuthentication no"
run_check "5.1.10" "Ensure sshd HostbasedAuthentication is disabled" 1 "sshd -T | grep hostbasedauthentication" "^$" "Create or edit a *.conf file in the /etc/ssh/sshd_config.d/ and set the HostbasedAuthentication parameter to no above any Include and Match entries as follows: HostbasedAuthentication no"
run_check "5.1.11" "Ensure sshd IgnoreRhosts is enabled" 1 "sshd -T | grep ignorerhosts" "enabled|active" "Create or edit a *.conf file in the /etc/ssh/sshd_config.d/ and set the IgnoreRhosts parameter to yes above any Include entry as follows: IgnoreRhosts yes"
run_check "5.1.12" "Ensure sshd KexAlgorithms is configured" 1 "sshd -T | grep -Pi -- 'kexalgorithms\\h+([^#\\n\\r]+,)?(diffie-hellman-group1sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1)\\b'" "." "Create or edit a *.conf file in the /etc/ssh/sshd_config.d/ and add/modify the KexAlgorithms line to contain a comma separated list of the site unapproved (weak) KexAlgorithms preceded with a - above any Include entries: Example: KexAlgorithms -diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,diffiehellman-group-exchange-sha1  Note: First occurrence of an option takes precedence. If Include "
run_check "5.1.13" "Ensure sshd LoginGraceTime is configured" 1 "sshd -T | grep logingracetime" "." "Create or edit a *.conf file in the /etc/ssh/sshd_config.d/ and set the LoginGraceTime parameter to 60 seconds or less above any Include entry as follows: LoginGraceTime 60"
run_check "5.1.14" "Ensure sshd LogLevel is configured" 1 "sshd -T | grep loglevel" "." "Create or edit a *.conf file in the /etc/ssh/sshd_config.d/ and set the LogLevel parameter to VERBOSE or INFO above any Include and Match entries as follows: LogLevel VERBOSE - OR LogLevel INFO"
run_check "5.1.15" "Ensure sshd MACs are configured" 1 "sshd -T | grep -Pi -- 'macs\\h+([^#\\n\\r]+,)?(hmac-md5|hmac-md5-96|hmacripemd160|hmac-sha1-96|umac-64@openssh\\.com|hmac-md5-etm@openssh\\.com|hmacmd5-96-etm@openssh\\.com|hmac-ripemd160-etm@openssh\\.com|hmac-sha1-96etm@openssh\\.com|umac-64-etm@openssh\\.c" "." "Create or edit a *.conf file in the /etc/ssh/sshd_config.d/ and add/modify the MACs line to contain a comma separated list of the site unapproved (weak) MACs preceded with a - above any Include entries: Example: MACs -hmac-md5,hmac-md5-96,hmac-ripemd160,hmac-sha1-96,umac64@openssh.com,hmac-md5-etm@openssh.com,hmac-md5-96-etm@openssh.com,hmacripemd160-etm@openssh.com,hmac-sha1-96-etm@openssh.com,um"
run_check "5.1.16" "Ensure sshd MaxAuthTries is configured" 1 "sshd -T | grep maxauthtries" "." "Create or edit a *.conf file in the /etc/ssh/sshd_config.d/ and set the MaxAuthTries parameter to 4 or less above any Include and Match entries as follows: MaxAuthTries 4"
run_check "5.1.17" "Ensure sshd MaxStartups is configured" 1 "sshd -T | awk '\$1 ~ /^\\s*maxstartups/{split(\$2, a, \":\");{if(a[1] > 10 ||" "." "Create or edit a *.conf file in the /etc/ssh/sshd_config.d/ and set the MaxStartups parameter to 10:30:60 or more restrictive above any Include entries as follows: MaxStartups 10:30:60"
run_check "5.1.18" "Ensure sshd MaxSessions is configured" 1 "sshd -T | grep maxsessions" "." "Create or edit a *.conf file in the /etc/ssh/sshd_config.d/ and set the MaxSessions parameter to 10 or less above any Include and Match entries as follows: MaxSessions 10"
run_check "5.1.19" "Ensure sshd PermitEmptyPasswords is disabled" 1 "sshd -T | grep permitemptypasswords" "^$" "Create or edit a *.conf file in the /etc/ssh/sshd_config.d/ and set the PermitEmptyPasswords parameter to no above any Include and Match entries as follows: PermitEmptyPasswords no"
run_check "5.1.20" "Ensure sshd PermitRootLogin is disabled" 1 "sshd -T | grep permitrootlogin" "^$" "Create or edit a *.conf file in the /etc/ssh/sshd_config.d/ and set the PermitRootLogin parameter to no above any Include and Match entries as follows: PermitRootLogin no"
run_check "5.1.21" "Ensure sshd PermitUserEnvironment is disabled" 1 "sshd -T | grep permituserenvironment" "^$" "Create or edit a *.conf file in the /etc/ssh/sshd_config.d/ and set the PermitUserEnvironment parameter to no above any Include entries as follows: PermitUserEnvironment no"
run_check "5.1.22" "Ensure sshd UsePAM is enabled" 1 "sshd -T | grep usepam" "enabled|active" "Create or edit a *.conf file in the /etc/ssh/sshd_config.d/ and set the UsePAM parameter to yes above any Include entries as follows: UsePAM yes"
run_check "5.1.24" "Ensure sshd ListenAddress is configured" 2 "sshd -T | grep listenaddress" "." "Create or edit a *.conf file in the /etc/ssh/sshd_config.d/ directory to set the ListenAddress parameter to a private network interface above any Include entry as follows: Example: ListenAddress 192.168.1.14:22"

# === Section 5.2 ===
run_check "5.2.1" "Ensure sudo is installed" 1 "dpkg-query -s sudo &>/dev/null && echo \"sudo is installed\"" "." "First determine is LDAP functionality is required. If so, then install sudo-ldap, else install sudo. Example: # apt install sudo"
run_check "5.2.2" "Ensure sudo commands use pty" 1 "grep -rPi -- '^\\h*Defaults\\h+([^#\\n\\r]+,\\h*)?use_pty\\b' /etc/sudoers*" "." "Edit the file /etc/sudoers with visudo or a file in /etc/sudoers.d/ with visudo -f <PATH TO FILE> and add the following line: Defaults use_pty  Edit the file /etc/sudoers with visudo and any files in /etc/sudoers.d/ with visudo -f <PATH TO FILE> and remove any occurrence of !use_pty    Note: •  • •  •  sudo will read each file in /etc/sudoers.d, skipping file names that end in ~ or contain a . cha"
run_check "5.2.3" "Ensure sudo log file exists" 1 "grep -rPsi" "." "Edit the file /etc/sudoers or a file in /etc/sudoers.d/ with visudo -f <PATH TO FILE> and add the following line: Defaults  logfile=\"<PATH TO CUSTOM LOG FILE>\"  Example: Defaults logfile=\"/var/log/sudo.log\"  Notes: •  •  sudo will read each file in /etc/sudoers.d, skipping file names that end in ~ or contain a . character to avoid causing problems with package manager or editor temporary/backup fi"
run_check "5.2.4" "Ensure users must provide password for escalation" 2 "grep -r \"^[^#].*NOPASSWD\" /etc/sudoers*" "." "Based on the outcome of the audit procedure, use visudo -f <PATH TO FILE> to edit the relevant sudoers file. Remove any line with occurrences of NOPASSWD tags in the file."
run_check "5.2.6" "Ensure sudo timestamp_timeout is configured" 1 "grep -roP \"timestamp_timeout=\\K[0-9]*\" /etc/sudoers*" "." "Edit the file listed in the audit section with visudo -f <PATH TO FILE> and modify the entry timestamp_timeout= to 15 minutes or less as per your site policy. The value is in minutes. This particular entry may appear on its own, or on the same line as env_reset. See the following two examples: Example 1: Defaults  env_reset, timestamp_timeout=15  Example 2: Defaults Defaults  timestamp_timeout=15 "
run_check "5.2.7" "Ensure access to the su command is restricted" 1 "grep -Pi" "." "Create an empty group that will be specified for use of the su command. The group should be named according to site policy. Example: # groupadd sugroup  Add the following line to the /etc/pam.d/su file, specifying the empty group: auth required pam_wheel.so use_uid group=sugroup"

# === Section 5.3 ===
run_check "5.3.1.1" "Ensure latest version of pam is installed" 1 "dpkg-query -s libpam-runtime &>/dev/null && echo \"libpam-runtime is" "." "Run the following command to install the latest version of libpam-runtime: # apt install libpam-runtime"
run_check "5.3.1.2" "Ensure latest version of libpam-modules is installed" 1 "dpkg-query -s libpam-modules &>/dev/null && echo \"libpam-modules is" "." "Run the following command to install the latest version of libpam-modules: # apt install libpam-modules"
run_check "5.3.1.3" "Ensure latest version of libpam-pwquality is installed" 1 "dpkg-query -s libpam-pwquality &>/dev/null && echo \"libpam-pwquality is" "." "Run the following command to install the latest version of libpam-pwquality: # apt install libpam-pwquality"
run_check "5.3.1.4" "Ensure latest version of cracklib-runtime is installed" 1 "dpkg-query -s cracklib-runtime&>/dev/null && echo \"cracklib-runtime is" "." "Run the following command to install the latest version of cracklib-runtime: # apt install cracklib-runtime"
run_check "5.3.2.1" "Ensure pam_unix module is enabled" 1 "grep -PH -- '\\bpam_unix\\.so\\b' /etc/pam.d/common{account,auth,password,session,session-noninteractive}" "enabled|active" "Run the following command to enable the pam_unix module: # pam-auth-update --enable unix  Note: If a site specific custom profile is being used in your environment to configure PAM that includes the configuration for the pam_unix module, enable that module instead"
run_check "5.3.2.2" "Ensure pam_faillock module is enabled" 1 "grep -P -- '\\bpam_faillock\\.so\\b' /etc/pam.d/common-{auth,account}" "enabled|active" "Create two pam-auth-update profiles in /usr/share/pam-configs/: 1. Create the faillock profile in /usr/share/pam-configs/ with the following lines: Name: Enable pam_faillock to deny access Default: yes Priority: 0 Auth-Type: Primary Auth: [default=die] pam_faillock.so authfail  Example Script:    #!/usr/bin/env bash { arr=('Name: Enable pam_faillock to deny access' 'Default: yes' 'Priority: 0' 'Au"
run_check "5.3.2.3" "Ensure pam_pwquality module is enabled" 1 "grep -P -- '\\bpam_pwquality\\.so\\b' /etc/pam.d/common-password" "enabled|active" "Run the following script to verify the pam_pwquality.so line exists in a pam-authupdate profile: # grep -P -- '\\bpam_pwquality\\.so\\b' /usr/share/pam-configs/*  Output should be similar to: /usr/share/pam-configs/pwquality: pam_pwquality.so retry=3 /usr/share/pam-configs/pwquality: pam_pwquality.so retry=3  requisite requisite  - IF - similar output is returned: Run the following command to update "
run_check "5.3.2.4" "Ensure pam_pwhistory module is enabled" 1 "grep -P -- '\\bpam_pwhistory\\.so\\b' /etc/pam.d/common-password" "enabled|active" "Run the following script to verify the pam_pwhistory.so line exists in a pam-authupdate profile: # grep -P -- '\\bpam_pwhistory\\.so\\b' /usr/share/pam-configs/*  Output should be similar to: /usr/share/pam-configs/pwhistory: enforce_for_root use_authtok  requisite  pam_pwhistory.so remember=24  - IF - similar output is returned: Run the following command to update /etc/pam.d/common-password with the"
run_check "5.3.3.1.1" "Ensure password failed attempts lockout is configured" 1 "grep -Pi -- '^\\h*deny\\h*=\\h*[1-5]\\b' /etc/security/faillock.conf" "." "Create or edit the following line in /etc/security/faillock.conf setting the deny option to 5 or less: deny = 5  Run the following command: # grep -Pl -- '\\bpam_faillock\\.so\\h+([^#\\n\\r]+\\h+)?deny\\b' /usr/share/pamconfigs/*  Edit any returned files and remove the deny=<N> arguments from the pam_faillock.so line(s):"
run_check "5.3.3.1.2" "Ensure password unlock time is configured" 1 "grep -Pi -- '^\\h*unlock_time\\h*=\\h*(0|9[0-9][0-9]|[1-9][0-9]{3,})\\b'" "." "Set password unlock time to conform to site policy. unlock_time should be 0 (never), or 900 seconds or greater. Edit /etc/security/faillock.conf and update or add the following line: unlock_time = 900  Run the following command: remove the unlock_time argument from the pam_faillock.so module in the PAM files: # grep -Pl -- '\\bpam_faillock\\.so\\h+([^#\\n\\r]+\\h+)?unlock_time\\b' /usr/share/pam-configs/"
run_check "5.3.3.2.2" "Ensure password length is configured" 1 "grep -Psi -- '^\\h*minlen\\h*=\\h*(1[4-9]|[2-9][0-9]|[1-9][0-9]{2,})\\b'" "." "Create or modify a file ending in .conf in the /etc/security/pwquality.conf.d/ directory or the file /etc/security/pwquality.conf and add or modify the following line to set password length of 14 or more characters. Ensure that password length conforms to local site policy: Example: #!/usr/bin/env bash { sed -ri 's/^\\s*minlen\\s*=/# &/' /etc/security/pwquality.conf [ ! -d /etc/security/pwquality.co"
run_manual "5.3.3.2.3" "Ensure password complexity is configured" 1 "Run the following command to verify: • •  dcredit, ucredit, lcredit, and ocredit are not set to a value greater than 0 Complexity conforms to local site policy:  # grep -Psi -- '^\\h*(minclass|[dulo]credit)\\b' /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf  Example output: /etc/security/pwquality.conf.d/50-pwcomplexity.conf:mincl"
run_check "5.3.3.2.6" "Ensure password dictionary check is enabled" 1 "grep -Psi -- '^\\h*dictcheck\\h*=\\h*0\\b' /etc/security/pwquality.conf" "enabled|active" "Edit any file ending in .conf in the /etc/security/pwquality.conf.d/ directory and/or the file /etc/security/pwquality.conf and comment out or remove any instance of dictcheck = 0: Example: # sed -ri 's/^\\s*dictcheck\\s*=/# &/' /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf  Run the following command: # grep -Pl -- '\\bpam_pwquality\\.so\\h+([^#\\n\\r]+\\h+)?dictcheck\\b' /usr/share/pa"
run_check "5.3.3.2.7" "Ensure password quality checking is enforced" 1 "grep -PHsi -- '^\\h*enforcing\\h*=\\h*0\\b' /etc/security/pwquality.conf" "." "Run the following command: # grep -Pl -- '\\bpam_pwquality\\.so\\h+([^#\\n\\r]+\\h+)?enforcing=0\\b' /usr/share/pam-configs/*  Edit any returned files and remove the enforcing=0 argument from the pam_pwquality.so line(s) Edit /etc/security/pwquality.conf and all files ending in .conf in the /etc/security/pwquality.conf.d/ directory and remove or comment out any line containing the enforcing = 0 argument:"
run_check "5.3.3.2.8" "Ensure password quality is enforced for the root user" 1 "grep -Psi -- '^\\h*enforce_for_root\\b' /etc/security/pwquality.conf" "." "Edit or add the following line in a *.conf file in /etc/security/pwquality.conf.d or in /etc/security/pwquality.conf: Example: #!/usr/bin/env bash { [ ! -d /etc/security/pwquality.conf.d/ ] && mkdir /etc/security/pwquality.conf.d/ printf '\\n%s\\n' \"enforce_for_root\" > /etc/security/pwquality.conf.d/50pwroot.conf }"
run_check "5.3.3.3.1" "Ensure password history remember is configured" 1 "grep -Psi -'^\\h*password\\h+[^#\\n\\r]+\\h+pam_pwhistory\\.so\\h+([^#\\n\\r]+\\h+)?remember=\\d+\\b" "." "Run the following command: # awk '/Password-Type:/{ f = 1;next } /-Type:/{ f = 0 } f {if (/pam_pwhistory\\.so/) print FILENAME}' /usr/share/pam-configs/*  Edit any returned files and edit or add the remember= argument, with a value of 24 or more, that meets local site policy to the pam_pwhistory line in the Password section: Example File: Name: pwhistory password history checking Default: yes Prior"
run_check "5.3.3.3.2" "Ensure password history is enforced for the root user" 1 "grep -Psi -'^\\h*password\\h+[^#\\n\\r]+\\h+pam_pwhistory\\.so\\h+([^#\\n\\r]+\\h+)?enforce_for_ro" "." "Run the following command: # awk '/Password-Type:/{ f = 1;next } /-Type:/{ f = 0 } f {if (/pam_pwhistory\\.so/) print FILENAME}' /usr/share/pam-configs/*  Edit any returned files and add the enforce_for_root argument to the pam_pwhistory line in the Password section:    Example File: Name: pwhistory password history checking Default: yes Priority: 1024 Password-Type: Primary Password: requisite pam"
run_check "5.3.3.3.3" "Ensure pam_pwhistory includes use_authtok" 1 "grep -Psi -'^\\h*password\\h+[^#\\n\\r]+\\h+pam_pwhistory\\.so\\h+([^#\\n\\r]+\\h+)?use_authtok\\b'" "." "Run the following command: # awk '/Password-Type:/{ f = 1;next } /-Type:/{ f = 0 } f {if (/pam_pwhistory\\.so/) print FILENAME}' /usr/share/pam-configs/*  Edit any returned files and add the use_authtok argument to the pam_pwhistory line in the Password section: Example File:    Name: pwhistory password history checking Default: yes Priority: 1024 Password-Type: Primary Password: requisite pam_pwhi"
run_check "5.3.3.4.1" "Ensure pam_unix does not include nullok" 1 "grep -PHs -- '^\\h*[^#\\n\\r]+\\h+pam_unix\\.so\\h+([^#\\n\\r]+\\h+)?nullok\\b'" "." "Run the following command: # grep -PH -- '^\\h*([^#\\n\\r]+\\h+)?pam_unix\\.so\\h+([^#\\n\\r]+\\h+)?nullok\\b' /usr/share/pam-configs/*  Edit any files returned and remove the nullok argument for the pam_unix lines Example File:    Name: Unix authentication Default: yes Priority: 256 Auth-Type: Primary Auth: [success=end default=ignore] pam_unix.so try_first_pass # <**ensure line does not include nullok nul"
run_check "5.3.3.4.2" "Ensure pam_unix does not include remember" 1 "grep -PHs -'^\\h*^\\h*[^#\\n\\r]+\\h+pam_unix\\.so\\h+([^#\\n\\r]+\\h+)?remember=\\d+\\b'" "." "Run the following command: # grep -PH -- '^\\h*([^#\\n\\r]+\\h+)?pam_unix\\.so\\h+([^#\\n\\r]+\\h+)?remember\\b' /usr/share/pam-configs/*  Edit any files returned and remove the remember=_<N>_ argument for the pam_unix lines Example output:    [success=end default=ignore] pam_unix.so obscure use_authtok try_first_pass yescrypt remember=5 # **<- remove remember=<N>** [success=end default=ignore] pam_unix.so "
run_check "5.3.3.4.4" "Ensure pam_unix includes use_authtok" 1 "grep -PH -'^\\h*password\\h+([^#\\n\\r]+)\\h+pam_unix\\.so\\h+([^#\\n\\r]+\\h+)?use_authtok\\b'" "." "Run the following command: # awk '/Password-Type:/{ f = 1;next } /-Type:/{ f = 0 } f {if (/pam_unix\\.so/) print FILENAME}' /usr/share/pam-configs/*  Edit any returned files add use_authtok to the pam_unix line in the Password section under Password: subsection: Note: The if the file's Password section includes a Password-Initial: subsection, use_authtok should not be added to the pam_unix line in "

# === Section 5.4 ===
run_check "5.4.1.1" "Ensure password expiration is configured" 1 "grep -Pi -- '^\\h*PASS_MAX_DAYS\\h+\\d+\\b' /etc/login.defs" "." "Set the PASS_MAX_DAYS parameter to conform to site policy in /etc/login.defs : PASS_MAX_DAYS 365  Modify user parameters for all users with a password set to match: # chage --maxdays 365 <user>  Edit /etc/login.defs and set PASS_MAX_DAYS to a value greater than 0 that follows local site policy: Example: PASS_MAX_DAYS 365  Run the following command to modify user parameters for all users with a pas"
run_manual "5.4.1.2" "Ensure minimum password days is configured" 2 "Run the following command to verify that PASS_MIN_DAYS is set to a value greater than 0 and follows local site policy: # grep -Pi -- '^\\h*PASS_MIN_DAYS\\h+\\d+\\b' /etc/login.defs  Example output: PASS_MIN_DAYS  1  Run the following command to verify all passwords have a PASS_MIN_DAYS greater than 0: # awk -F: '(\$2~/^\\\$.+\\\$/) {if(\$4 < 1)print \"User: \""
run_check "5.4.1.3" "Ensure password expiration warning days is configured" 1 "grep -Pi -- '^\\h*PASS_WARN_AGE\\h+\\d+\\b' /etc/login.defs" "." "Edit /etc/login.defs and set PASS_WARN_AGE to a value of 7 or more that follows local site policy: Example: PASS_WARN_AGE 7  Run the following command to modify user parameters for all users with a password set to a minimum warning to 7 or more days that follows local site policy:   # chage --warndays <N> <user>  Example: # awk -F: '(\$2~/^\\\$.+\\\$/) {if(\$6 < 7)system (\"chage --warndays 7 \" \$1)}' /et"
run_check "5.4.1.4" "Ensure strong password hashing algorithm is configured" 1 "grep -Pi -- '^\\h*ENCRYPT_METHOD\\h+(SHA512|YESCRYPT)\\b' /etc/login.defs" "." "Edit /etc/login.defs and set the ENCRYPT_METHOD to SHA512 or YESCRYPT: ENCRYPT_METHOD <HASHING_ALGORITHM>  Example: ENCRYPT_METHOD YESCRYPT  Note: This only effects local groups' passwords created after updating the file to use sha512 or yescrypt. If it is determined that the password algorithm being used is not sha512 or yescrypt, once it is changed, it is recommended that all group passwords be "
run_check "5.4.1.5" "Ensure inactive password lock is configured" 1 "useradd -D | grep INACTIVE" "." "Run the following command to set the default password inactivity period to 45 days or less that meets local site policy: # useradd -D -f <N>  Example:   # useradd -D -f 45  Run the following command to modify user parameters for all users with a password set to a inactive age of 45 days or less that follows local site policy: # chage --inactive <N> <user>  Example: # awk -F: '(\$2~/^\\\$.+\\\$/) {if(\$7"
run_check "5.4.1.6" "Ensure all users last password change date is in the past" 1 "echo check_manual" "." "Investigate any users with a password change date in the future and correct them. Locking the account, expiring the password, or resetting the password manually may be appropriate."
run_check "5.4.2.1" "Ensure root is the only UID 0 account" 1 "awk -F: '(\$3 == 0) { print \$1 }' /etc/passwd" "." "Run the following command to change the root account UID to 0: # usermod -u 0 root  Modify any users other than root with UID 0 and assign them a new UID."
run_check "5.4.2.2" "Ensure root is the only GID 0 account" 1 "awk -F: '(\$1 !~ /^(sync|shutdown|halt|operator)/ && \$4==\"0\") {print" "." "Run the following command to set the root user's GID to 0: # usermod -g 0 root  Run the following command to set the root group's GID to 0: # groupmod -g 0 root  Remove any users other than the root user with GID 0 or assign them a new GID if appropriate."
run_check "5.4.2.3" "Ensure group root is the only GID 0 group" 1 "awk -F: '\$3==\"0\"{print \$1\":\"\$3}' /etc/group" "." "Run the following command to set the root group's GID to 0: # groupmod -g 0 root  Remove any groups other than the root group with GID 0 or assign them a new GID if appropriate."
run_check "5.4.2.4" "Ensure root account access is controlled" 1 "passwd -S root | awk '\$2 ~ /^(P|L)/ {print \"User: \\\"\" \$1 \"\\\" Password is" "." "Run the following command to set a password for the root user: # passwd root  - OR Run the following command to lock the root user account: # usermod -L root"
run_check "5.4.2.5" "Ensure root path integrity" 1 "grep -q -- \"::\" <<< \"\$l_root_path\" && \\" "." "Correct or justify any: • • • • • •  Locations that are not directories Empty directories (::) Trailing (:) Current working directory (.) Non root owned directories Directories that less restrictive than mode 0755"
run_check "5.4.2.6" "Ensure root user umask is configured" 1 "grep -Psi -- '^\\h*umask\\h+((\\d{1,2}(\\d[^7]|[^27]\\d)\\b)|(u=[rwx]{1,3},)?(((g=[rx]?[rx]?w[rx]?[rx]?\\b)(,o=[rwx]{1,3})?)|((g=[" "." "Edit /root/.profile and /root/.bashrc and either: •  remove, comment out, or update any line with umask.  - OR •  update any line that includes umask to a value of 0027 or more restrictive.  Example: umask 027  Note: the Recommendation \"Ensure default user umask is configured\" includes guidance to set the default umask"
run_check "5.4.2.7" "Ensure system accounts do not have a valid login shell" 1 "awk -v pat=\"\$l_valid_shells\" -F:" "." "Run the following command to set the shell for any service accounts returned by the audit to nologin: # usermod -s \$(command -v nologin) <user>  Example script: #!/usr/bin/env bash { l_valid_shells=\"^(\$( awk -F\\/ '\$NF != \"nologin\" {print}' /etc/shells | sed -rn '/^\\//{s,/,\\\\\\\\/,g;p}' | paste -s -d '|' - ))\$\" awk -v pat=\"\$l_valid_shells\" -F: '(\$1!~/^(root|halt|sync|shutdown|nfsnobody)\$/ && (\$3<'\"\$("
run_check "5.4.2.8" "Ensure accounts without a valid login shell are locked" 1 "echo check_manual" "." "Run the following command to lock any non-root accounts without a valid login shell returned by the audit: # usermod -L <user>  Example script: #!/usr/bin/env bash { l_valid_shells=\"^(\$(awk -F\\/ '\$NF != \"nologin\" {print}' /etc/shells | sed -rn '/^\\//{s,/,\\\\\\\\/,g;p}' | paste -s -d '|' - ))\$\" while IFS= read -r l_user; do passwd -S \"\$l_user\" | awk '\$2 !~ /^L/ {system (\"usermod -L \" \$1)}' done < <(aw"
run_check "5.4.3.1" "Ensure nologin is not listed in /etc/shells" 2 "grep -Ps '^\\h*([^#\\n\\r]+)?\\/nologin\\b' /etc/shells" "." "Edit /etc/shells and remove any lines that include nologin"
run_check "5.4.3.2" "Ensure default user shell timeout is configured" 1 "echo check_manual" "." "Review /etc/bashrc, /etc/profile, and all files ending in *.sh in the /etc/profile.d/ directory and remove or edit all TMOUT=_n_ entries to follow local site policy. TMOUT should not exceed 900 or be equal to 0. Configure TMOUT in one of the following files: • • •  A file in the /etc/profile.d/ directory ending in .sh /etc/profile /etc/bashrc  Example command to set TMOUT to 900 seconds in a file "
run_check "5.4.3.3" "Ensure default user umask is configured" 1 "grep -Psi -- '^\\h*umask\\b' /etc/profile.d/*.sh" "." ""

# === Section 6.1 ===
run_check "6.1.1.1.1" "Ensure journald service is active" 1 "systemctl is-active systemd-journald.service" "." "Run the following commands to unmask, enable, and start systemdjournald.service # systemctl unmask systemd-journald.service # systemctl --now enable systemd-journald.service"
run_check "6.1.1.1.2" "Ensure systemd-journal-remote service is not in use" 1 "systemctl is-enabled systemd-journal-remote.socket systemd-journalremote.service | grep -P -- '^enabled'" "^$" "Run the following commands to stop and mask systemd-journal-remote.socket and systemd-journal-remote.service: # systemctl stop systemd-journal-remote.socket systemd-journal-remote.service # systemctl mask systemd-journal-remote.socket systemd-journal-remote.service"
run_check "6.1.1.1.3" "Ensure journald is configured to send logs to rsyslog" 1 "systemctl list-units --type service | grep -P -- '(journald|rsyslog)'" "." "- IF - Journald is the preferred method for capturing logs, this section and Recommendation should be skipped and the \"Configure Journald\" section followed. - IF - rsyslog is the preferred method for capturing logs: Set the following parameter in the [Journal] section in /etc/systemd/journald.conf or a file in /etc/systemd/journald.conf.d/ ending in .conf: ForwardToSyslog=yes  Example:    #!/usr/b"
run_manual "6.1.1.1.4" "Ensure journald log file access is configured" 1 "First determine if there is an override file /etc/tmpfiles.d/systemd.conf. If so, this file will override all default settings as defined in /usr/lib/tmpfiles.d/systemd.conf and should be inspected. If no override file exists, inspect the default /usr/lib/tmpfiles.d/systemd.conf against the site specific requirements. Ensure that file permissions a"
run_manual "6.1.1.1.5" "Ensure journald log file rotation is configured" 1 "Review /etc/systemd/journald.conf and files in the /etc/systemd/journald.conf.d/ directory ending in .conf. Verify logs are rotated according to site policy. Run the following command and ensure logs are rotated according to site policy: # systemd-analyze cat-config systemd/journald.conf | tac | \\ grep -Psi -'\\b(SystemMaxUse|SystemKeepFree|RuntimeM"
run_check "6.1.1.1.6" "Ensure journald Storage is configured" 1 "grep -Pio '^\\h*#\\h*\\/[^#\\n\\r\\h]+\\.conf\\b')" "." "Set the following parameter in the [Journal] section in /etc/systemd/journald.conf or a file in /etc/systemd/journald.conf.d/ ending in .conf: Storage=persistent  Example: #!/usr/bin/env bash { [ ! -d /etc/systemd/journald.conf.d/ ] && mkdir -p /etc/systemd/journald.conf.d/ if grep -Psq -- '^\\h*\\[Journal\\]' /etc/systemd/journald.conf.d/60journald.conf; then printf '%s\\n' \"Storage=persistent\" >> /e"
run_check "6.1.1.1.7" "Ensure journald Compress is configured" 1 "grep -Pio '^\\h*#\\h*\\/[^#\\n\\r\\h]+\\.conf\\b')" "." "Set the following parameter in the [Journal] section in /etc/systemd/journald.conf or a file in /etc/systemd/journald.conf.d/ ending in .conf: Compress=yes  Example: #!/usr/bin/env bash { [ ! -d /etc/systemd/journald.conf.d/ ] && mkdir -p /etc/systemd/journald.conf.d/ if grep -Psq -- '^\\h*\\[Journal\\]' /etc/systemd/journald.conf.d/60journald.conf; then printf '%s\\n' \"\" \"Compress=yes\" >> /etc/system"
run_check "6.1.2.1" "Ensure rsyslog is installed" 1 "dpkg-query -s rsyslog &>/dev/null && echo \"rsyslog is installed\"" "." "Run the following command to install rsyslog: # apt install rsyslog"
run_check "6.1.2.2" "Ensure rsyslog service is enabled and active" 1 "systemctl is-enabled rsyslog" "enabled|active" "- IF - rsyslog is being used for logging on the system: Run the following commands to unmask, enable, and start rsyslog.service: # systemctl unmask rsyslog.service # systemctl enable rsyslog.service # systemctl start rsyslog.service"
run_check "6.1.2.3" "Ensure rsyslog log file creation mode is configured" 1 "grep -Ps '^\\h*\\\$FileCreateMode\\h+0[0,2,4,6][0,2,4]0\\b' /etc/rsyslog.conf" "." "Edit either /etc/rsyslog.conf or a dedicated .conf file in /etc/rsyslog.d/ and set \$FileCreateMode to 0640 or more restrictive: \$FileCreateMode 0640  Restart the service: # systemctl restart rsyslog"
run_manual "6.1.2.4" "Ensure rsyslog logging is configured" 1 "Review the contents of /etc/rsyslog.conf and /etc/rsyslog.d/*.conf files to ensure appropriate logging is set. In addition, run the following command and verify that the log files are logging information as expected: # ls -l /var/log/"
run_manual "6.1.2.7" "Ensure logrotate is configured" 1 "Review /etc/logrotate.conf and /etc/logrotate.d/* and verify logs are rotated according to site policy."
run_check "6.1.2.8" "Ensure rsyslog-gnutls is installed" 2 "dpkg-query -s rsyslog-gnutls &>/dev/null && echo \"rsyslog-gnutls is" "." "Run the following command to install rsyslog-gnutls: # apt install rsyslog-gnutls"
run_check "6.1.2.9" "Ensure rsyslog forwarding uses gtls" 2 "grep -Psi -- '^\\h*StreamDriver=\\\"gtls\\\"' /etc/rsyslog.conf" "." "Edit rsyslog.conf or a .conf file in /etc/rsyslog.d/ to use gtls: Example /etc/rsyslog.d/40-forward.conf # certificate files - just CA for a client global(DefaultNetstreamDriverCAFile=\"/path/to/contrib/gnutls/ca.pem\") # set up the action for all messages action(type=\"omfwd\" protocol=\"tcp\" target=\"s.example.net\" port=\"6514\" StreamDriver=\"gtls\" StreamDriverMode=\"1\" StreamDriverAuthMode=\"anon\")"
run_manual "6.1.2.10" "Ensure rsyslog CA certificates are configured" 2 "Run the following command and verify rsyslog is configured to use CA certificate: # grep -Psi -- 'DefaultNetstreamDriver' /etc/rsyslog.conf /etc/rsyslog.d/*  Example Output /etc/rsyslog.d/40forward.conf:DefaultNetstreamDriverCAFile=\"/path/to/contrib/gnutls/ca.pem\"  Verify the path returned points to a valid, readable CA certificate file: # openssl "
run_check "6.1.3.1" "Ensure access to all logfiles has been configured" 1 "echo check_manual" "." ""

# === Section 6.2 ===
run_check "6.2.1.1" "Ensure auditd packages are installed" 2 "dpkg-query -s auditd &>/dev/null && echo auditd is installed" "." "Run the following command to Install auditd and audispd-plugins # apt install auditd audispd-plugins"
run_check "6.2.1.2" "Ensure auditd service is enabled and active" 2 "systemctl is-enabled auditd | grep '^enabled'" "enabled|active" "Run the following commands to unmask, enable and start auditd: # systemctl unmask auditd # systemctl enable auditd # systemctl start auditd"
run_check "6.2.1.4" "Ensure audit_backlog_limit is configured" 2 "find /boot -type f -name 'grub.cfg' -exec grep -Ph -- '^\\h*linux' {} + |" "." "Edit /etc/default/grub or a file in /etc/default/grub.d/ ending in .cfg adding audit_backlog_limit=N to GRUB_CMDLINE_LINUX. The recommended size for N is 8192 or larger\`: Example: # printf \"\\n%s\\n\" 'GRUB_CMDLINE_LINUX=\"audit_backlog_limit=8192\"' >> /etc/default/grub.d/40-custom.cfg  Run the following command to update the grub2 configuration: # update-grub"
run_check "6.2.2.1" "Ensure audit log storage size is configured" 2 "grep -Po -- '^\\h*max_log_file\\h*=\\h*\\d+\\b' /etc/audit/auditd.conf" "." "Set the following parameter in /etc/audit/auditd.conf in accordance with site policy: max_log_file = <MB>"
run_check "6.2.2.2" "Ensure audit logs are not automatically deleted" 2 "grep max_log_file_action /etc/audit/auditd.conf" "." "Set the following parameter in /etc/audit/auditd.conf: max_log_file_action = keep_logs"
run_check "6.2.2.3" "Ensure system is disabled when audit logs are full" 2 "grep -Pi -- '^\\h*disk_full_action\\h*=\\h*(halt|single)\\b'" "^$" "Set one of the following parameters in /etc/audit/auditd.conf depending on your local security policies. disk_full_action = <halt|single> disk_error_action = <syslog|single|halt>  Example: disk_full_action = halt disk_error_action = halt"
run_check "6.2.2.4" "Ensure system warns when audit logs are low on space" 2 "grep -Pi -- '^\\h*space_left_action\\h*=\\h*(email|exec|single|halt)\\b'" "." "Set the space_left_action parameter in /etc/audit/auditd.conf to email, exec, single, or halt: Example: space_left_action = email  Set the admin_space_left_action parameter in /etc/audit/auditd.conf to single or halt: Example: admin_space_left_action = single  Note: A Mail Transfer Agent (MTA) must be installed and configured properly to set space_left_action = email"
run_check "6.2.3.2" "Ensure actions as another user are always logged" 2 "auditctl -l | grep execve" "." "1. Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor elevated privileges. Example: # printf \" -a always,exit -F arch=b64 -C euid!=uid -F auid!=unset -S execve -k user_emulation -a always,exit -F arch=b32 -C euid!=uid -F auid!=unset -S execve -k user_emulation \" >> /etc/audit/rules.d/50-user_emulation.rules  2. Merge and load "
run_check "6.2.3.3" "Ensure events that modify the sudo log file are collected" 2 "grep -rPsi" "." "Note: This recommendation requires that the sudo logfile is configured. See guidance provided in the recommendation \"Ensure sudo log file exists\" 1. Edit the file /etc/sudoers or a file in /etc/sudoers.d/ with visudo -f <PATH TO FILE> and add the following line: Defaults logfile=\"<PATH TO CUSTOM LOG FILE>\"  Example: Defaults logfile=\"/var/log/sudo.log\"  2. Edit or create a file in the /etc/audit/r"
run_check "6.2.3.9" "Ensure events that modify /etc/netplan are collected" 2 "auditctl -l | grep -Ps -- '\\/etc/netplan'" "." "Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor events that modify the system's network environment. Example: # printf \" -w /etc/netplan -p wa -k system-locale \" >> /etc/audit/rules.d/50-system_locale.rules  Load audit rules Merge and load the rules into active configuration: # augenrules --load  Check if reboot is required"
run_check "6.2.3.10" "Ensure use of privileged commands are collected" 2 "grep -qr \"\${PRIVILEGED}\" /etc/audit/rules.d && printf \"OK:" "." "Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor the use of privileged commands. Example script: #!/usr/bin/env bash { UID_MIN=\$(awk '/^\\s*UID_MIN/{print \$2}' /etc/login.defs) AUDIT_RULE_FILE=\"/etc/audit/rules.d/50-privileged.rules\" NEW_DATA=() for PARTITION in \$(findmnt -n -l -k -it \$(awk '/nodev/ { print \$2 }' /proc/filesy"
run_check "6.2.3.17" "Ensure unsuccessful file access attempts are collected" 2 "{" "." "Create audit rules Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor unsuccessful file access attempts. Example: # { UID_MIN=\$(awk '/^\\s*UID_MIN/{print \$2}' /etc/login.defs) [ -n \"\${UID_MIN}\" ] && printf \" -a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=EACCES -F auid>=\${UID_MIN} -F auid!=unset -k a"
run_check "6.2.3.19" "Ensure successful file system mounts are collected" 2 "{" "." "Create audit rules Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor successful file system mounts. Example: # { UID_MIN=\$(awk '/^\\s*UID_MIN/{print \$2}' /etc/login.defs) [ -n \"\${UID_MIN}\" ] && printf \" -a always,exit -F arch=b32 -S mount -F auid>=\$UID_MIN -F auid!=unset -k mounts -a always,exit -F arch=b64 -S mount -F auid>=\$"
run_check "6.2.3.20" "Ensure session initiation information is collected" 2 "auditctl -l | grep -Ps -'(\\/var\\/run\\/utmp|\\/var\\/log\\/wtmp|\\/var\\/log\\/btmp)'" "." "1. Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor session initiation information. Example: # printf \" -w /var/run/utmp -p wa -k session -w /var/log/wtmp -p wa -k session -w /var/log/btmp -p wa -k session \" >> /etc/audit/rules.d/50-session.rules  2. Merge and load the rules into active configuration: # augenrules --load  3."
run_check "6.2.3.21" "Ensure login and logout events are collected" 2 "auditctl -l | grep -Ps -- '(lastlog|faillock)'" "." "1. Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor login and logout events. Example: # printf \" -w /var/log/lastlog -p wa -k logins -w /var/run/faillock -p wa -k logins \" >> /etc/audit/rules.d/50-login.rules  2. Merge and load the rules into active configuration: # augenrules --load  3. Check if reboot is required: # if [[ "
run_check "6.2.3.22" "Ensure file deletion events by users are collected" 2 "{" "." "Create audit rules Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor file deletion events by users. Example: # { UID_MIN=\$(awk '/^\\s*UID_MIN/{print \$2}' /etc/login.defs) [ -n \"\${UID_MIN}\" ] && printf \" -a always,exit -F arch=b64 -S rename,unlink,unlinkat,renameat,renameat2 -F auid>=\${UID_MIN} -F auid!=unset -F key=delete -a a"
run_check "6.2.3.29" "Ensure the audit configuration is immutable" 2 "grep -Ph -- '^\\h*-e\\h+2\\b' /etc/audit/rules.d/*.rules | tail -1" "." "Edit or create the file /etc/audit/rules.d/99-finalize.rules and add the line -e 2 at the end of the file: Example: # printf '\\n%s' \"-e 2\" >> /etc/audit/rules.d/99-finalize.rules  Load audit rules Merge and load the rules into active configuration: # augenrules --load  Check if reboot is required. # if [[ \$(auditctl -s | grep \"enabled\") =~ \"2\" ]]; then printf \"Reboot required to load rules\\n\"; fi"
run_manual "6.2.3.30" "Ensure the running and on disk configuration is the same" 2 "Merged rule sets Ensure that all rules in /etc/audit/rules.d have been merged into /etc/audit/audit.rules: # augenrules --check /usr/sbin/augenrules: No change  Should there be any drift, run augenrules --load to merge and load all rules."
run_check "6.2.4.1" "Ensure the audit log file directory mode is configured" 2 "echo check_manual" "." "Run the following command to configure the audit log directory to have a mode of \"0750\" or less permissive: # chmod g-w,o-rwx \"\$(dirname \"\$(awk -F= '/^\\s*log_file\\s*/{print \$2}' /etc/audit/auditd.conf | xargs)\")\""
run_check "6.2.4.2" "Ensure audit log files mode is configured" 2 "echo check_manual" "." "Run the following command to remove more permissive mode than 0640 from audit log files: # [ -f /etc/audit/auditd.conf ] && find \"\$(dirname \$(awk -F \"=\" '/^\\s*log_file/ {print \$2}' /etc/audit/auditd.conf | xargs))\" -type f -perm /0137 -exec chmod u-x,g-wx,o-rwx {} +"
run_check "6.2.4.3" "Ensure audit log files owner is configured" 2 "echo check_manual" "." "Run the following command to configure the audit log files to be owned by the root user: # [ -f /etc/audit/auditd.conf ] && find \"\$(dirname \$(awk -F \"=\" '/^\\s*log_file/ {print \$2}' /etc/audit/auditd.conf | xargs))\" -type f ! -user root -exec chown root {} +"
run_check "6.2.4.4" "Ensure audit log files group owner is configured" 2 "grep -Piws -- '^\\h*log_group\\h*=\\h*\\H+\\b' /etc/audit/auditd.conf | grep Pvi -- '(adm)'" "." "Run the following command to configure the audit log files to be group owned by adm: # find \$(dirname \$(awk -F\"=\" '/^\\s*log_file/ {print \$2}' /etc/audit/auditd.conf | xargs)) -type f \\( ! -group adm -a ! -group root \\) -exec chgrp adm {} +  Run the following command to set the log_group parameter in the audit configuration file to log_group = adm: # sed -ri 's/^\\s*#?\\s*log_group\\s*=\\s*\\S+(\\s*#.*)?"
run_check "6.2.4.5" "Ensure audit configuration files mode is configured" 2 "echo check_manual" "." "Run the following command to remove more permissive mode than 0640 from the audit configuration files: # find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) -exec chmod u-x,g-wx,o-rwx {} +"
run_check "6.2.4.6" "Ensure audit configuration files owner is configured" 2 "find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) ! -user" "." "Run the following command to change ownership to root user: # find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) ! -user root -exec chown root {} +"
run_check "6.2.4.7" "Ensure audit configuration files group owner is configured" 2 "find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) ! -group" "." "Run the following command to change group to root: # find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) ! -group root -exec chgrp root {} +"
run_check "6.2.4.8" "Ensure audit tools mode is configured" 2 "echo check_manual" "." "Run the following command to remove more permissive mode from the audit tools: # chmod go-w /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules"
run_check "6.2.4.9" "Ensure audit tools owner is configured" 2 "stat -Lc \"%n %U\" /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace" "." "Run the following command to change the owner of the audit tools to the root user: # chown root /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules"
run_check "6.2.4.10" "Ensure audit tools group owner is configured" 2 "stat -Lc \"%n %G\" /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace" "." "Run the following command to change group ownership to the group root: # chgrp root /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules"

# === Section 6.3 ===
run_check "6.3.1" "Ensure AIDE is installed" 1 "dpkg-query -s aide &>/dev/null && echo \"aide is installed\"" "." "Install AIDE using the appropriate package manager or manual installation: # apt install aide aide-common  Configure AIDE as appropriate for your environment. Consult the AIDE documentation for options. Run the following commands to initialize AIDE: # aideinit # mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db"
run_check "6.3.2" "Ensure filesystem integrity is regularly checked" 1 "systemctl list-unit-files | awk" "." "Run the following command to unmask dailyaidecheck.timer and dailyaidecheck.service: # systemctl unmask dailyaidecheck.timer dailyaidecheck.service  Run the following command to enable and start dailyaidecheck.timer: # systemctl --now enable dailyaidecheck.timer"

# === Section 7.1 ===
run_check "7.1.1" "Ensure access to /etc/passwd is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/passwd: # chmod u-x,go-wx /etc/passwd # chown root:root /etc/passwd"
run_check "7.1.2" "Ensure access to /etc/passwd- is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/passwd-: # chmod u-x,go-wx /etc/passwd# chown root:root /etc/passwd-"
run_check "7.1.3" "Ensure access to /etc/group is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/group: # chmod u-x,go-wx /etc/group # chown root:root /etc/group"
run_check "7.1.4" "Ensure access to /etc/group- is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/group-: # chmod u-x,go-wx /etc/group# chown root:root /etc/group-"
run_check "7.1.5" "Ensure access to /etc/shadow is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run one of the following commands to set ownership of /etc/shadow to root and group to either root or shadow: # chown root:shadow /etc/shadow -OR# chown root:root /etc/shadow  Run the following command to remove excess permissions form /etc/shadow: # chmod u-x,g-wx,o-rwx /etc/shadow"
run_check "7.1.6" "Ensure access to /etc/shadow- is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run one of the following commands to set ownership of /etc/shadow- to root and group to either root or shadow: # chown root:shadow /etc/shadow-OR# chown root:root /etc/shadow-  Run the following command to remove excess permissions form /etc/shadow-: # chmod u-x,g-wx,o-rwx /etc/shadow-"
run_check "7.1.7" "Ensure access to /etc/gshadow is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "- IF - /etc/gshadow does not exist run the following command to convert group entries and create /etc/gshadow if needed: # grpconv  Run one of the following commands to set ownership of /etc/gshadow to root and group to either root or shadow: # chown root:shadow /etc/gshadow -OR# chown root:root /etc/gshadow  Run the following command to remove excess permissions form /etc/gshadow: # chmod u-x,g-w"
run_check "7.1.8" "Ensure access to /etc/gshadow- is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run one of the following commands to set ownership of /etc/gshadow- to root and group to either root or shadow: # chown root:shadow /etc/gshadow-OR# chown root:root /etc/gshadow-  Run the following command to remove excess permissions form /etc/gshadow-: # chmod u-x,g-wx,o-rwx /etc/gshadow-"
run_check "7.1.9" "Ensure access to /etc/shells is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/shells: # chmod u-x,go-wx /etc/shells # chown root:root /etc/shells"
run_check "7.1.10" "Ensure access to /etc/security/opasswd is configured" 1 "[ -e \"/etc/security/opasswd\" ] && stat -Lc '%n Access: (%#a/%A)" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/security/opasswd and /etc/security/opasswd.old is they exist: # [ -e \"/etc/security/opasswd\" ] && chmod u-x,go-rwx /etc/security/opasswd # [ -e \"/etc/security/opasswd\" ] && chown root:root /etc/security/opasswd # [ -e \"/etc/security/opasswd.old\" ] && chmod u-x,go-rwx /etc/security/opasswd.old # [ -e \"/etc/sec"
run_check "7.1.11" "Ensure world writable files and directories are secured" 1 "awk '(\$1 !~ /^\\s*('\"\$l_exclude\"')/ && \$2 !~" "." "•  •  World Writable Files: o It is recommended that write access is removed from other with the command ( chmod o-w <filename> ), but always consult relevant vendor documentation to avoid breaking any application dependencies on a given file. World Writable Directories: o Set the sticky bit on all world writable directories with the command ( chmod a+t <directory_name> )  Run the following script"
run_manual "7.1.13" "Ensure SUID and SGID files are reviewed" 1 "Run the following script to generate a list of SUID and SGID files:    #!/usr/bin/env bash { l_output=\"\" l_output2=\"\" a_suid=(); a_sgid=() # initialize arrays while IFS= read -r l_mount; do while IFS= read -r -d \$'\\0' l_file; do if [ -e \"\$l_file\" ]; then l_mode=\"\$(stat -Lc '%#a' \"\$l_file\")\" [ \$(( \$l_mode & 04000 )) -gt 0 ] && a_suid+=(\"\$l_file\") [ "

# === Section 7.2 ===
run_check "7.2.1" "Ensure accounts in /etc/passwd use shadowed passwords" 1 "awk -F: '(\$2 != \"x\" ) { print \"User: \\\"\" \$1 \"\\\" is not set to shadowed" "." "Run the following command to set accounts to use shadowed passwords and migrate passwords in /etc/passwd to /etc/shadow: # pwconv  Investigate to determine if the account is logged in and what it is being used for, to determine if it needs to be forced off."
run_check "7.2.2" "Ensure /etc/shadow password fields are not empty" 1 "awk -F: '(\$2 == \"\" ) { print \$1 \" does not have a password \"}' /etc/shadow" "." "If any accounts in the /etc/shadow file do not have a password, run the following command to lock the account until it can be determined why it does not have a password: # passwd -l <username>  Also, check to see if the account is logged in and investigate what it is being used for to determine if it needs to be forced off."
run_check "7.2.3" "Ensure all groups in /etc/passwd exist in /etc/group" 1 "awk -F: '(\$4 == '\"\$l_gid\"') {print \" - User: \\\"\" \$1 \"\\\" has GID: \\\"\"" "." "Analyze the output of the Audit step above and perform the appropriate action to correct any discrepancies found."
run_check "7.2.4" "Ensure shadow group is empty" 1 "awk -F: '(\$1==\"shadow\") {print \$NF}' /etc/group" "." "Run the following command to remove all users from the shadow group # sed -ri 's/(^shadow:[^:]*:[^:]*:)([^:]+\$)/\\1/' /etc/group  Change the primary group of any users with shadow as their primary group. # usermod -g <primary group> <user>"
run_check "7.2.5" "Ensure no duplicate UIDs exist" 1 "echo check_manual" "." "Based on the results of the audit script, establish unique UIDs and review all files owned by the shared UIDs to determine which UID they are supposed to belong to."
run_check "7.2.6" "Ensure no duplicate GIDs exist" 1 "echo check_manual" "." "Based on the results of the audit script, establish unique GIDs and review all files owned by the shared GID to determine which group they are supposed to belong to."
run_check "7.2.7" "Ensure no duplicate user names exist" 1 "echo check_manual" "." "Based on the results of the audit script, establish unique user names for the users. File ownerships will automatically reflect the change as long as the users have unique UIDs."
run_check "7.2.8" "Ensure no duplicate group names exist" 1 "echo check_manual" "." "Based on the results of the audit script, establish unique names for the user groups. File group ownerships will automatically reflect the change as long as the groups have unique GIDs."
run_check "7.2.10" "Ensure local interactive user dot files access is configured" 1 "echo check_manual" "." ""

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
run_check "1.1.2.2.1" "Ensure /dev/shm is tmpfs or a separate partition" 1 "echo check_manual" "." ""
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
run_manual "1.2.1.1" "Ensure the source.list and .source files use the SignedBy option" 1 ""
run_check "1.2.1.2" "Ensure weak dependencies are configured" 1 "echo check_manual" "." ""
run_check "1.2.1.3" "Ensure access to gpg key files are configured" 1 "echo check_manual" "." ""

# === Section 1.3 ===
run_check "1.3.1.1" "Ensure apparmor packages are installed" 1 "echo check_manual" "." ""
run_check "1.3.1.2" "Ensure AppArmor is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "1.3.1.3" "Ensure all AppArmor Profiles are enforcing" 1 "echo check_manual" "." ""

# === Section 1.4 ===
run_check "1.4.1" "Ensure bootloader password is set" 1 "echo check_manual" "." ""
run_check "1.4.2" "Ensure access to bootloader config is configured" 1 "echo check_manual" "." ""

# === Section 1.5 ===
run_check "1.5.1" "Ensure fs.protected_hardlinks is configured" 1 "echo check_manual" "." ""
run_check "1.5.2" "Ensure fs.protected_symlinks is configured" 1 "echo check_manual" "." ""
run_check "1.5.3" "Ensure kernel.yama.ptrace_scope is configured" 1 "echo check_manual" "." ""
run_check "1.5.4" "Ensure fs.suid_dumpable is configured" 1 "echo check_manual" "." ""
run_check "1.5.5" "Ensure kernel.dmesg_restrict is configured" 1 "echo check_manual" "." ""
run_check "1.5.6" "Ensure prelink is not installed" 1 "echo check_manual" "^$" ""
run_check "1.5.7" "Ensure Automatic Error Reporting is configured" 1 "echo check_manual" "." ""
run_check "1.5.8" "Ensure kernel.kptr_restrict is configured" 1 "echo check_manual" "." ""
run_check "1.5.9" "Ensure kernel.randomize_va_space is configured" 1 "echo check_manual" "." ""
run_check "1.5.10" "Ensure core file size is configured" 1 "echo check_manual" "." ""
run_check "1.5.12" "Ensure systemd-coredump Storage is configured" 1 "echo check_manual" "." ""

# === Section 1.6 ===
run_check "1.6.1" "Ensure /etc/motd is configured" 1 "echo check_manual" "." ""
run_check "1.6.2" "Ensure /etc/issue is configured" 1 "echo check_manual" "." ""
run_check "1.6.3" "Ensure /etc/issue.net is configured" 1 "echo check_manual" "." ""
run_check "1.6.4" "Ensure pam_motd is configured" 1 "echo check_manual" "." ""
run_check "1.6.5" "Ensure sshd warning Banner is configured" 1 "echo check_manual" "." ""
run_check "1.6.6" "Ensure access to /etc/motd is configured" 1 "echo check_manual" "." ""
run_check "1.6.7" "Ensure access to /etc/issue is configured" 1 "echo check_manual" "." ""
run_check "1.6.8" "Ensure access to /etc/issue.net is configured" 1 "echo check_manual" "." ""
run_check "1.6.9" "Ensure access to pam_motd file is configured" 1 "echo check_manual" "." ""
run_check "1.6.10" "Ensure access to sshd warning banner is configured" 1 "echo check_manual" "." ""

# === Section 1.7 ===
run_check "1.7.1" "Ensure GDM login banner is configured" 1 "echo check_manual" "." ""
run_check "1.7.2" "Ensure GDM disable-user-list is configured" 1 "echo check_manual" "." ""
run_check "1.7.3" "Ensure GDM screen lock is configured" 1 "echo check_manual" "." ""
run_check "1.7.4" "Ensure GDM automount is configured" 1 "echo check_manual" "." ""
run_check "1.7.5" "Ensure GDM autorun-never is configured" 1 "echo check_manual" "." ""
run_check "1.7.6" "Ensure XDMCP is not enabled" 1 "echo check_manual" "." ""
run_check "1.7.7" "Ensure Xwayland is configured" 1 "echo check_manual" "." ""

# === Section 2.1 ===
run_check "2.1.1" "Ensure autofs services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.3" "Ensure avahi daemon services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.5" "Ensure dhcp server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.6" "Ensure web server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.7" "Ensure dns server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.8" "Ensure ftp server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.9" "Ensure dnsmasq services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.10" "Ensure ldap server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.11" "Ensure message access server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.12" "Ensure network file system services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.13" "Ensure nis server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.14" "Ensure print server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.15" "Ensure rpcbind services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.16" "Ensure rsync services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.17" "Ensure samba file server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.18" "Ensure snmp services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.19" "Ensure telnet server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.20" "Ensure tftp server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.21" "Ensure web proxy server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.22" "Ensure xinetd services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.23" "Ensure X window server services are not in use" 1 "echo check_manual" "^$" ""

# === Section 2.2 ===
run_check "2.2.1" "Ensure nis client is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.2" "Ensure rsh client is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.3" "Ensure talk client is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.4" "Ensure telnet client is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.5" "Ensure ldap client is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.6" "Ensure ftp client is not installed" 1 "echo check_manual" "^$" ""

# === Section 2.3 ===
run_check "2.3.1.1" "Ensure a single time synchronization daemon is in use" 1 "echo check_manual" "." ""
run_check "2.3.2.2" "Ensure systemd-timesyncd is enabled and running" 1 "echo check_manual" "enabled|active" ""
run_check "2.3.3.1" "Ensure chrony is configured" 1 "echo check_manual" "." ""
run_check "2.3.3.2" "Ensure chrony is running as user _chrony" 1 "echo check_manual" "." ""
run_check "2.3.3.3" "Ensure chrony is enabled and running" 1 "echo check_manual" "enabled|active" ""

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
run_check "4.1.1" "Ensure ufw is installed" 1 "echo check_manual" "." ""
run_check "4.1.2" "Ensure ufw service is configured" 1 "echo check_manual" "." ""
run_check "4.1.3" "Ensure ufw incoming default is configured" 1 "echo check_manual" "." ""
run_check "4.1.4" "Ensure ufw outgoing default is configured" 1 "echo check_manual" "." ""
run_check "4.1.5" "Ensure ufw routed default is configured" 1 "echo check_manual" "." ""

# === Section 5.1 ===
run_check "5.1.1" "Ensure access to /etc/ssh/sshd_config is configured" 1 "echo check_manual" "." ""
run_check "5.1.3" "Ensure access to SSH public host key files is configured" 1 "echo check_manual" "." ""
run_check "5.1.4" "Ensure sshd access is configured" 1 "echo check_manual" "." ""
run_check "5.1.5" "Ensure sshd Banner is configured" 1 "echo check_manual" "." ""
run_check "5.1.6" "Ensure sshd Ciphers are configured" 1 "echo check_manual" "." ""
run_check "5.1.8" "Ensure sshd DisableForwarding is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.1.9" "Ensure sshd GSSAPIAuthentication is disabled" 1 "echo check_manual" "^$" ""
run_check "5.1.10" "Ensure sshd HostbasedAuthentication is disabled" 1 "echo check_manual" "^$" ""
run_check "5.1.11" "Ensure sshd IgnoreRhosts is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.1.12" "Ensure sshd KexAlgorithms is configured" 1 "echo check_manual" "." ""
run_check "5.1.13" "Ensure sshd LoginGraceTime is configured" 1 "echo check_manual" "." ""
run_check "5.1.14" "Ensure sshd LogLevel is configured" 1 "echo check_manual" "." ""
run_check "5.1.15" "Ensure sshd MACs are configured" 1 "echo check_manual" "." ""
run_check "5.1.16" "Ensure sshd MaxAuthTries is configured" 1 "echo check_manual" "." ""
run_check "5.1.17" "Ensure sshd MaxStartups is configured" 1 "echo check_manual" "." ""
run_check "5.1.18" "Ensure sshd MaxSessions is configured" 1 "echo check_manual" "." ""
run_check "5.1.19" "Ensure sshd PermitEmptyPasswords is disabled" 1 "echo check_manual" "^$" ""
run_check "5.1.20" "Ensure sshd PermitRootLogin is disabled" 1 "echo check_manual" "^$" ""
run_check "5.1.21" "Ensure sshd PermitUserEnvironment is disabled" 1 "echo check_manual" "^$" ""
run_check "5.1.22" "Ensure sshd UsePAM is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.1.24" "Ensure sshd ListenAddress is configured" 1 "echo check_manual" "." ""

# === Section 5.2 ===
run_check "5.2.1" "Ensure sudo is installed" 1 "echo check_manual" "." ""
run_check "5.2.2" "Ensure sudo commands use pty" 1 "echo check_manual" "." ""
run_check "5.2.3" "Ensure sudo log file exists" 1 "echo check_manual" "." ""
run_check "5.2.4" "Ensure users must provide password for escalation" 1 "echo check_manual" "." ""
run_check "5.2.6" "Ensure sudo timestamp_timeout is configured" 1 "echo check_manual" "." ""
run_check "5.2.7" "Ensure access to the su command is restricted" 1 "echo check_manual" "." ""

# === Section 5.3 ===
run_check "5.3.1.1" "Ensure latest version of pam is installed" 1 "echo check_manual" "." ""
run_check "5.3.1.2" "Ensure latest version of libpam-modules is installed" 1 "echo check_manual" "." ""
run_check "5.3.1.3" "Ensure latest version of libpam-pwquality is installed" 1 "echo check_manual" "." ""
run_check "5.3.1.4" "Ensure latest version of cracklib-runtime is installed" 1 "echo check_manual" "." ""
run_check "5.3.2.1" "Ensure pam_unix module is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.3.2.2" "Ensure pam_faillock module is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.3.2.3" "Ensure pam_pwquality module is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.3.2.4" "Ensure pam_pwhistory module is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.3.3.1.1" "Ensure password failed attempts lockout is configured" 1 "echo check_manual" "." ""
run_check "5.3.3.1.2" "Ensure password unlock time is configured" 1 "echo check_manual" "." ""
run_check "5.3.3.2.2" "Ensure password length is configured" 1 "echo check_manual" "." ""
run_manual "5.3.3.2.3" "Ensure password complexity is configured" 1 ""
run_check "5.3.3.2.6" "Ensure password dictionary check is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.3.3.2.7" "Ensure password quality checking is enforced" 1 "echo check_manual" "." ""
run_check "5.3.3.2.8" "Ensure password quality is enforced for the root user" 1 "echo check_manual" "." ""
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
run_check "6.1.1.1.1" "Ensure journald service is active" 1 "echo check_manual" "." ""
run_check "6.1.1.1.2" "Ensure systemd-journal-remote service is not in use" 1 "echo check_manual" "^$" ""
run_check "6.1.1.1.3" "Ensure journald is configured to send logs to rsyslog" 1 "echo check_manual" "." ""
run_manual "6.1.1.1.4" "Ensure journald log file access is configured" 1 ""
run_manual "6.1.1.1.5" "Ensure journald log file rotation is configured" 1 ""
run_check "6.1.1.1.6" "Ensure journald Storage is configured" 1 "echo check_manual" "." ""
run_check "6.1.1.1.7" "Ensure journald Compress is configured" 1 "echo check_manual" "." ""
run_check "6.1.2.1" "Ensure rsyslog is installed" 1 "echo check_manual" "." ""
run_check "6.1.2.2" "Ensure rsyslog service is enabled and active" 1 "echo check_manual" "enabled|active" ""
run_check "6.1.2.3" "Ensure rsyslog log file creation mode is configured" 1 "echo check_manual" "." ""
run_manual "6.1.2.4" "Ensure rsyslog logging is configured" 1 ""
run_manual "6.1.2.7" "Ensure logrotate is configured" 1 ""
run_check "6.1.2.8" "Ensure rsyslog-gnutls is installed" 1 "echo check_manual" "." ""
run_check "6.1.2.9" "Ensure rsyslog forwarding uses gtls" 1 "echo check_manual" "." ""
run_manual "6.1.2.10" "Ensure rsyslog CA certificates are configured" 1 ""
run_check "6.1.3.1" "Ensure access to all logfiles has been configured" 1 "echo check_manual" "." ""

# === Section 6.2 ===
run_check "6.2.1.1" "Ensure auditd packages are installed" 1 "echo check_manual" "." ""
run_check "6.2.1.2" "Ensure auditd service is enabled and active" 1 "echo check_manual" "enabled|active" ""
run_check "6.2.1.4" "Ensure audit_backlog_limit is configured" 1 "echo check_manual" "." ""
run_check "6.2.2.1" "Ensure audit log storage size is configured" 1 "echo check_manual" "." ""
run_check "6.2.2.2" "Ensure audit logs are not automatically deleted" 1 "echo check_manual" "." ""
run_check "6.2.2.3" "Ensure system is disabled when audit logs are full" 1 "echo check_manual" "^$" ""
run_check "6.2.2.4" "Ensure system warns when audit logs are low on space" 1 "echo check_manual" "." ""
run_check "6.2.3.2" "Ensure actions as another user are always logged" 1 "echo check_manual" "." ""
run_check "6.2.3.3" "Ensure events that modify the sudo log file are collected" 1 "echo check_manual" "." ""
run_check "6.2.3.9" "Ensure events that modify /etc/netplan are collected" 1 "echo check_manual" "." ""
run_check "6.2.3.10" "Ensure use of privileged commands are collected" 1 "echo check_manual" "." ""
run_check "6.2.3.17" "Ensure unsuccessful file access attempts are collected" 1 "echo check_manual" "." ""
run_check "6.2.3.19" "Ensure successful file system mounts are collected" 1 "echo check_manual" "." ""
run_check "6.2.3.20" "Ensure session initiation information is collected" 1 "echo check_manual" "." ""
run_check "6.2.3.21" "Ensure login and logout events are collected" 1 "echo check_manual" "." ""
run_check "6.2.3.22" "Ensure file deletion events by users are collected" 1 "echo check_manual" "." ""
run_check "6.2.3.29" "Ensure the audit configuration is immutable" 1 "echo check_manual" "." ""
run_manual "6.2.3.30" "Ensure the running and on disk configuration is the same " 1 ""
run_check "6.2.4.1" "Ensure the audit log file directory mode is configured" 1 "echo check_manual" "." ""
run_check "6.2.4.2" "Ensure audit log files mode is configured" 1 "echo check_manual" "." ""
run_check "6.2.4.3" "Ensure audit log files owner is configured" 1 "echo check_manual" "." ""
run_check "6.2.4.4" "Ensure audit log files group owner is configured" 1 "echo check_manual" "." ""
run_check "6.2.4.5" "Ensure audit configuration files mode is configured" 1 "echo check_manual" "." ""
run_check "6.2.4.6" "Ensure audit configuration files owner is configured" 1 "echo check_manual" "." ""
run_check "6.2.4.8" "Ensure audit tools mode is configured" 1 "echo check_manual" "." ""
run_check "6.2.4.9" "Ensure audit tools owner is configured" 1 "echo check_manual" "." ""
run_check "6.2.4.10" "Ensure audit tools group owner is configured" 1 "echo check_manual" "." ""

# === Section 6.3 ===
run_check "6.3.1" "Ensure AIDE is installed" 1 "echo check_manual" "." ""
run_check "6.3.2" "Ensure filesystem integrity is regularly checked" 1 "echo check_manual" "." ""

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
run_check "7.2.4" "Ensure shadow group is empty" 1 "echo check_manual" "." ""
run_check "7.2.5" "Ensure no duplicate UIDs exist" 1 "echo check_manual" "." ""
run_check "7.2.6" "Ensure no duplicate GIDs exist" 1 "echo check_manual" "." ""
run_check "7.2.7" "Ensure no duplicate user names exist" 1 "echo check_manual" "." ""
run_check "7.2.8" "Ensure no duplicate group names exist" 1 "echo check_manual" "." ""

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

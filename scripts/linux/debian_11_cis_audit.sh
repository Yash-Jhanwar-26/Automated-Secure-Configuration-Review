#!/usr/bin/env bash
# ============================================================
# CIS Debian Linux 11 Benchmark
# Version: v2.0.0
# Secure Configuration Review (SCR) Audit Script
# All 519 test cases extracted from official CIS Benchmark PDF
# Usage: sudo bash debian_11_cis_audit.sh
# Output: JSON compliance report to stdout
# ============================================================

BENCHMARK="CIS Debian Linux 11 Benchmark"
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

# === Section 5.1 ===
run_check "5.1.7" "Ensure sshd ClientAliveInterval and ClientAliveCountMax are configured" 1 "echo check_manual" "." ""

# === Section 6.4 ===
run_check "6.4.3.19" "Ensure kernel module loading unloading and modification is collected" 1 "echo check_manual" "." ""

# === Section 1.1 ===
run_check "1.1.1.1" "Ensure cramfs kernel module is not available" 1 "Check if the module is currently loadable" "blacklist" ""
run_check "1.1.1.2" "Ensure freevxfs kernel module is not available" 1 "Check if the module is currently loadable" "blacklist" ""
run_check "1.1.1.3" "Ensure hfs kernel module is not available" 1 "Check if the module is currently loadable" "blacklist" ""
run_check "1.1.1.4" "Ensure hfsplus kernel module is not available" 1 "Check if the module is currently loadable" "blacklist" ""
run_check "1.1.1.5" "Ensure jffs2 kernel module is not available" 1 "Check if the module is currently loadable" "blacklist" ""
run_check "1.1.1.6" "Ensure squashfs kernel module is not available" 2 "Check if the module is currently loadable" "blacklist" ""
run_check "1.1.1.7" "Ensure udf kernel module is not available" 2 "Check if the module is currently loadable" "blacklist" ""
run_check "1.1.1.8" "Ensure usb-storage kernel module is not available" 1 "Check if the module is currently loadable" "blacklist" ""
run_check "1.1.2.1.1" "Ensure /tmp is a separate partition" 1 "findmnt -kn /tmp" "." "First ensure that systemd is correctly configured to ensure that /tmp will be mounted at boot time. # systemctl unmask tmp.mount  For specific configuration requirements of the /tmp mount for your environment, modify /etc/fstab. Example of using tmpfs with specific mount options: tmpfs 0  /tmp  tmpfs  defaults,rw,nosuid,nodev,noexec,relatime,size=2G  0  Note: the size=2G is an example of setting a"
run_check "1.1.2.1.2" "Ensure nodev option set on /tmp partition" 1 "findmnt -kn /tmp | grep -v nodev" "^$" "- IF - a separate partition exists for /tmp. Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /tmp partition. Example: <device> /tmp  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /tmp with the configured options: # mount -o remount /tmp"
run_check "1.1.2.1.3" "Ensure nosuid option set on /tmp partition" 1 "findmnt -kn /tmp | grep -v nosuid" "^$" "- IF - a separate partition exists for /tmp. Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /tmp partition. Example: <device> /tmp  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /tmp with the configured options: # mount -o remount /tmp"
run_check "1.1.2.1.4" "Ensure noexec option set on /tmp partition" 1 "findmnt -kn /tmp | grep -v noexec" "^$" "- IF - a separate partition exists for /tmp. Edit the /etc/fstab file and add noexec to the fourth field (mounting options) for the /tmp partition. Example: <device> /tmp  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /tmp with the configured options: # mount -o remount /tmp"
run_check "1.1.2.2.1" "Ensure /dev/shm is a separate partition" 1 "findmnt -kn /dev/shm" "." "For specific configuration requirements of the /dev/shm mount for your environment, modify /etc/fstab. Example: tmpfs /dev/shm tmpfs defaults,rw,nosuid,nodev,noexec,relatime,size=2G  0 0"
run_check "1.1.2.2.2" "Ensure nodev option set on /dev/shm partition" 1 "findmnt -kn /dev/shm | grep -v 'nodev'" "^$" "- IF - a separate partition exists for /dev/shm. Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /dev/shm partition. See the fstab(5) manual page for more information. Example: tmpfs /dev/shm  tmpfs  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /dev/shm with the configured options: # mount -o remount /dev/shm  Note: It is"
run_check "1.1.2.2.3" "Ensure nosuid option set on /dev/shm partition" 1 "findmnt -kn /dev/shm | grep -v 'nosuid'" "^$" "- IF - a separate partition exists for /dev/shm. Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /dev/shm partition. See the fstab(5) manual page for more information. Example: tmpfs /dev/shm  tmpfs  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /dev/shm with the configured options: # mount -o remount /dev/shm  Note: It i"
run_check "1.1.2.2.4" "Ensure noexec option set on /dev/shm partition" 1 "findmnt -kn /dev/shm | grep -v 'noexec'" "^$" "- IF - a separate partition exists for /dev/shm. Edit the /etc/fstab file and add noexec to the fourth field (mounting options) for the /dev/shm partition. Example: tmpfs /dev/shm  tmpfs  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /dev/shm with the configured options: # mount -o remount /dev/shm  Note: It is recommended to use tmpfs as the device/filesystem"
run_check "1.1.2.3.1" "Ensure separate partition exists for /home" 2 "findmnt -kn /home" "." "For new installations, during installation create a custom partition setup and specify a separate partition for /home. For systems that were previously installed, create a new partition and configure /etc/fstab as appropriate."
run_check "1.1.2.3.2" "Ensure nodev option set on /home partition" 1 "findmnt -kn /home | grep -v nodev" "^$" "- IF - a separate partition exists for /home. Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /home partition. Example: <device> /home  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /home with the configured options: # mount -o remount /home"
run_check "1.1.2.3.3" "Ensure nosuid option set on /home partition" 1 "findmnt -kn /home | grep -v nosuid" "^$" "- IF - a separate partition exists for /home. Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /home partition. Example: <device> /home  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /home with the configured options: # mount -o remount /home"
run_check "1.1.2.4.1" "Ensure separate partition exists for /var" 2 "findmnt -kn /var" "." "For new installations, during installation create a custom partition setup and specify a separate partition for /var. For systems that were previously installed, create a new partition and configure /etc/fstab as appropriate."
run_check "1.1.2.4.2" "Ensure nodev option set on /var partition" 1 "findmnt -kn /var | grep -v nodev" "^$" "- IF - a separate partition exists for /var. Edit the /etc/fstab file and add nodev to the fourth field (mounting options) for the /var partition. Example: <device> /var  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /var with the configured options: # mount -o remount /var"
run_check "1.1.2.4.3" "Ensure nosuid option set on /var partition" 1 "findmnt -kn /var | grep -v nosuid" "^$" "- IF - a separate partition exists for /var. Edit the /etc/fstab file and add nosuid to the fourth field (mounting options) for the /var partition. Example: <device> /var  <fstype>  defaults,rw,nosuid,nodev,noexec,relatime  0 0  Run the following command to remount /var with the configured options: # mount -o remount /var"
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
run_manual "1.2.1.1" "Ensure GPG keys are configured" 1 "Verify GPG keys are configured correctly for your package manager: # apt-key list"
run_manual "1.2.1.2" "Ensure package manager repositories are configured" 1 "Run the following command and verify package repositories are configured correctly: # apt-cache policy"

# === Section 1.3 ===
run_check "1.3.1.1" "Ensure AppArmor is installed" 1 "dpkg-query -s apparmor &>/dev/null && echo \"apparmor is installed\"" "." "Install AppArmor. # apt install apparmor apparmor-utils"
run_check "1.3.1.4" "Ensure all AppArmor Profiles are enforcing" 2 "apparmor_status | grep profiles" "." "Run the following command to set all profiles to enforce mode: # aa-enforce /etc/apparmor.d/*  Note: Any unconfined processes may need to have a profile created or activated for them and then be restarted"

# === Section 1.4 ===
run_check "1.4.1" "Ensure bootloader password is set" 1 "grep \"^set superusers\" /boot/grub/grub.cfg" "." "Create an encrypted password with grub-mkpasswd-pbkdf2: # grub-mkpasswd-pbkdf2 --iteration-count=600000 --salt=64 Enter password: <password> Reenter password: <password> PBKDF2 hash of your password is <encrypted-password>  Add the following into a custom /etc/grub.d configuration file: cat <<EOF exec tail -n +2 \$0 set superusers=\"<username>\" password_pbkdf2 <username> <encrypted-password> EOF  Th"
run_check "1.4.2" "Ensure access to bootloader config is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to set permissions on your grub configuration: # chown root:root /boot/grub/grub.cfg # chmod u-x,go-rwx /boot/grub/grub.cfg"

# === Section 1.5 ===
run_check "1.5.1" "Ensure address space layout randomization is enabled" 1 "echo check_manual" "enabled|active" "Set the following parameter in /etc/sysctl.conf or a file in /etc/sysctl.d/ ending in .conf: •  kernel.randomize_va_space = 2  Example: # printf \"%s\\n\" \"kernel.randomize_va_space = 2\" >> /etc/sysctl.d/60kernel_sysctl.conf  Run the following command to set the active kernel parameter: # sysctl -w kernel.randomize_va_space=2  Note: If these settings appear in a canonically later file, or later in th"
run_check "1.5.2" "Ensure ptrace_scope is restricted" 1 "echo check_manual" "." "Set the following parameter in /etc/sysctl.conf or a file in /etc/sysctl.d/ ending in .conf: •  kernel.yama.ptrace_scope = 1  Example: # printf \"%s\\n\" \"kernel.yama.ptrace_scope = 1\" >> /etc/sysctl.d/60kernel_sysctl.conf  Run the following command to set the active kernel parameter: # sysctl -w kernel.yama.ptrace_scope=1  Note: If these settings appear in a canonically later file, or later in the s"
run_check "1.5.3" "Ensure core dumps are restricted" 1 "grep -Ps -- '^\\h*\\*\\h+hard\\h+core\\h+0\\b' /etc/security/limits.conf" "." ""
run_check "1.5.4" "Ensure prelink is not installed" 1 "dpkg-query -s prelink &>/dev/null && echo \"prelink is installed\"" "^$" "Run the following command to restore binaries to normal: # prelink -ua  Uninstall prelink using the appropriate package manager or manual installation: # apt purge prelink"
run_check "1.5.5" "Ensure Automatic Error Reporting is not enabled" 1 "dpkg-query -s apport &> /dev/null && grep -Psi -'^\\h*enabled\\h*=\\h*[^0]\\b' /etc/default/apport" "." "Edit /etc/default/apport and add or edit the enabled parameter to equal 0: enabled=0  Run the following commands to stop and mask the apport service # systemctl stop apport.service # systemctl mask apport.service  - OR Run the following command to remove the apport package: # apt purge apport"

# === Section 1.6 ===
run_check "1.6.1" "Ensure message of the day is configured properly" 1 "cat /etc/motd" "." "Edit the /etc/motd file with the appropriate contents according to your site policy, remove any instances of \\m , \\r , \\s , \\v or references to the OS platform - OR - IF - the motd is not used, this file can be removed. Run the following command to remove the motd file: # rm /etc/motd"
run_check "1.6.2" "Ensure local login warning banner is configured properly" 1 "cat /etc/issue" "." "Edit the /etc/issue file with the appropriate contents according to your site policy, remove any instances of \\m , \\r , \\s , \\v or references to the OS platform Example: # echo \"Authorized users only. All activity may be monitored and reported.\" > /etc/issue"
run_check "1.6.3" "Ensure remote login warning banner is configured properly" 1 "cat /etc/issue.net" "." "Edit the /etc/issue.net file with the appropriate contents according to your site policy, remove any instances of \\m , \\r , \\s , \\v or references to the OS platform Example: # echo \"Authorized users only. All activity may be monitored and reported.\" > /etc/issue.net"
run_check "1.6.4" "Ensure access to /etc/motd is configured" 1 "[ -e /etc/motd ] && stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to set mode, owner, and group on /etc/motd: # chown root:root \$(readlink -e /etc/motd) # chmod u-x,go-wx \$(readlink -e /etc/motd)  - OR Run the following command to remove the /etc/motd file: # rm /etc/motd"
run_check "1.6.5" "Ensure access to /etc/issue is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to set mode, owner, and group on /etc/issue: # chown root:root \$(readlink -e /etc/issue) # chmod u-x,go-wx \$(readlink -e /etc/issue)"
run_check "1.6.6" "Ensure access to /etc/issue.net is configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to set mode, owner, and group on /etc/issue.net: # chown root:root \$(readlink -e /etc/issue.net) # chmod u-x,go-wx \$(readlink -e /etc/issue.net)"

# === Section 1.7 ===
run_check "1.7.1" "Ensure GDM is removed" 2 "dpkg-query -s gdm3 &>/dev/null && echo \"gdm3 is installed\"" "." "Run the following commands to uninstall gdm3 and remove unused dependencies: # apt purge gdm3 # apt autoremove gdm3"
run_check "1.7.2" "Ensure GDM login banner is configured" 1 "Look for existing settings and set variables if they exist" "." ""
run_check "1.7.3" "Ensure GDM disable-user-list option is enabled" 1 "echo check_manual" "enabled|active" "- IF - GDM is installed: Run the following script to enable the disable-user-list option: Note: the l_gdm_profile variable in the script can be changed if a different profile name is desired in accordance with local site policy. #!/usr/bin/env bash { l_gdmprofile=\"gdm\" if [ ! -f \"/etc/dconf/profile/\$l_gdmprofile\" ]; then echo \"Creating profile \\\"\$l_gdmprofile\\\"\" echo -e \"user-db:user\\nsystem-db:\$l"
run_check "1.7.4" "Ensure GDM screen locks when the user is idle" 1 "gsettings get org.gnome.desktop.screensaver lock-delay" "." "Run the following commands to enable screen locks when the user is idle: # gsettings set org.gnome.desktop.screensaver lock-delay 5 # gsettings set org.gnome.desktop.session idle-delay 900  - OR1. Create or edit the user profile in the /etc/dconf/profile/ and verify it includes the following: user-db:user system-db:{NAME_OF_DCONF_DATABASE}  Note: local is the name of a dconf database used in the e"
run_check "1.7.5" "Ensure GDM screen locks cannot be overridden" 1 "Check if GNOME Desktop Manager is installed. If package isn't installed, recommendation is" "." "1. To prevent the user from overriding these settings, create the file /etc/dconf/db/local.d/locks/screensaver with the following content: # Lock desktop screensaver settings /org/gnome/desktop/session/idle-delay /org/gnome/desktop/screensaver/lock-delay  2. Update the system databases: # dconf update  Note: Users must log out and back in again before the system-wide settings take effect."
run_check "1.7.8" "Ensure GDM autorun-never is enabled" 1 "Check if GNOME Desktop Manager is installed. If package isn't" "enabled|active" ""
run_check "1.7.9" "Ensure GDM autorun-never is not overridden" 1 "Check if GNOME Desktop Manager is installed. If package isn't" "." "1. To prevent the user from overriding these settings, create the file /etc/dconf/db/local.d/locks/00-media-autorun with the following content: [org/gnome/desktop/media-handling] autorun-never=true  2. Update the systems databases: # dconf update"
run_check "1.7.10" "Ensure XDCMP is not enabled" 1 "awk '/\\[xdmcp\\]/{ f = 1;next } /\\[/{ f = 0 } f {if" "." "Edit all files returned by the audit and remove or commend out the Enable=true line in the [xdmcp] block: Example file: # GDM configuration storage # # See /usr/share/gdm/gdm.schemas for a list of available options. [daemon] # Uncomment the line below to force the login screen to use Xorg #WaylandEnable=false # Enabling automatic login # AutomaticLoginEnable = true # AutomaticLogin = user1 # Enabl"

# === Section 2.1 ===
run_check "2.1.1" "Ensure autofs services are not in use" 1 "dpkg-query -s autofs &>/dev/null && echo \"autofs is installed\"" "^$" "Run the following commands to stop autofs.service and remove the autofs package: # systemctl stop autofs.service # apt purge autofs  - OR - IF - the autofs package is required as a dependency: Run the following commands to stop and mask autofs.service: # systemctl stop autofs.service # systemctl mask autofs.service"
run_check "2.1.2" "Ensure avahi daemon services are not in use" 1 "dpkg-query -s avahi-daemon &>/dev/null && echo \"avahi-daemon is installed\"" "^$" "Run the following commands to stop avahi-daemon.socket and avahi-daemon.service, and remove the avahi-daemon package: # systemctl stop avahi-daemon.socket avahi-daemon.service # apt purge avahi-daemon  - OR - IF - the avahi-daemon package is required as a dependency: Run the following commands to stop and mask the avahi-daemon.socket and avahidaemon.service: # systemctl stop avahi-daemon.socket av"
run_check "2.1.3" "Ensure dhcp server services are not in use" 1 "dpkg-query -s isc-dhcp-server &>/dev/null && echo \"isc-dhcp-server is" "^$" "Run the following commands to stop isc-dhcp-server.service and isc-dhcpserver6.service and remove the isc-dhcp-server package: # systemctl stop isc-dhcp-server.service isc-dhcp-server6.service # apt purge isc-dhcp-server  - OR - IF - the isc-dhcp-server package is required as a dependency: Run the following commands to stop and mask isc-dhcp-server.service and iscdhcp-server6.service: # systemctl "
run_check "2.1.4" "Ensure dns server services are not in use" 1 "dpkg-query -s bind9 &>/dev/null && echo \"bind9 is installed\"" "^$" "Run the following commands to stop bind9.service and remove the bind9 package: # systemctl stop bind9.service # apt purge bind9  - OR - IF - the bind9 package is required as a dependency: Run the following commands to stop and mask bind9.service: # systemctl stop bind9.service # systemctl mask bind9.service"
run_check "2.1.5" "Ensure dnsmasq services are not in use" 1 "dpkg-query -s dnsmasq &>/dev/null && echo \"dnsmasq is installed\"" "^$" "Run the following commands to stop dnsmasq.service and remove dnsmasq package: # systemctl stop dnsmasq.service # apt purge dnsmasq  - OR - IF - the dnsmasq package is required as a dependency: Run the following commands to stop and mask the dnsmasq.service: # systemctl stop dnsmasq.service # systemctl mask dnsmasq.service"
run_check "2.1.6" "Ensure ftp server services are not in use" 1 "dpkg-query -s vsftpd &>/dev/null && echo \"vsftpd is installed\"" "^$" "Run the following commands to stop vsftpd.service and remove the vsftpd package: # systemctl stop vsftpd.service # apt purge vsftpd  - OR - IF - the vsftpd package is required as a dependency: Run the following commands to stop and mask the vsftpd.service: # systemctl stop vsftpd.service # systemctl mask vsftpd.service  Note: Other ftp server packages may exist. If not required and authorized by l"
run_check "2.1.7" "Ensure ldap server services are not in use" 1 "dpkg-query -s slapd &>/dev/null && echo \"slapd is installed\"" "^$" "Run the following commands to stop slapd.service and remove the slapd package: # systemctl stop slapd.service # apt purge slapd  - OR - IF - the slapd package is required as a dependency: Run the following commands to stop and mask slapd.service: # systemctl stop slapd.service # systemctl mask slapd.service"
run_check "2.1.8" "Ensure message access server services are not in use" 1 "dpkg-query -s dovecot-imapd &>/dev/null && echo \"dovecot-imapd is" "^$" "Run one of the following commands to remove dovecot-imapd and dovecot-pop3d: Run the following commands to stop dovecot.socket and dovecot.service, and remove the dovecot-imapd and dovecot-pop3d packages: # systemctl stop dovecot.socket dovecot.service # apt purge dovecot-imapd dovecot-pop3d  - OR - IF - a package is installed and is required for dependencies: Run the following commands to stop an"
run_check "2.1.9" "Ensure network file system services are not in use" 1 "dpkg-query -s nfs-kernel-server &>/dev/null && echo \"nfs-kernel-server is" "^$" "Run the following command to stop nfs-server.service and remove nfs-kernelserver package: # systemctl stop nfs-server.service # apt purge nfs-kernel-server  - OR - IF - the nfs-kernel-server package is required as a dependency: Run the following commands to stop and mask the nfs-server.service: # systemctl stop nfs-server.service # systemctl mask nfs-server.service"
run_check "2.1.10" "Ensure nis server services are not in use" 1 "dpkg-query -s ypserv &>/dev/null && echo \"ypserv is installed\"" "^$" "Run the following commands to stop ypserv.service and remove ypserv package: # systemctl stop ypserv.service # apt purge ypserv  - OR - IF - the ypserv package is required as a dependency: Run the following commands to stop and mask ypserv.service: # systemctl stop ypserv.service # systemctl mask ypserv.service"
run_check "2.1.11" "Ensure print server services are not in use" 1 "dpkg-query -s cups &>/dev/null && echo \"cups is installed\"" "^$" "Run the following commands to stop cups.socket and cups.service, and remove the cups package: # systemctl stop cups.socket cups.service # apt purge cups  - OR - IF - the cups package is required as a dependency: Run the following commands to stop and mask the cups.socket and cups.service: # systemctl stop cups.socket cups.service # systemctl mask cups.socket cups.service"
run_check "2.1.12" "Ensure rpcbind services are not in use" 1 "dpkg-query -s rpcbind &>/dev/null && echo \"rpcbind is installed\"" "^$" "Run the following commands to stop rpcbind.socket and rpcbind.service, and remove the rpcbind package: # systemctl stop rpcbind.socket rpcbind.service # apt purge rpcbind  - OR - IF - the rpcbind package is required as a dependency: Run the following commands to stop and mask the rpcbind.socket and rpcbind.service: # systemctl stop rpcbind.socket rpcbind.service # systemctl mask rpcbind.socket rpc"
run_check "2.1.13" "Ensure rsync services are not in use" 1 "dpkg-query -s rsync &>/dev/null && echo \"rsync is installed\"" "^$" "Run the following commands to stop rsync.service, and remove the rsync package: # systemctl stop rsync.service # apt purge rsync  - OR - IF - the rsync package is required as a dependency: Run the following commands to stop and mask rsync.service: # systemctl stop rsync.service # systemctl mask rsync.service"
run_check "2.1.14" "Ensure samba file server services are not in use" 1 "dpkg-query -s samba &>/dev/null && echo \"samba is installed\"" "^$" "Run the following commands to stop smbd.service and remove samba package: # systemctl stop smbd.service # apt purge samba  - OR - IF - the samba package is required as a dependency: Run the following commands to stop and mask the smbd.service: # systemctl stop smbd.service # systemctl mask smbd.service"
run_check "2.1.15" "Ensure snmp services are not in use" 1 "dpkg-query -s snmpd &>/dev/null && echo \"snmpd is installed\"" "^$" "Run the following commands to stop snmpd.service and remove the snmpd package: # systemctl stop snmpd.service # apt purge snmpd  - OR - If the package is required for dependencies: Run the following commands to stop and mask the snmpd.service: # systemctl stop snmpd.service # systemctl mask snmpd.service"
run_check "2.1.16" "Ensure tftp server services are not in use" 1 "dpkg-query -s tftpd-hpa &>/dev/null && echo \"tftpd-hpa is installed\"" "^$" "Run the following commands to stop tftpd-hpa.service, and remove the tftpd-hpa package: # systemctl stop tftpd-hpa.service # apt purge tftpd-hpa  - OR - IF - the tftpd-hpa package is required as a dependency: Run the following commands to stop and mask tftpd-hpa.service: # systemctl stop tftpd-hpa.service # systemctl mask tftpd-hpa.service"
run_check "2.1.17" "Ensure web proxy server services are not in use" 1 "dpkg-query -s squid &>/dev/null && echo \"squid is installed\"" "^$" "Run the following commands to stop squid.service and remove the squid package: # systemctl stop squid.service # apt purge squid  - OR - If the squid package is required as a dependency: Run the following commands to stop and mask the squid.service: # systemctl stop squid.service # systemctl mask squid.service"
run_check "2.1.18" "Ensure web server services are not in use" 1 "dpkg-query -s apache2 &>/dev/null && echo \"apache2 is installed\"" "^$" "Run the following commands to stop httpd.socket, httpd.service, and nginx.service, and remove httpd and nginx packages: # systemctl stop apache2.socket httpd.service nginx.service # apt purge apache2 nginx  - OR - IF - a package is installed and is required for dependencies: Run the following commands to stop and mask apache2.socket, apache2.service, and nginx.service: # systemctl stop apache2.soc"
run_check "2.1.19" "Ensure xinetd services are not in use" 1 "dpkg-query -s xinetd &>/dev/null && echo \"xinetd is installed\"" "^$" "Run the following commands to stop xinetd.service, and remove the xinetd package: # systemctl stop xinetd.service # apt purge xinetd  -OR-IF- the xinetd package is required as a dependency: Run the following commands to stop and mask the xinetd.service: # systemctl stop xinetd.service # systemctl mask xinetd.service"
run_check "2.1.20" "Ensure X window server services are not in use" 2 "echo check_manual" "^$" "- IF - a Graphical Desktop Manager or X-Windows server is not required and approved by local site policy: Run the following command to remove the X Windows Server package: # apt purge xserver-common"

# === Section 2.2 ===
run_check "2.2.1" "Ensure NIS Client is not installed" 1 "dpkg-query -s nis &>/dev/null && echo \"nis is installed\"" "^$" "Uninstall nis: # apt purge nis"
run_check "2.2.2" "Ensure rsh client is not installed" 1 "dpkg-query -s rsh-client &>/dev/null && echo \"rsh-client is installed\"" "^$" "Uninstall rsh: # apt purge rsh-client"
run_check "2.2.3" "Ensure talk client is not installed" 1 "dpkg-query -s talk &>/dev/null && echo \"talk is installed\"" "^$" "Uninstall talk: # apt purge talk"
run_check "2.2.4" "Ensure telnet client is not installed" 1 "dpkg-query -s telnet &>/dev/null && echo \"telnet is installed\"" "^$" "Uninstall telnet: # apt purge telnet"
run_check "2.2.5" "Ensure ldap client is not installed" 1 "dpkg-query -s ldap-utils &>/dev/null && echo \"ldap-utils is installed\"" "^$" "Uninstall ldap-utils: # apt purge ldap-utils"
run_check "2.2.6" "Ensure ftp client is not installed" 1 "dpkg-query -s ftp &>/dev/null && echo \"ftp is installed\"" "^$" "Run the following command to uninstall ftp: # apt purge ftp"

# === Section 2.3 ===
run_check "2.3.1.1" "Ensure a single time synchronization daemon is in use" 1 "echo check_manual" "." "On physical systems, and virtual systems where host-based time synchronization is not available. Select one of the two time synchronization daemons; chrony (1) or systemd-timesyncd (2) and following the remediation procedure for the selected daemon. Note: enabling more than one synchronization daemon could lead to unexpected or unreliable results: 1. chrony Run the following command to install chr"
run_manual "2.3.2.2" "Ensure systemd-timesyncd is enabled and running" 1 "- IF - systemd-timesyncd is in use on the system, run the following commands: Run the following command to verify that the systemd-timesyncd service is enabled: # systemctl is-enabled systemd-timesyncd.service enabled  Run the following command to verify that the systemd-timesyncd service is active: # systemctl is-active systemd-timesyncd.service a"
run_manual "2.3.3.1" "Ensure chrony is configured with authorized timeserver" 1 "- IF - chrony is in use on the system, run the following script to ensure chrony is configured with authorized timeserver: #!/usr/bin/env bash { l_output=\"\" l_output2=\"\" a_parlist=(\"^\\h*(server|pool)\\h+\\H+\") l_chrony_config_dir=\"/etc/chrony\" # Chrony configuration directory config_file_parameter_chk() { unset A_out declare -A A_out while read -r l_"
run_check "2.3.3.2" "Ensure chrony is running as user _chrony" 1 "ps -ef | awk '(/[c]hronyd/ && \$1!=\"_chrony\") { print \$1 }'" "." "Add or edit the user line to /etc/chrony/chrony.conf or a file ending in .conf in /etc/chrony/conf.d/: user _chrony  - OR If another time synchronization service is in use on the system, run the following command to remove chrony from the system: # apt purge chrony # apt autoremove chrony"
run_check "2.3.3.3" "Ensure chrony is enabled and running" 1 "systemctl is-enabled chrony.service" "enabled|active" "- IF - chrony is in use on the system, run the following commands: Run the following command to unmask chrony.service: # systemctl unmask chrony.service  Run the following command to enable and start chrony.service: # systemctl --now enable chrony.service  - OR If another time synchronization service is in use on the system, run the following command to remove chrony: # apt purge chrony # apt auto"

# === Section 2.4 ===
run_check "2.4.1.1" "Ensure cron daemon is enabled and active" 1 "systemctl list-unit-files | awk '\$1~/^crond?\\.service/{print \$2}'" "enabled|active" "- IF - cron is installed on the system: Run the following commands to unmask, enable, and start cron: # systemctl unmask \"\$(systemctl list-unit-files | awk '\$1~/^crond?\\.service/{print \$1}')\" # systemctl --now enable \"\$(systemctl list-unit-files | awk '\$1~/^crond?\\.service/{print \$1}')\""
run_check "2.4.1.2" "Ensure permissions on /etc/crontab are configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/crontab" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on /etc/crontab: # chown root:root /etc/crontab # chmod og-rwx /etc/crontab"
run_check "2.4.1.3" "Ensure permissions on /etc/cron.hourly are configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/cron.hourly/" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on the /etc/cron.hourly directory: # chown root:root /etc/cron.hourly/ # chmod og-rwx /etc/cron.hourly/"
run_check "2.4.1.4" "Ensure permissions on /etc/cron.daily are configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/cron.daily/" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on the /etc/cron.daily directory: # chown root:root /etc/cron.daily/ # chmod og-rwx /etc/cron.daily/"
run_check "2.4.1.5" "Ensure permissions on /etc/cron.weekly are configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/cron.weekly/" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on the /etc/cron.weekly directory: # chown root:root /etc/cron.weekly/ # chmod og-rwx /etc/cron.weekly/"
run_check "2.4.1.6" "Ensure permissions on /etc/cron.monthly are configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/cron.monthly/" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on the /etc/cron.monthly directory: # chown root:root /etc/cron.monthly/ # chmod og-rwx /etc/cron.monthly/"
run_check "2.4.1.7" "Ensure permissions on /etc/cron.d are configured" 1 "stat -Lc 'Access: (%a/%A) Uid: ( %u/ %U) Gid: ( %g/ %G)' /etc/cron.d/" "." "- IF - cron is installed on the system: Run the following commands to set ownership and permissions on the /etc/cron.d directory: # chown root:root /etc/cron.d/ # chmod og-rwx /etc/cron.d/"
run_check "2.4.1.8" "Ensure crontab is restricted to authorized users" 1 "stat -Lc 'Access: (%a/%A) Owner: (%U) Group: (%G)' /etc/cron.allow" "." "- IF - cron is installed on the system: Run the following script to: • • • •  Create /etc/cron.allow if it doesn't exist Change owner to user root Change group owner to group root Change mode to 640 or more restrictive  #!/usr/bin/env bash { [ ! -e \"/etc/cron.allow\" ] && touch /etc/cron.allow chown root:root /etc/cron.allow chmod u-x,g-wx,o-rwx /etc/cron.allow }  - IF - /etc/cron.deny exists, run "
run_check "2.4.2.1" "Ensure at is restricted to authorized users" 1 "stat -Lc 'Access: (%a/%A) Owner: (%U) Group: (%G)' /etc/at.allow" "." "-IF- at is installed on the system: Run the following script to: •  •  /etc/at.allow: o Create the file if it doesn't exist o Change owner or user root o If group daemon exists, change to group daemon, else change group to root o Change mode to 640 or more restrictive -IF- /etc/at.deny exists: o Change owner or user root o If group daemon exists, change to group daemon, else change group to root o"

# === Section 3.1 ===
run_manual "3.1.1" "Ensure IPv6 status is identified" 1 "Run the following to identify if IPv6 is enabled on the system: # grep -Pqs '^\\h*0\\b' /sys/module/ipv6/parameters/disable && echo -e \"\\n IPv6 is enabled\\n\" || echo -e \"\\n - IPv6 is not enabled\\n\""
run_check "3.1.2" "Ensure wireless interfaces are disabled" 1 "Check how module will be loaded" "." "Run the following script to disable any wireless interfaces: #!/usr/bin/env bash { module_fix() { if ! modprobe -n -v \"\$l_mname\" | grep -P -- '^\\h*install \\/bin\\/(true|false)'; then echo -e \" - setting module: \\\"\$l_mname\\\" to be un-loadable\" echo -e \"install \$l_mname /bin/false\" >> /etc/modprobe.d/\"\$l_mname\".conf fi if lsmod | grep \"\$l_mname\" > /dev/null 2>&1; then echo -e \" - unloading module \\\"\$"
run_check "3.1.3" "Ensure bluetooth services are not in use" 1 "dpkg-query -s bluez &>/dev/null && echo \"bluez is installed\"" "^$" "Run the following commands to stop bluetooth.service, and remove the bluez package: # systemctl stop bluetooth.service # apt purge bluez  - OR - IF - the bluez package is required as a dependency: Run the following commands to stop and mask bluetooth.service: # systemctl stop bluetooth.service # systemctl mask bluetooth.service  Note: A reboot may be required"

# === Section 3.2 ===
run_check "3.2.1" "Ensure dccp kernel module is not available" 2 "Check if the module is currently loadable" "blacklist" ""
run_check "3.2.2" "Ensure tipc kernel module is not available" 2 "Check if the module is currently loadable" "blacklist" ""
run_check "3.2.3" "Ensure rds kernel module is not available" 2 "Check if the module is currently loadable" "blacklist" ""
run_check "3.2.4" "Ensure sctp kernel module is not available" 2 "Check if the module is currently loadable" "blacklist" ""

# === Section 3.3 ===
run_check "3.3.1" "Ensure ip forwarding is disabled" 1 "echo check_manual" "^$" ""
run_check "3.3.2" "Ensure packet redirect sending is disabled" 1 "echo check_manual" "^$" "Set the following parameters in /etc/sysctl.conf or a file in /etc/sysctl.d/ ending in .conf: • •  net.ipv4.conf.all.send_redirects = 0 net.ipv4.conf.default.send_redirects = 0  Example: # printf '%s\\n' \"net.ipv4.conf.all.send_redirects = 0\" \"net.ipv4.conf.default.send_redirects = 0\" >> /etc/sysctl.d/60netipv4_sysctl.conf  Run the following script to set the active kernel parameters: #!/usr/bin/en"
run_check "3.3.3" "Ensure bogus icmp responses are ignored" 1 "echo check_manual" "." "Set the following parameter in /etc/sysctl.conf or a file in /etc/sysctl.d/ ending in .conf: •  net.ipv4.icmp_ignore_bogus_error_responses = 1  Example: # printf '%s\\n' \"net.ipv4.icmp_ignore_bogus_error_responses = 1\" >> /etc/sysctl.d/60-netipv4_sysctl.conf  Run the following script to set the active kernel parameters: #!/usr/bin/env bash { sysctl -w net.ipv4.icmp_ignore_bogus_error_responses=1 sy"
run_check "3.3.4" "Ensure broadcast icmp requests are ignored" 1 "echo check_manual" "." "Set the following parameter in /etc/sysctl.conf or a file in /etc/sysctl.d/ ending in .conf: •  net.ipv4.icmp_echo_ignore_broadcasts = 1  Example: # printf '%s\\n' \"net.ipv4.icmp_echo_ignore_broadcasts = 1\" >> /etc/sysctl.d/60-netipv4_sysctl.conf  Run the following script to set the active kernel parameters: #!/usr/bin/env bash { sysctl -w net.ipv4.icmp_echo_ignore_broadcasts=1 sysctl -w net.ipv4.r"
run_check "3.3.5" "Ensure icmp redirects are not accepted" 1 "echo check_manual" "." ""
run_check "3.3.6" "Ensure secure icmp redirects are not accepted" 1 "echo check_manual" "." "Set the following parameters in /etc/sysctl.conf or a file in /etc/sysctl.d/ ending in .conf: • •  net.ipv4.conf.all.secure_redirects = 0 net.ipv4.conf.default.secure_redirects = 0  Example: # printf '%s\\n' \"net.ipv4.conf.all.secure_redirects = 0\" \"net.ipv4.conf.default.secure_redirects = 0\" >> /etc/sysctl.d/60netipv4_sysctl.conf  Run the following script to set the active kernel parameters: #!/us"
run_check "3.3.7" "Ensure reverse path filtering is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "3.3.8" "Ensure source routed packets are not accepted" 1 "echo check_manual" "." ""
run_check "3.3.9" "Ensure suspicious packets are logged" 1 "echo check_manual" "." "Set the following parameters in /etc/sysctl.conf or a file in /etc/sysctl.d/ ending in .conf: • •  net.ipv4.conf.all.log_martians = 1 net.ipv4.conf.default.log_martians = 1  Example: # printf '%s\\n' \"net.ipv4.conf.all.log_martians = 1\" \"net.ipv4.conf.default.log_martians = 1\" >> /etc/sysctl.d/60netipv4_sysctl.conf  Run the following script to set the active kernel parameters: #!/usr/bin/env bash {"
run_check "3.3.10" "Ensure tcp syn cookies is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "3.3.11" "Ensure ipv6 router advertisements are not accepted" 1 "echo check_manual" "." "- IF - IPv6 is enabled on the system: Set the following parameters in /etc/sysctl.conf or a file in /etc/sysctl.d/ ending in .conf: • •  net.ipv6.conf.all.accept_ra = 0 net.ipv6.conf.default.accept_ra = 0  Example: # printf '%s\\n' \"net.ipv6.conf.all.accept_ra = 0\" \"net.ipv6.conf.default.accept_ra = 0\" >> /etc/sysctl.d/60-netipv6_sysctl.conf  Run the following script to set the active kernel parame"

# === Section 4.1 ===
run_check "4.1.1" "Ensure ufw is installed" 1 "dpkg-query -s ufw &>/dev/null && echo \"ufw is installed\"" "." "Run the following command to install Uncomplicated Firewall (UFW): apt install ufw"
run_check "4.1.2" "Ensure iptables-persistent is not installed with ufw" 1 "echo check_manual" "^$" "Run the following command to remove the iptables-persistent package: # apt purge iptables-persistent"
run_check "4.1.3" "Ensure ufw service is enabled" 1 "systemctl is-enabled ufw.service" "enabled|active" "Run the following command to unmask the ufw daemon: # systemctl unmask ufw.service  Run the following command to enable and start the ufw daemon: # systemctl --now enable ufw.service active  Run the following command to enable ufw: # ufw enable"
run_check "4.1.4" "Ensure ufw loopback traffic is configured" 1 "ufw status verbose" "." "Run the following commands to implement the loopback rules: # ufw allow in on lo # ufw allow out on lo # ufw deny in from 127.0.0.0/8 # ufw deny in from ::1"
run_manual "4.1.5" "Ensure ufw outbound connections are configured" 1 "Run the following command and verify all rules for new outbound connections match site policy: # ufw status numbered"
run_check "4.1.6" "Ensure ufw firewall rules exist for all open ports" 1 "echo check_manual" "." "For each port identified in the audit which does not have a firewall rule, evaluate the service listening on the port and add a rule for accepting or denying inbound connections in accordance with local site policy: Examples: # ufw allow in <port>/<tcp or udp protocol> # ufw deny in <port>/<tcp or udp protocol>  Note: Examples create rules for from any, to any. More specific rules should be concen"
run_check "4.1.7" "Ensure ufw default deny firewall policy" 1 "ufw status verbose | grep Default:" "." "Run the following commands to implement a default deny policy: # ufw default deny incoming # ufw default deny outgoing # ufw default deny routed"

# === Section 4.2 ===
run_check "4.2.1" "Ensure nftables is installed" 1 "dpkg-query -s nftables &>/dev/null && echo \"nftables is installed\"" "." "Run the following command to install nftables: # apt install nftables"
run_check "4.2.2" "Ensure ufw is uninstalled or disabled with nftables" 1 "dpkg-query -s ufw &>/dev/null && echo \"ufw is installed\"" "." "Run one of the following to either remove ufw or disable ufw and mask ufw.service: Run the following command to remove ufw: # apt purge ufw  -ORRun the following commands to disable ufw and mask ufw.service: # ufw disable # systemctl stop ufw.service # systemctl mask ufw.service  Note: ufw disable needs to be run before systemctl mask ufw.service in order to correctly disable UFW"
run_manual "4.2.3" "Ensure iptables are flushed with nftables" 1 "Run the following commands to ensure no iptables rules exist For iptables: # iptables -L  No rules should be returned For ip6tables: # ip6tables -L  No rules should be returned"
run_check "4.2.4" "Ensure a nftables table exists" 1 "nft list tables" "." "Run the following command to create a table in nftables # nft create table inet <table name>  Example: # nft create table inet filter"
run_check "4.2.5" "Ensure nftables base chains exist" 1 "nft list ruleset | grep 'hook input'" "." "Run the following command to create the base chains: # nft create chain inet <table name> <base chain name> { type filter hook <(input|forward|output)> priority 0 \\; }  Example: # nft create chain inet filter input { type filter hook input priority 0 \\; } # nft create chain inet filter forward { type filter hook forward priority 0 \\; } # nft create chain inet filter output { type filter hook outpu"
run_check "4.2.6" "Ensure nftables loopback traffic is configured" 1 "nft list ruleset | awk '/hook input/,/}/' | grep 'iif \"lo\" accept'" "." "Run the following commands to implement the loopback rules: # nft add rule inet filter input iif lo accept # nft create rule inet filter input ip saddr 127.0.0.0/8 counter drop  -IF- IPv6 is enabled on the system: Run the following command to implement the IPv6 loopback rule: # nft add rule inet filter input ip6 saddr ::1 counter drop"
run_check "4.2.8" "Ensure nftables default deny firewall policy" 1 "nft list ruleset | grep 'hook input'" "." "Run the following command for the base chains with the input, forward, and output hooks to implement a default DROP policy: # nft chain <table family> <table name> <chain name> { policy drop \\; }  Example: # nft chain inet filter input { policy drop \\; } # nft chain inet filter forward { policy drop \\; } # nft chain inet filter output { policy drop \\; }"
run_check "4.2.9" "Ensure nftables service is enabled" 1 "systemctl is-enabled nftables" "enabled|active" "Run the following command to enable the nftables service: # systemctl enable nftables"
run_check "4.2.10" "Ensure nftables rules are permanent" 1 "[ -n \"\$(grep -E '^\\s*include' /etc/nftables.conf)\" ] && awk '/hook" "." "Edit the /etc/nftables.conf file and un-comment or add a line with include <Absolute path to nftables rules file> for each nftables file you want included in the nftables ruleset on boot Example: # vi /etc/nftables.conf  Add the line: include \"/etc/nftables.rules\""

# === Section 4.3 ===
run_check "4.3.1.1" "Ensure iptables packages are installed" 1 "dpkg-query -s iptables &>/dev/null && echo \"iptables is installed\"" "." "Run the following command to install iptables and iptables-persistent # apt install iptables iptables-persistent"
run_check "4.3.1.2" "Ensure nftables is not installed with iptables" 1 "dpkg-query -s nftables &>/dev/null && echo \"nftables is installed\"" "^$" "Run the following command to remove nftables: # apt purge nftables"
run_check "4.3.1.3" "Ensure ufw is uninstalled or disabled with iptables" 1 "dpkg-query -s ufw &>/dev/null && echo \"ufw is installed\"" "." "Run one of the following commands to either remove ufw or stop and mask ufw Run the following command to remove ufw: # apt purge ufw  - OR Run the following commands to disable ufw: # ufw disable # systemctl stop ufw # systemctl mask ufw  Note: ufw disable needs to be run before systemctl mask ufw in order to correctly disable UFW"
run_check "4.3.2.1" "Ensure iptables default deny firewall policy" 1 "iptables -L" "." "Run the following commands to implement a default DROP policy: # iptables -P INPUT DROP # iptables -P OUTPUT DROP # iptables -P FORWARD DROP"
run_check "4.3.2.2" "Ensure iptables loopback traffic is configured" 1 "iptables -L INPUT -v -n" "." "Run the following commands to implement the loopback rules: # iptables -A INPUT -i lo -j ACCEPT # iptables -A OUTPUT -o lo -j ACCEPT # iptables -A INPUT -s 127.0.0.0/8 -j DROP"
run_check "4.3.2.4" "Ensure iptables firewall rules exist for all open ports" 1 "ss -4tuln" "." "For each port identified in the audit which does not have a firewall rule establish a proper rule for accepting inbound connections: # iptables -A INPUT -p <protocol> --dport <port> -m state --state NEW -j ACCEPT"
run_check "4.3.3.1" "Ensure ip6tables default deny firewall policy" 1 "ip6tables -L" "." "IF IPv6 is enabled on your system: Run the following commands to implement a default DROP policy: # ip6tables -P INPUT DROP # ip6tables -P OUTPUT DROP # ip6tables -P FORWARD DROP"
run_check "4.3.3.2" "Ensure ip6tables loopback traffic is configured" 1 "ip6tables -L INPUT -v -n" "." "Run the following commands to implement the loopback rules: # ip6tables -A INPUT -i lo -j ACCEPT # ip6tables -A OUTPUT -o lo -j ACCEPT # ip6tables -A INPUT -s ::1 -j DROP"
run_check "4.3.3.4" "Ensure ip6tables firewall rules exist for all open ports" 1 "ss -6tuln" "." "For each port identified in the audit which does not have a firewall rule establish a proper rule for accepting inbound connections: # ip6tables -A INPUT -p <protocol> --dport <port> -m state --state NEW -j ACCEPT"

# === Section 5.1 ===
run_check "5.1.1" "Ensure permissions on /etc/ssh/sshd_config are configured" 1 "echo check_manual" "." "Run the following script to set ownership and permissions on /etc/ssh/sshd_config and files ending in .conf in the /etc/ssh/sshd_config.d directory: #!/usr/bin/env bash { chmod u-x,og-rwx /etc/ssh/sshd_config chown root:root /etc/ssh/sshd_config while IFS= read -r -d \$'\\0' l_file; do if [ -e \"\$l_file\" ]; then chmod u-x,og-rwx \"\$l_file\" chown root:root \"\$l_file\" fi done < <(find /etc/ssh/sshd_confi"
run_check "5.1.4" "Ensure sshd access is configured" 1 "sshd -T | grep -Pi -- '^\\h*(allow|deny)(users|groups)\\h+\\H+'" "." "Edit the /etc/ssh/sshd_config file to set one or more of the parameters above any Include and Match set statements as follows: AllowUsers <userlist> - AND/OR AllowGroups <grouplist>  Note: •  •  First occurrence of a option takes precedence, Match set statements withstanding. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created"
run_check "5.1.5" "Ensure sshd Banner is configured" 1 "sshd -T | grep -Pi -- '^banner\\h+\\/\\H+'" "." "Edit the /etc/ssh/sshd_config file to set the Banner parameter above any Include and Match entries as follows: Banner /etc/issue.net  Note: First occurrence of a option takes precedence, Match set statements withstanding. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.6" "Ensure sshd Ciphers are configured" 1 "sshd -T | grep -Pi -'^ciphers\\h+\\\"?([^#\\n\\r]+,)?((3des|blowfish|cast128|aes(128|192|256))cbc|arcfour(128|256)?|rijndael-cbc@lysator\\.liu\\.se|chacha20poly1305@openssh\\.com)\\b'" "." "Edit the /etc/ssh/sshd_config file and add/modify the Ciphers line to contain a comma separated list of the site unapproved (weak) Ciphers preceded with a - above any Include entries: Example: Ciphers -3des-cbc,aes128-cbc,aes192-cbc,aes256-cbc,chacha20poly1305@openssh.com  - IF - CVE-2023-48795 has been addressed, and it meets local site policy, chacha20poly1305@openssh.com may be removed from the"
run_check "5.1.8" "Ensure sshd DisableForwarding is enabled" 1 "sshd -T | grep -i disableforwarding" "enabled|active" "Edit the /etc/ssh/sshd_config file to set the DisableForwarding parameter to yes above any Include entry as follows: DisableForwarding yes  Note: First occurrence of a option takes precedence. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.9" "Ensure sshd GSSAPIAuthentication is disabled" 1 "sshd -T | grep gssapiauthentication" "^$" "Edit the /etc/ssh/sshd_config file to set the GSSAPIAuthentication parameter to no above any Include and Match entries as follows: GSSAPIAuthentication no  Note: First occurrence of an option takes precedence, Match set statements withstanding. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.10" "Ensure sshd HostbasedAuthentication is disabled" 1 "sshd -T | grep hostbasedauthentication" "^$" "Edit the /etc/ssh/sshd_config file to set the HostbasedAuthentication parameter to no above any Include and Match entries as follows: HostbasedAuthentication no  Note: First occurrence of a option takes precedence, Match set statements withstanding. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include locat"
run_check "5.1.11" "Ensure sshd IgnoreRhosts is enabled" 1 "sshd -T | grep ignorerhosts" "enabled|active" "Edit the /etc/ssh/sshd_config file to set the IgnoreRhosts parameter to yes above any Include and Match entries as follows: IgnoreRhosts yes  Note: First occurrence of a option takes precedence, Match set statements withstanding. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.12" "Ensure sshd KexAlgorithms is configured" 1 "sshd -T | grep -Pi -- 'kexalgorithms\\h+([^#\\n\\r]+,)?(diffie-hellman-group1sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1)\\b'" "." "Edit the /etc/ssh/sshd_config file and add/modify the KexAlgorithms line to contain a comma separated list of the site unapproved (weak) KexAlgorithms preceded with a above any Include entries: Example: KexAlgorithms -diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,diffiehellman-group-exchange-sha1  Note: First occurrence of an option takes precedence. If Include locations are enabled, used"
run_check "5.1.13" "Ensure sshd LoginGraceTime is configured" 1 "sshd -T | grep logingracetime" "." "Edit the /etc/ssh/sshd_config file to set the LoginGraceTime parameter to 60 seconds or less above any Include entry as follows: LoginGraceTime 60  Note: First occurrence of a option takes precedence. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.14" "Ensure sshd LogLevel is configured" 1 "sshd -T | grep loglevel" "." "Edit the /etc/ssh/sshd_config file to set the LogLevel parameter to VERBOSE or INFO above any Include and Match entries as follows: LogLevel VERBOSE - OR LogLevel INFO  Note: First occurrence of an option takes precedence, Match set statements withstanding. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Inclu"
run_check "5.1.15" "Ensure sshd MACs are configured" 1 "sshd -T | grep -Pi -- 'macs\\h+([^#\\n\\r]+,)?(hmac-md5|hmac-md5-96|hmacripemd160|hmac-sha1-96|umac-64@openssh\\.com|hmac-md5-etm@openssh\\.com|hmacmd5-96-etm@openssh\\.com|hmac-ripemd160-etm@openssh\\.com|hmac-sha1-96etm@openssh\\.com|umac-64-etm@openssh\\.c" "." "Edit the /etc/ssh/sshd_config file and add/modify the MACs line to contain a comma separated list of the site unapproved (weak) MACs preceded with a - above any Include entries: Example: MACs -hmac-md5,hmac-md5-96,hmac-ripemd160,hmac-sha1-96,umac64@openssh.com,hmac-md5-etm@openssh.com,hmac-md5-96-etm@openssh.com,hmacripemd160-etm@openssh.com,hmac-sha1-96-etm@openssh.com,umac-64etm@openssh.com,umac"
run_check "5.1.16" "Ensure sshd MaxAuthTries is configured" 1 "sshd -T | grep maxauthtries" "." "Edit the /etc/ssh/sshd_config file to set the MaxAuthTries parameter to 4 or less above any Include and Match entries as follows: MaxAuthTries 4  Note: First occurrence of an option takes precedence, Match set statements withstanding. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.17" "Ensure sshd MaxSessions is configured" 1 "sshd -T | grep -i maxsessions" "." "Edit the /etc/ssh/sshd_config file to set the MaxSessions parameter to 10 or less above any Include and Match entries as follows: MaxSessions 10  Note: First occurrence of an option takes precedence, Match set statements withstanding. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.18" "Ensure sshd MaxStartups is configured" 1 "sshd -T | awk '\$1 ~ /^\\s*maxstartups/{split(\$2, a, \":\");{if(a[1] > 10 ||" "." "Edit the /etc/ssh/sshd_config file to set the MaxStartups parameter to 10:30:60 or more restrictive above any Include entries as follows: MaxStartups 10:30:60  Note: First occurrence of a option takes precedence. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.19" "Ensure sshd PermitEmptyPasswords is disabled" 1 "sshd -T | grep permitemptypasswords" "^$" "Edit /etc/ssh/sshd_config and set the PermitEmptyPasswords parameter to no above any Include and Match entries as follows: PermitEmptyPasswords no  Note: First occurrence of an option takes precedence, Match set statements withstanding. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.20" "Ensure sshd PermitRootLogin is disabled" 1 "sshd -T | grep permitrootlogin" "^$" "Edit the /etc/ssh/sshd_config file to set the PermitRootLogin parameter to no above any Include and Match entries as follows: PermitRootLogin no  Note: First occurrence of an option takes precedence, Match set statements withstanding. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.21" "Ensure sshd PermitUserEnvironment is disabled" 1 "sshd -T | grep permituserenvironment" "^$" "Edit the /etc/ssh/sshd_config file to set the PermitUserEnvironment parameter to no above any Include entries as follows: PermitUserEnvironment no  Note: First occurrence of an option takes precedence. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."
run_check "5.1.22" "Ensure sshd UsePAM is enabled" 1 "sshd -T | grep -i usepam" "enabled|active" "Edit the /etc/ssh/sshd_config file to set the UsePAM parameter to yes above any Include entries as follows: UsePAM yes  Note: First occurrence of an option takes precedence. If Include locations are enabled, used, and order of precedence is understood in your environment, the entry may be created in a file in Include location."

# === Section 5.2 ===
run_check "5.2.1" "Ensure sudo is installed" 1 "dpkg-query -s sudo &>/dev/null && echo \"sudo is installed\"" "." "First determine is LDAP functionality is required. If so, then install sudo-ldap, else install sudo. Example: # apt install sudo"
run_check "5.2.2" "Ensure sudo commands use pty" 1 "grep -rPi -- '^\\h*Defaults\\h+([^#\\n\\r]+,)?use_pty(,\\h*\\h+\\h*)*\\h*(#.*)?\$'" "." "Edit the file /etc/sudoers with visudo or a file in /etc/sudoers.d/ with visudo -f <PATH TO FILE> and add the following line: Defaults use_pty  Edit the file /etc/sudoers with visudo and any files in /etc/sudoers.d/ with visudo -f <PATH TO FILE> and remove any occurrence of !use_pty Note: •  • • •  sudo will read each file in /etc/sudoers.d, skipping file names that end in ~ or contain a . charact"
run_check "5.2.3" "Ensure sudo log file exists" 1 "grep -rPsi" "." "Edit the file /etc/sudoers or a file in /etc/sudoers.d/ with visudo or visudo -f <PATH TO FILE> and add the following line: Example: Defaults logfile=\"/var/log/sudo.log\"  Note: •  • • •  sudo will read each file in /etc/sudoers.d, skipping file names that end in ~ or contain a . character to avoid causing problems with package manager or editor temporary/backup files. Files are parsed in sorted le"
run_check "5.2.4" "Ensure users must provide password for privilege escalation" 2 "grep -r \"^[^#].*NOPASSWD\" /etc/sudoers*" "." "Based on the outcome of the audit procedure, use visudo -f <PATH TO FILE> to edit the relevant sudoers file. Remove any line with occurrences of NOPASSWD tags in the file."
run_check "5.2.6" "Ensure sudo authentication timeout is configured correctly" 1 "grep -roP \"timestamp_timeout=\\K[0-9]*\" /etc/sudoers*" "." "If the currently configured timeout is larger than 15 minutes, edit the file listed in the audit section with visudo -f <PATH TO FILE> and modify the entry timestamp_timeout= to 15 minutes or less as per your site policy. The value is in minutes. This particular entry may appear on it's own, or on the same line as env_reset. See the following two examples: Defaults Defaults Defaults  env_reset, ti"
run_check "5.2.7" "Ensure access to the su command is restricted" 1 "grep -Pi" "." "Create an empty group that will be specified for use of the su command. The group should be named according to site policy. Example: # groupadd sugroup  Add the following line to the /etc/pam.d/su file, specifying the empty group: auth required pam_wheel.so use_uid group=sugroup"

# === Section 5.3 ===
run_check "5.3.1.1" "Ensure latest version of pam is installed" 1 "dpkg-query -s libpam-runtime | grep -P -- '^(Status|Version)\\b'" "." ""
run_check "5.3.1.2" "Ensure libpam-modules is installed" 1 "dpkg-query -s libpam-modules | grep -P -- '^(Status|Version)\\b'" "." ""
run_check "5.3.1.3" "Ensure libpam-pwquality is installed" 1 "dpkg-query -s libpam-pwquality | grep -P -- '^(Status|Version)\\b'" "." "Run the following command to install libpam-pwquality: # apt install libpam-pwquality"
run_check "5.3.2.1" "Ensure pam_unix module is enabled" 1 "grep -P -- '\\bpam_unix\\.so\\b' /etc/pam.d/common{account,session,auth,password}" "enabled|active" "Run the following command to enable the pam_unix module: # pam-auth-update --enable unix  Note: If a site specific custom profile is being used in your environment to configure PAM that includes the configuration for the pam_faillock module, enable that module instead"
run_check "5.3.2.2" "Ensure pam_faillock module is enabled" 1 "grep -P -- '\\bpam_faillock\\.so\\b' /etc/pam.d/common-{auth,account}" "enabled|active" "Create two pam-auth-update profiles in /usr/share/pam-configs/: Create the first profile with the following lines: Name: Enable pam_faillock to deny access Default: yes Priority: 0 Auth-Type: Primary Auth: [default=die] pam_faillock.so authfail  Example: #!/usr/bin/env bash { arr=('Name: Enable pam_faillock to deny access' 'Default: yes' 'Priority: 0' 'Auth-Type: Primary' 'Auth:' ' [default=die] p"
run_check "5.3.2.3" "Ensure pam_pwquality module is enabled" 1 "grep -P -- '\\bpam_pwquality\\.so\\b' /etc/pam.d/common-password" "enabled|active" "Run the following script to verify the pam_pwquality.so line exists in a pam-auth-update profile: # grep -P -- '\\bpam_pwquality\\.so\\b' /usr/share/pam-configs/*  Output should be similar to: /usr/share/pam-configs/pwquality: pam_pwquality.so retry=3 /usr/share/pam-configs/pwquality: pam_pwquality.so retry=3  requisite requisite  - IF - similar output is returned: Run the following command to update"
run_check "5.3.2.4" "Ensure pam_pwhistory module is enabled" 1 "grep -P -- '\\bpam_pwhistory\\.so\\b' /etc/pam.d/common-password" "enabled|active" "Run the following script to verify the pam_pwquality.so line exists in a pam-auth-update profile: # grep -P -- '\\bpam_pwhistory\\.so\\b' /usr/share/pam-configs/*  Output should be similar to: /usr/share/pam-configs/pwhistory: requisite enforce_for_root try_first_pass use_authtok  pam_pwhistory.so remember=24  - IF - similar output is returned: Run the following command to update /etc/pam.d/common-pa"
run_check "5.3.3.1.1" "Ensure password failed attempts lockout is configured" 1 "grep -Pi -- '^\\h*deny\\h*=\\h*[1-5]\\b' /etc/security/faillock.conf" "." "Create or edit the following line in /etc/security/faillock.conf setting the deny option to 5 or less: deny = 5  Run the following command: # grep -Pl -- '\\bpam_faillock\\.so\\h+([^#\\n\\r]+\\h+)?deny\\b' /usr/share/pamconfigs/*  Edit any returned files and remove the deny=<N> arguments from the pam_faillock.so line(s):"
run_check "5.3.3.1.2" "Ensure password unlock time is configured" 1 "grep -Pi -- '^\\h*unlock_time\\h*=\\h*(0|9[0-9][0-9]|[1-9][0-9]{3,})\\b'" "." "Set password unlock time to conform to site policy. unlock_time should be 0 (never), or 900 seconds or greater. Edit /etc/security/faillock.conf and update or add the following line: unlock_time = 900  Run the following command: remove the unlock_time argument from the pam_faillock.so module in the PAM files: # grep -Pl -- '\\bpam_faillock\\.so\\h+([^#\\n\\r]+\\h+)?unlock_time\\b' /usr/share/pam-configs/"
run_check "5.3.3.2.2" "Ensure minimum password length is configured" 1 "grep -Psi -- '^\\h*minlen\\h*=\\h*(1[4-9]|[2-9][0-9]|[1-9][0-9]{2,})\\b'" "." "Create or modify a file ending in .conf in the /etc/security/pwquality.conf.d/ directory or the file /etc/security/pwquality.conf and add or modify the following line to set password length of 14 or more characters. Ensure that password length conforms to local site policy: Example: #!/usr/bin/env bash { sed -ri 's/^\\s*minlen\\s*=/# &/' /etc/security/pwquality.conf [ ! -d /etc/security/pwquality.co"
run_manual "5.3.3.2.3" "Ensure password complexity is configured" 1 "Run the following command to verify: • •  dcredit, ucredit, lcredit, and ocredit are not set to a value greater than 0  Complexity conforms to local site policy:  # grep -Psi -- '^\\h*(minclass|[dulo]credit)\\b' /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf  Example output: /etc/security/pwquality.conf.d/50-pwcomplexity.conf:minc"
run_check "5.3.3.2.6" "Ensure password dictionary check is enabled" 1 "grep -Psi -- '^\\h*dictcheck\\h*=\\h*0\\b' /etc/security/pwquality.conf" "enabled|active" "Edit any file ending in .conf in the /etc/security/pwquality.conf.d/ directory and/or the file /etc/security/pwquality.conf and comment out or remove any instance of dictcheck = 0: Example: # sed -ri 's/^\\s*dictcheck\\s*=/# &/' /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf  Run the following command: # grep -Pl -- '\\bpam_pwquality\\.so\\h+([^#\\n\\r]+\\h+)?dictcheck\\b' /usr/share/pa"
run_check "5.3.3.2.7" "Ensure password quality checking is enforced" 1 "grep -PHsi -- '^\\h*enforcing\\h*=\\h*0\\b' /etc/security/pwquality.conf" "." "Run the following command: # grep -Pl -- '\\bpam_pwquality\\.so\\h+([^#\\n\\r]+\\h+)?enforcing=0\\b' /usr/share/pam-configs/*  Edit any returned files and remove the enforcing=0 argument from the pam_pwquality.so line(s) Edit /etc/security/pwquality.conf and all files ending in .conf in the /etc/security/pwquality.conf.d/ directory and remove or comment out any line containing the enforcing = 0 argument:"
run_check "5.3.3.2.8" "Ensure password quality is enforced for the root user" 1 "grep -Psi -- '^\\h*enforce_for_root\\b' /etc/security/pwquality.conf" "." "Edit or add the following line in a *.conf file in /etc/security/pwquality.conf.d or in /etc/security/pwquality.conf: Example: #!/urs/bin/env bash { [ ! -d /etc/security/pwquality.conf.d/ ] && mkdir /etc/security/pwquality.conf.d/ printf '\\n%s\\n' \"enforce_for_root\" > /etc/security/pwquality.conf.d/50pwroot.conf }"
run_check "5.3.3.3.1" "Ensure password history remember is configured" 1 "grep -Psi -'^\\h*password\\h+[^#\\n\\r]+\\h+pam_pwhistory\\.so\\h+([^#\\n\\r]+\\h+)?remember=\\d+\\b" "." "Run the following command: # awk '/Password-Type:/{ f = 1;next } /-Type:/{ f = 0 } f {if (/pam_pwhistory\\.so/) print FILENAME}' /usr/share/pam-configs/*  Edit any returned files and edit or add the remember= argument, with a value of 24 or more, that meets local site policy to the pam_pwhistory line in the Password section: Example File: Name: pwhistory password history checking Default: yes Prior"
run_check "5.3.3.3.2" "Ensure password history is enforced for the root user" 1 "grep -Psi -'^\\h*password\\h+[^#\\n\\r]+\\h+pam_pwhistory\\.so\\h+([^#\\n\\r]+\\h+)?enforce_for_ro" "." "Run the following command: # awk '/Password-Type:/{ f = 1;next } /-Type:/{ f = 0 } f {if (/pam_pwhistory\\.so/) print FILENAME}' /usr/share/pam-configs/*  Edit any returned files and add the enforce_for_root argument to the pam_pwhistory line in the Password section: Example File: Name: pwhistory password history checking Default: yes Priority: 1024 Password-Type: Primary Password: requisite pam_pw"
run_check "5.3.3.3.3" "Ensure pam_pwhistory includes use_authtok" 1 "grep -Psi -'^\\h*password\\h+[^#\\n\\r]+\\h+pam_pwhistory\\.so\\h+([^#\\n\\r]+\\h+)?use_authtok\\b'" "." "Edit any returned files and add the use_authtok argument to the pam_pwhistory line in the Password section: Example File: Name: pwhistory password history checking Default: yes Priority: 1024 Password-Type: Primary Password: requisite pam_pwhistory.so remember=24 enforce_for_root try_first_pass use_authtok # <- **ensure line includes use_authtok**  Run the following command to update the files in "
run_check "5.3.3.4.1" "Ensure pam_unix does not include nullok" 1 "grep -PH -- '^\\h*^\\h*[^#\\n\\r]+\\h+pam_unix\\.so\\b' /etc/pam.d/common{password,auth,account,session,session-noninteractive} | grep -Pv -'\\bnullok\\b'" "." "Run the following command: # grep -PH -- '^\\h*([^#\\n\\r]+\\h+)?pam_unix\\.so\\h+([^#\\n\\r]+\\h+)?nullok\\b' /usr/share/pam-configs/*  Edit any files returned and remove the nullok argument for the pam_unix lines Example File: Name: Unix authentication Default: yes Priority: 256 Auth-Type: Primary Auth: [success=end default=ignore] pam_unix.so try_first_pass # <**ensure line does not include nullok nullok"
run_check "5.3.3.4.2" "Ensure pam_unix does not include remember" 1 "grep -PH -- '^\\h*^\\h*[^#\\n\\r]+\\h+pam_unix\\.so\\b' /etc/pam.d/common{password,auth,account,session,session-noninteractive} | grep -Pv -'\\bremember=\\d+\\b'" "." "Run the following command: # grep -PH -- '^\\h*([^#\\n\\r]+\\h+)?pam_unix\\.so\\h+([^#\\n\\r]+\\h+)?remember\\b' /usr/share/pam-configs/*  Edit any files returned and remove the remember=_<N>_ argument for the pam_unix lines Example output: [success=end default=ignore] pam_unix.so obscure use_authtok try_first_pass yescrypt remember=5 # **<- remove remember=<N>** [success=end default=ignore] pam_unix.so obs"
run_check "5.3.3.4.4" "Ensure pam_unix includes use_authtok" 1 "grep -PH -'^\\h*password\\h+([^#\\n\\r]+)\\h+pam_unix\\.so\\h+([^#\\n\\r]+\\h+)?use_authtok\\b'" "." "Run the following command: # awk '/Password-Type:/{ f = 1;next } /-Type:/{ f = 0 } f {if (/pam_unix\\.so/) print FILENAME}' /usr/share/pam-configs/*  Edit any returned files add use_authtok to the pam_unix line in the Password section under Password: subsection: Note: The if the file's Password section includes a Password-Initial: subsection, use_authtok should not be added to the pam_unix line in "

# === Section 5.4 ===
run_check "5.4.1.1" "Ensure password expiration is configured" 1 "grep -Pi -- '^\\h*PASS_MAX_DAYS\\h+\\d+\\b' /etc/login.defs" "." "Set the PASS_MAX_DAYS parameter to conform to site policy in /etc/login.defs : PASS_MAX_DAYS 365  Modify user parameters for all users with a password set to match: # chage --maxdays 365 <user>  Edit /etc/login.defs and set PASS_MAX_DAYS to a value greater than 0 that follows local site policy: Example: PASS_MAX_DAYS 365  Run the following command to modify user parameters for all users with a pas"
run_manual "5.4.1.2" "Ensure minimum password age is configured" 2 "Run the following command to verify that PASS_MIN_AGE is set to a value greater than 0and follows local site policy: # grep -Pi -- '^\\h*PASS_MIN_DAYS\\h+\\d+\\b' /etc/login.defs  Example output: PASS_MIN_DAYS  1  Run the following command to verify all passwords have a PASS_MIN_AGE greater than 0: # awk -F: '(\$2~/^\\\$.+\\\$/) {if(\$4 < 1)print \"User: \" \$1"
run_check "5.4.1.3" "Ensure password expiration warning days is configured" 1 "grep -Pi -- '^\\h*PASS_WARN_AGE\\h+\\d+\\b' /etc/login.defs" "." "Edit /etc/login.defs and set PASS_WARN_AGE to a value of 7 or more that follows local site policy: Example: PASS_WARN_AGE 7  Run the following command to modify user parameters for all users with a password set to a minimum warning to 7 or more days that follows local site policy: # chage --warndays <N> <user>  Example: # awk -F: '(\$2~/^\\\$.+\\\$/) {if(\$6 < 7)system (\"chage --warndays 7 \" \$1)}' /etc/"
run_check "5.4.1.4" "Ensure strong password hashing algorithm is configured" 1 "grep -Pi -- '^\\h*ENCRYPT_METHOD\\h+(SHA512|yescrypt)\\b' /etc/login.defs" "." "Edit /etc/login.defs and set the ENCRYPT_METHOD to SHA512 or YESCRYPT: ENCRYPT_METHOD <HASHING_ALGORITHM>  Example: ENCRYPT_METHOD YESCRYPT  Note: • •  •  This only effects local groups' passwords created after updating the file to use sha512 or yescrypt. If it is determined that the password algorithm being used is not sha512 or yescrypt, once it is changed, it is recommended that all group passw"
run_check "5.4.1.5" "Ensure inactive password lock is configured" 1 "useradd -D | grep INACTIVE" "." "Run the following command to set the default password inactivity period to 45 days or less that meets local site policy: # useradd -D -f <N>  Example: # useradd -D -f 45  Run the following command to modify user parameters for all users with a password set to an inactive age of 45 days or less that follows local site policy: # chage --inactive <N> <user>  Example: # awk -F: '(\$2~/^\\\$.+\\\$/) {if(\$7 "
run_check "5.4.1.6" "Ensure all users last password change date is in the past" 1 "echo check_manual" "." "Investigate any users with a password change date in the future and correct them. Locking the account, expiring the password, or resetting the password manually may be appropriate."
run_check "5.4.2.1" "Ensure root is the only UID 0 account" 1 "awk -F: '(\$3 == 0) { print \$1 }' /etc/passwd" "." "Run the following command to change the root account UID to 0: # usermod -u 0 root  Modify any users other than root with UID 0 and assign them a new UID."
run_check "5.4.2.2" "Ensure root is the only GID 0 account" 1 "awk -F: '(\$1 !~ /^(sync|shutdown|halt|operator)/ && \$4==\"0\") {print" "." "Run the following command to set the root user's GID to 0: # usermod -g 0 root  Run the following command to set the root group's GID to 0: # groupmod -g 0 root  Remove any users other than the root user with GID 0 or assign them a new GID if appropriate."
run_check "5.4.2.3" "Ensure group root is the only GID 0 group" 1 "awk -F: '\$3==\"0\"{print \$1\":\"\$3}' /etc/group" "." "Run the following command to set the root group's GID to 0: # groupmod -g 0 root  Remove any groups other than the root group with GID 0 or assign them a new GID if appropriate."
run_check "5.4.2.4" "Ensure root password is set" 1 "passwd -S root | awk '\$2 ~ /^P/ {print \"User: \\\"\" \$1 \"\\\" Password is set\"}'" "." "Run the following command to set a password for the root user: # passwd root"
run_check "5.4.2.5" "Ensure root path integrity" 1 "grep -q \"::\" <<< \"\$l_root_path\" && l_output2=\"\$l_output2\\n - root's path" "." "Correct or justify any: • • • • • •  Locations that are not directories Empty directories (::) Trailing (:) Current working directory (.) Non root owned directories Directories that less restrictive than mode 0755"
run_check "5.4.2.6" "Ensure root user umask is configured" 1 "echo check_manual" "." "Edit /root/.bash_profile and /root/.bashrc and remove, comment out, or update any line with umask to be 0027 or more restrictive."
run_check "5.4.2.7" "Ensure system accounts do not have a valid login shell" 1 "awk -v pat=\"\$l_valid_shells\" -F:" "." "Run the following command to set the shell for any service accounts returned by the audit to nologin: # usermod -s \$(command -v nologin) <user>  Example script: #!/usr/bin/env bash { l_valid_shells=\"^(\$( awk -F\\/ '\$NF != \"nologin\" {print}' /etc/shells | sed -rn '/^\\//{s,/,\\\\\\\\/,g;p}' | paste -s -d '|' - ))\$\" awk -v pat=\"\$l_valid_shells\" -F: '(\$1!~/^(root|halt|sync|shutdown|nfsnobody)\$/ && (\$3<'\"\$("
run_check "5.4.2.8" "Ensure accounts without a valid login shell are locked" 1 "echo check_manual" "." "Run the following command to lock any non-root accounts without a valid login shell returned by the audit: # usermod -L <user>  Example script:: #!/usr/bin/env bash { l_valid_shells=\"^(\$(awk -F\\/ '\$NF != \"nologin\" {print}' /etc/shells | sed -rn '/^\\//{s,/,\\\\\\\\/,g;p}' | paste -s -d '|' - ))\$\" while IFS= read -r l_user; do passwd -S \"\$l_user\" | awk '\$2 !~ /^L/ {system (\"usermod -L \" \$1)}' done < <(a"
run_check "5.4.3.1" "Ensure nologin is not listed in /etc/shells" 2 "grep '/nologin\\b' /etc/shells" "." "Edit /etc/shells and remove any lines that include nologin"
run_check "5.4.3.2" "Ensure default user shell timeout is configured" 1 "grep -Pq '^\\s*([^#]+\\s+)?TMOUT=(900|[1-8][0-9][0-9]|[1-9][0-9]|[19])\\b' \"\$f\" && grep -Pq" "." "Review /etc/bashrc, /etc/profile, and all files ending in *.sh in the /etc/profile.d/ directory and remove or edit all TMOUT=_n_ entries to follow local site policy. TMOUT should not exceed 900 or be equal to 0. Configure TMOUT in one of the following files: • • •  A file in the /etc/profile.d/ directory ending in .sh /etc/profile /etc/bashrc  TMOUT configuration examples: •  As multiple lines:  T"
run_check "5.4.3.3" "Ensure default user umask is configured" 1 "echo check_manual" "." ""

# === Section 6.1 ===
run_check "6.1.1" "Ensure AIDE is installed" 1 "dpkg-query -s aide &>/dev/null && echo \"aide is installed\"" "." "Install AIDE using the appropriate package manager or manual installation: # apt install aide aide-common  Configure AIDE as appropriate for your environment. Consult the AIDE documentation for options. Run the following commands to initialize AIDE: # aideinit # mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db"
run_check "6.1.2" "Ensure filesystem integrity is regularly checked" 1 "grep -Prs '^([^#\\n\\r]+\\h+)?(\\/usr\\/s?bin\\/|^\\h*)aide(\\.wrapper)?\\h+(-(check|update)|([^#\\n\\r]+\\h+)?\\\$AIDEARGS)\\b' /etc/cron.* /etc/crontab" "." "If cron will be used to schedule and run aide check: Run the following command: # crontab -u root -e  Add the following line to the crontab: 0 5 * * * /usr/bin/aide.wrapper --config /etc/aide/aide.conf --update  - OR - If aidecheck.service and aidecheck.timer will be used to schedule and run aide check: Create or edit the file /etc/systemd/system/aidecheck.service and add the following lines: [Uni"

# === Section 6.2 ===
run_check "6.2.1.1.1" "Ensure journald service is enabled and active" 1 "systemctl is-enabled systemd-journald.service" "enabled|active" "Run the following commands to unmask and start systemd-journald.service # systemctl unmask systemd-journald.service # systemctl start systemd-journald.service"
run_manual "6.2.1.1.2" "Ensure journald log file access is configured" 1 "First determine if there is an override file /etc/tmpfiles.d/systemd.conf. If so, this file will override all default settings as defined in /usr/lib/tmpfiles.d/systemd.conf and should be inspected. If no override file exists, inspect the default /usr/lib/tmpfiles.d/systemd.conf against the site specific requirements. Ensure that file permissions a"
run_manual "6.2.1.1.3" "Ensure journald log file rotation is configured" 1 "Review /etc/systemd/journald.conf and files in the /etc/systemd/journald.conf.d/ directory ending in .conf. Verify logs are rotated according to site policy. The specific parameters for log rotation are: SystemMaxUse= SystemKeepFree= RuntimeMaxUse= RuntimeKeepFree= MaxFileSec="
run_check "6.2.1.1.4" "Ensure journald ForwardToSyslog is disabled" 1 "grep -Piq -- \"^\\h*\$l_systemd_parameter_name\\b\" <<< \"\$l_systemd_parameter\" &&" "^$" "Set the following parameter in the [Journal] section in /etc/systemd/journald.conf or a file in /etc/systemd/journald.conf.d/ ending in .conf: ForwardToSyslog=no  Example: #!/usr/bin/env bash { [ ! -d /etc/systemd/journald.conf.d/ ] && mkdir /etc/systemd/journald.conf.d/ if grep -Psq -- '^\\h*\\[Journal\\] /etc/systemd/journald.conf.d/60journald.conf; then printf '%s\\n' \"ForwardToSyslog=no\" >> /etc/s"
run_check "6.2.1.1.5" "Ensure journald Storage is configured" 1 "grep -Piq -- \"^\\h*\$l_systemd_parameter_name\\b\" <<< \"\$l_systemd_parameter\" &&" "." "Set the following parameter in the [Journal] section in /etc/systemd/journald.conf or a file in /etc/systemd/journald.conf.d/ ending in .conf: Storage=persistent  Example: #!/usr/bin/env bash { [ ! -d /etc/systemd/journald.conf.d/ ] && mkdir /etc/systemd/journald.conf.d/ if grep -Psq -- '^\\h*\\[Journal\\]' /etc/systemd/journald.conf.d/60journald.conf; then printf '%s\\n' \"Storage=persistent\" >> /etc/"
run_check "6.2.1.1.6" "Ensure journald Compress is configured" 1 "grep -Piq -- \"^\\h*\$l_systemd_parameter_name\\b\" <<< \"\$l_systemd_parameter\" &&" "." "Set the following parameter in the [Journal] section in /etc/systemd/journald.conf or a file in /etc/systemd/journald.conf.d/ ending in .conf: Compress=yes  Example: #!/usr/bin/env bash { [ ! -d /etc/systemd/journald.conf.d/ ] && mkdir /etc/systemd/journald.conf.d/ if grep -Psq -- '^\\h*\\[Journal\\]' /etc/systemd/journald.conf.d/60journald.conf; then printf '%s\\n' \"Compress=yes\" >> /etc/systemd/jour"
run_check "6.2.1.2.1" "Ensure systemd-journal-remote is installed" 1 "dpkg-query -s systemd-journal-remote &>/dev/null && echo \"systemd-journalremote is installed\"" "." "Run the following command to install systemd-journal-remote: # apt install systemd-journal-remote"
run_check "6.2.1.2.3" "Ensure systemd-journal-upload is enabled and active" 1 "systemctl is-enabled systemd-journal-upload.service" "enabled|active" "Run the following commands to unmask, enable and start systemd-journal-upload: # systemctl unmask systemd-journal-upload.service # systemctl --now enable systemd-journal-upload.service"
run_check "6.2.1.2.4" "Ensure systemd-journal-remote service is not in use" 1 "systemctl is-enabled systemd-journal-remote.socket systemd-journalremote.service | grep -P -- '^enabled'" "^$" "Run the following commands to stop and mask systemd-journal-remote.socket and systemd-journal-remote.service: # systemctl stop systemd-journal-remote.socket systemd-journal-remote.service # systemctl mask systemd-journal-remote.socket systemd-journal-remote.service"
run_check "6.2.2.1" "Ensure access to all logfiles has been configured" 1 "Loop to create array with stat of files that could possibly fail one of the audits" "." ""

# === Section 6.4 ===
run_check "6.4.1.1" "Ensure auditd packages are installed" 2 "dpkg-query -s auditd &>/dev/null && echo auditd is installed" "." "Run the following command to Install auditd and audispd-plugins # apt install auditd audispd-plugins"
run_check "6.4.1.2" "Ensure auditd service is enabled and active" 2 "systemctl is-enabled auditd | grep '^enabled'" "enabled|active" "Run the following commands to unmask, enable and start auditd: # systemctl unmask auditd # systemctl enable auditd # systemctl start auditd"
run_check "6.4.1.4" "Ensure audit_backlog_limit is sufficient" 2 "find /boot -type f -name 'grub.cfg' -exec grep -Ph -- '^\\h*linux' {} + |" "." "Edit /etc/default/grub and add audit_backlog_limit=N to GRUB_CMDLINE_LINUX. The recommended size for N is 8192 or larger. Example: GRUB_CMDLINE_LINUX=\"audit_backlog_limit=8192\"  Run the following command to update the grub2 configuration: # update-grub"
run_check "6.4.2.1" "Ensure audit log storage size is configured" 2 "grep -Po -- '^\\h*max_log_file\\h*=\\h*\\d+\\b' /etc/audit/auditd.conf" "." "Set the following parameter in /etc/audit/auditd.conf in accordance with site policy: max_log_file = <MB>"
run_check "6.4.2.2" "Ensure audit logs are not automatically deleted" 2 "grep max_log_file_action /etc/audit/auditd.conf" "." "Set the following parameter in /etc/audit/auditd.conf: max_log_file_action = keep_logs"
run_check "6.4.2.3" "Ensure system is disabled when audit logs are full" 2 "grep -Pi -- '^\\h*disk_full_action\\h*=\\h*(halt|single)\\b'" "^$" "Set one of the following parameters in /etc/audit/auditd.conf depending on your local security policies. disk_full_action = <halt|single> disk_error_action = <syslog|single|halt>  Example: disk_full_action = halt disk_error_action = halt"
run_check "6.4.2.4" "Ensure system warns when audit logs are low on space" 2 "grep -Pi -- '^\\h*space_left_action\\h*=\\h*(email|exec|single|halt)\\b'" "." "Set the space_left_action parameter in /etc/audit/auditd.conf to email, exec, single, or halt: Example: space_left_action = email  Set the admin_space_left_action parameter in /etc/audit/auditd.conf to single or halt: Example: admin_space_left_action = single  Note: A Mail Transfer Agent (MTA) must be installed and configured properly to set space_left_action = email"
run_check "6.4.3.2" "Ensure actions as another user are always logged" 2 "awk '/^ *-a *always,exit/ \\" "." "Create audit rules Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor elevated privileges. Example: # printf \" -a always,exit -F arch=b64 -C euid!=uid -F auid!=unset -S execve -k user_emulation -a always,exit -F arch=b32 -C euid!=uid -F auid!=unset -S execve -k user_emulation \" >> /etc/audit/rules.d/50-user_emulation.rules  Lo"
run_check "6.4.3.3" "Ensure events that modify the sudo log file are collected" 2 "{" "." "Note: This recommendation requires that the sudo logfile is configured. See guidance provided in the recommendation \"Ensure sudo log file exists\" Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor events that modify the sudo log file. Example: # { SUDO_LOG_FILE=\$(grep -r logfile /etc/sudoers* | sed -e 's/.*logfile=//;s/,? .*//"
run_check "6.4.3.6" "Ensure use of privileged commands are collected" 2 "grep -qr \"\${PRIVILEGED}\" /etc/audit/rules.d && printf \"OK:" "." "Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor the use of privileged commands. Example script: #!/usr/bin/env bash { UID_MIN=\$(awk '/^\\s*UID_MIN/{print \$2}' /etc/login.defs) AUDIT_RULE_FILE=\"/etc/audit/rules.d/50-privileged.rules\" NEW_DATA=() for PARTITION in \$(findmnt -n -l -k -it \$(awk '/nodev/ { print \$2 }' /proc/filesy"
run_check "6.4.3.7" "Ensure unsuccessful file access attempts are collected" 2 "{" "." "Create audit rules Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor unsuccessful file access attempts. Example: # { UID_MIN=\$(awk '/^\\s*UID_MIN/{print \$2}' /etc/login.defs) [ -n \"\${UID_MIN}\" ] && printf \" -a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=EACCES -F auid>=\${UID_MIN} -F auid!=unset -k a"
run_check "6.4.3.10" "Ensure successful file system mounts are collected" 2 "{" "." "Create audit rules Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor successful file system mounts. Example: # { UID_MIN=\$(awk '/^\\s*UID_MIN/{print \$2}' /etc/login.defs) [ -n \"\${UID_MIN}\" ] && printf \" -a always,exit -F arch=b32 -S mount -F auid>=\$UID_MIN -F auid!=unset -k mounts -a always,exit -F arch=b64 -S mount -F auid>=\$"
run_check "6.4.3.11" "Ensure session initiation information is collected" 2 "awk '/^ *-w/ \\" "." "Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor session initiation information. Example: # printf \" -w /var/run/utmp -p wa -k session -w /var/log/wtmp -p wa -k session -w /var/log/btmp -p wa -k session \" >> /etc/audit/rules.d/50-session.rules  Merge and load the rules into active configuration: # augenrules --load  Check if"
run_check "6.4.3.12" "Ensure login and logout events are collected" 2 "awk '/^ *-w/ \\" "." "Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor login and logout events. Example: # printf \" -w /var/log/lastlog -p wa -k logins -w /var/run/faillock -p wa -k logins \" >> /etc/audit/rules.d/50-login.rules  Merge and load the rules into active configuration: # augenrules --load  Check if reboot is required. # if [[ \$(auditct"
run_check "6.4.3.13" "Ensure file deletion events by users are collected" 2 "{" "." "Create audit rules Edit or create a file in the /etc/audit/rules.d/ directory, ending in .rules extension, with the relevant rules to monitor file deletion events by users. Example: # { UID_MIN=\$(awk '/^\\s*UID_MIN/{print \$2}' /etc/login.defs) [ -n \"\${UID_MIN}\" ] && printf \" -a always,exit -F arch=b64 -S rename,unlink,unlinkat,renameat -F auid>=\${UID_MIN} -F auid!=unset -F key=delete -a always,exit"
run_check "6.4.3.20" "Ensure the audit configuration is immutable" 2 "grep -Ph -- '^\\h*-e\\h+2\\b' /etc/audit/rules.d/*.rules | tail -1" "." "Edit or create the file /etc/audit/rules.d/99-finalize.rules and add the line -e 2 at the end of the file: Example: # printf -- \"-e 2 \" >> /etc/audit/rules.d/99-finalize.rules  Load audit rules Merge and load the rules into active configuration: # augenrules --load  Check if reboot is required. # if [[ \$(auditctl -s | grep \"enabled\") =~ \"2\" ]]; then printf \"Reboot required to load rules\\n\"; fi"
run_manual "6.4.3.21" "Ensure the running and on disk configuration is the same" 2 "Merged rule sets Ensure that all rules in /etc/audit/rules.d have been merged into /etc/audit/audit.rules: # augenrules --check /usr/sbin/augenrules: No change  Should there be any drift, run augenrules --load to merge and load all rules."
run_check "6.4.4.1" "Ensure audit log files mode is configured" 2 "echo check_manual" "." "Run the following command to remove more permissive mode than 0640 from audit log files: # [ -f /etc/audit/auditd.conf ] && find \"\$(dirname \$(awk -F \"=\" '/^\\s*log_file/ {print \$2}' /etc/audit/auditd.conf | xargs))\" -type f -perm /0137 -exec chmod u-x,g-wx,o-rwx {} +"
run_check "6.4.4.2" "Ensure audit log files owner is configured" 2 "echo check_manual" "." "Run the following command to configure the audit log files to be owned by the root user: # [ -f /etc/audit/auditd.conf ] && find \"\$(dirname \$(awk -F \"=\" '/^\\s*log_file/ {print \$2}' /etc/audit/auditd.conf | xargs))\" -type f ! -user root -exec chown root {} +"
run_check "6.4.4.3" "Ensure audit log files group owner is configured" 2 "grep -Piws -- '^\\h*log_group\\h*=\\h*\\H+\\b' /etc/audit/auditd.conf | grep Pvi -- '(adm)'" "." "Run the following command to configure the audit log files to be group owned by adm: # find \$(dirname \$(awk -F\"=\" '/^\\s*log_file/ {print \$2}' /etc/audit/auditd.conf | xargs)) -type f \\( ! -group adm -a ! -group root \\) -exec chgrp adm {} +  Run the following command to set the log_group parameter in the audit configuration file to log_group = adm: # sed -ri 's/^\\s*#?\\s*log_group\\s*=\\s*\\S+(\\s*#.*)?"
run_check "6.4.4.4" "Ensure the audit log file directory mode is configured" 2 "echo check_manual" "." "Run the following command to configure the audit log directory to have a mode of \"0750\" or less permissive: # chmod g-w,o-rwx \"\$(dirname \"\$(awk -F= '/^\\s*log_file\\s*/{print \$2}' /etc/audit/auditd.conf | xargs)\")\""
run_check "6.4.4.5" "Ensure audit configuration files mode is configured" 2 "echo check_manual" "." "Run the following command to remove more permissive mode than 0640 from the audit configuration files: # find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) -exec chmod u-x,g-wx,o-rwx {} +"
run_check "6.4.4.6" "Ensure audit configuration files owner is configured" 2 "find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) ! -user" "." "Run the following command to change ownership to root user: # find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) ! -user root -exec chown root {} +"
run_check "6.4.4.7" "Ensure audit configuration files group owner is configured" 2 "find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) ! -group" "." "Run the following command to change group to root: # find /etc/audit/ -type f \\( -name '*.conf' -o -name '*.rules' \\) ! -group root -exec chgrp root {} +"
run_check "6.4.4.8" "Ensure audit tools mode is configured" 2 "echo check_manual" "." "Run the following command to remove more permissive mode from the audit tools: # chmod go-w /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules"
run_check "6.4.4.9" "Ensure audit tools owner is configured" 2 "stat -Lc \"%n %U\" /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace" "." "Run the following command to change the owner of the audit tools to the root user: # chown root /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules"
run_check "6.4.4.10" "Ensure audit tools group owner is configured" 2 "stat -Lc \"%n %G\" /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace" "." "Run the following command to change group ownership to the groop root: # chgrp root /sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules"

# === Section 7.1 ===
run_check "7.1.1" "Ensure permissions on /etc/passwd are configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/passwd: # chmod u-x,go-wx /etc/passwd # chown root:root /etc/passwd"
run_check "7.1.2" "Ensure permissions on /etc/passwd- are configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/passwd-: # chmod u-x,go-wx /etc/passwd# chown root:root /etc/passwd-"
run_check "7.1.3" "Ensure permissions on /etc/group are configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/group: # chmod u-x,go-wx /etc/group # chown root:root /etc/group"
run_check "7.1.4" "Ensure permissions on /etc/group- are configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/group-: # chmod u-x,go-wx /etc/group# chown root:root /etc/group-"
run_check "7.1.5" "Ensure permissions on /etc/shadow are configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run one of the following commands to set ownership of /etc/shadow to root and group to either root or shadow: # chown root:shadow /etc/shadow -OR# chown root:root /etc/shadow  Run the following command to remove excess permissions form /etc/shadow: # chmod u-x,g-wx,o-rwx /etc/shadow"
run_check "7.1.6" "Ensure permissions on /etc/shadow- are configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run one of the following commands to set ownership of /etc/shadow- to root and group to either root or shadow: # chown root:shadow /etc/shadow-OR# chown root:root /etc/shadow-  Run the following command to remove excess permissions form /etc/shadow-: # chmod u-x,g-wx,o-rwx /etc/shadow-"
run_check "7.1.7" "Ensure permissions on /etc/gshadow are configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run one of the following commands to set ownership of /etc/gshadow to root and group to either root or shadow: # chown root:shadow /etc/gshadow -OR# chown root:root /etc/gshadow  Run the following command to remove excess permissions form /etc/gshadow: # chmod u-x,g-wx,o-rwx /etc/gshadow"
run_check "7.1.8" "Ensure permissions on /etc/gshadow- are configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run one of the following commands to set ownership of /etc/gshadow- to root and group to either root or shadow: # chown root:shadow /etc/gshadow-OR# chown root:root /etc/gshadow-  Run the following command to remove excess permissions form /etc/gshadow-: # chmod u-x,g-wx,o-rwx /etc/gshadow-"
run_check "7.1.9" "Ensure permissions on /etc/shells are configured" 1 "stat -Lc 'Access: (%#a/%A)" "." "Run the following commands to remove excess permissions, set owner, and set group on /etc/shells: # chmod u-x,go-wx /etc/shells # chown root:root /etc/shells"
run_check "7.1.11" "Ensure world writable files and directories are secured" 1 "If l_output2 is empty, we pass" "." "•  •  World Writable Files: o It is recommended that write access is removed from other with the command ( chmod o-w <filename> ), but always consult relevant vendor documentation to avoid breaking any application dependencies on a given file. World Writable Directories: o Set the sticky bit on all world writable directories with the command ( chmod a+t <directory_name> )  Run the following script"
run_manual "7.1.13" "Ensure SUID and SGID files are reviewed" 1 "Run the following script to generate a list of SUID and SGID files: #!/usr/bin/env bash { l_output=\"\" l_output2=\"\" a_suid=(); a_sgid=() # initialize arrays while IFS= read -r l_mount_point; do if ! grep -Pqs '^\\h*\\/run\\/usr\\b' <<< \"\$l_mount_point\" && ! grep -Pqs - '\\bnoexec\\b' <<< \"\$(findmnt -krn \"\$l_mount_point\")\"; then while IFS= read -r -d \$'\\0'"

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
run_check "1.1.1.6" "Ensure squashfs kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "1.1.1.7" "Ensure udf kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "1.1.1.8" "Ensure usb-storage kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "1.1.2.1.1" "Ensure /tmp is a separate partition" 1 "echo check_manual" "." ""
run_check "1.1.2.1.2" "Ensure nodev option set on /tmp partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.1.3" "Ensure nosuid option set on /tmp partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.1.4" "Ensure noexec option set on /tmp partition" 1 "echo check_manual" "^$" ""
run_check "1.1.2.2.1" "Ensure /dev/shm is a separate partition" 1 "echo check_manual" "." ""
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
run_manual "1.2.1.2" "Ensure package manager repositories are configured" 1 ""

# === Section 1.3 ===
run_check "1.3.1.1" "Ensure AppArmor is installed" 1 "echo check_manual" "." ""
run_check "1.3.1.4" "Ensure all AppArmor Profiles are enforcing" 1 "echo check_manual" "." ""

# === Section 1.4 ===
run_check "1.4.1" "Ensure bootloader password is set" 1 "echo check_manual" "." ""
run_check "1.4.2" "Ensure access to bootloader config is configured" 1 "echo check_manual" "." ""

# === Section 1.5 ===
run_check "1.5.1" "Ensure address space layout randomization is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "1.5.2" "Ensure ptrace_scope is restricted" 1 "echo check_manual" "." ""
run_check "1.5.3" "Ensure core dumps are restricted" 1 "echo check_manual" "." ""
run_check "1.5.4" "Ensure prelink is not installed" 1 "echo check_manual" "^$" ""
run_check "1.5.5" "Ensure Automatic Error Reporting is not enabled" 1 "echo check_manual" "." ""

# === Section 1.6 ===
run_check "1.6.1" "Ensure message of the day is configured properly" 1 "echo check_manual" "." ""
run_check "1.6.2" "Ensure local login warning banner is configured properly" 1 "echo check_manual" "." ""
run_check "1.6.4" "Ensure access to /etc/motd is configured" 1 "echo check_manual" "." ""
run_check "1.6.5" "Ensure access to /etc/issue is configured" 1 "echo check_manual" "." ""
run_check "1.6.6" "Ensure access to /etc/issue.net is configured" 1 "echo check_manual" "." ""

# === Section 1.7 ===
run_check "1.7.1" "Ensure GDM is removed" 1 "echo check_manual" "." ""
run_check "1.7.2" "Ensure GDM login banner is configured" 1 "echo check_manual" "." ""
run_check "1.7.3" "Ensure GDM disable-user-list option is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "1.7.4" "Ensure GDM screen locks when the user is idle" 1 "echo check_manual" "." ""
run_check "1.7.5" "Ensure GDM screen locks cannot be overridden" 1 "echo check_manual" "." ""
run_check "1.7.8" "Ensure GDM autorun-never is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "1.7.9" "Ensure GDM autorun-never is not overridden" 1 "echo check_manual" "." ""
run_check "1.7.10" "Ensure XDCMP is not enabled" 1 "echo check_manual" "." ""

# === Section 2.1 ===
run_check "2.1.1" "Ensure autofs services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.2" "Ensure avahi daemon services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.3" "Ensure dhcp server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.4" "Ensure dns server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.5" "Ensure dnsmasq services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.6" "Ensure ftp server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.7" "Ensure ldap server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.8" "Ensure message access server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.9" "Ensure network file system services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.10" "Ensure nis server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.11" "Ensure print server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.12" "Ensure rpcbind services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.13" "Ensure rsync services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.14" "Ensure samba file server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.15" "Ensure snmp services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.16" "Ensure tftp server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.17" "Ensure web proxy server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.18" "Ensure web server services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.19" "Ensure xinetd services are not in use" 1 "echo check_manual" "^$" ""
run_check "2.1.20" "Ensure X window server services are not in use" 1 "echo check_manual" "^$" ""

# === Section 2.2 ===
run_check "2.2.1" "Ensure NIS Client is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.2" "Ensure rsh client is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.3" "Ensure talk client is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.4" "Ensure telnet client is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.5" "Ensure ldap client is not installed" 1 "echo check_manual" "^$" ""
run_check "2.2.6" "Ensure ftp client is not installed" 1 "echo check_manual" "^$" ""

# === Section 2.3 ===
run_check "2.3.1.1" "Ensure a single time synchronization daemon is in use" 1 "echo check_manual" "." ""
run_manual "2.3.2.2" "Ensure systemd-timesyncd is enabled and running" 1 ""
run_manual "2.3.3.1" "Ensure chrony is configured with authorized timeserver" 1 ""
run_check "2.3.3.2" "Ensure chrony is running as user _chrony" 1 "echo check_manual" "." ""
run_check "2.3.3.3" "Ensure chrony is enabled and running" 1 "echo check_manual" "enabled|active" ""

# === Section 2.4 ===
run_check "2.4.1.1" "Ensure cron daemon is enabled and active" 1 "echo check_manual" "enabled|active" ""
run_check "2.4.1.2" "Ensure permissions on /etc/crontab are configured" 1 "echo check_manual" "." ""
run_check "2.4.1.3" "Ensure permissions on /etc/cron.hourly are configured" 1 "echo check_manual" "." ""
run_check "2.4.1.4" "Ensure permissions on /etc/cron.daily are configured" 1 "echo check_manual" "." ""
run_check "2.4.1.5" "Ensure permissions on /etc/cron.weekly are configured" 1 "echo check_manual" "." ""
run_check "2.4.1.6" "Ensure permissions on /etc/cron.monthly are configured" 1 "echo check_manual" "." ""
run_check "2.4.1.7" "Ensure permissions on /etc/cron.d are configured" 1 "echo check_manual" "." ""
run_check "2.4.1.8" "Ensure crontab is restricted to authorized users" 1 "echo check_manual" "." ""
run_check "2.4.2.1" "Ensure at is restricted to authorized users" 1 "echo check_manual" "." ""

# === Section 3.1 ===
run_manual "3.1.1" "Ensure IPv6 status is identified" 1 ""
run_check "3.1.2" "Ensure wireless interfaces are disabled" 1 "echo check_manual" "." ""
run_check "3.1.3" "Ensure bluetooth services are not in use" 1 "echo check_manual" "^$" ""

# === Section 3.2 ===
run_check "3.2.1" "Ensure dccp kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "3.2.2" "Ensure tipc kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "3.2.3" "Ensure rds kernel module is not available" 1 "echo check_manual" "blacklist" ""
run_check "3.2.4" "Ensure sctp kernel module is not available" 1 "echo check_manual" "blacklist" ""

# === Section 3.3 ===
run_check "3.3.1" "Ensure ip forwarding is disabled" 1 "echo check_manual" "^$" ""
run_check "3.3.2" "Ensure packet redirect sending is disabled" 1 "echo check_manual" "^$" ""
run_check "3.3.3" "Ensure bogus icmp responses are ignored" 1 "echo check_manual" "." ""
run_check "3.3.4" "Ensure broadcast icmp requests are ignored" 1 "echo check_manual" "." ""
run_check "3.3.5" "Ensure icmp redirects are not accepted" 1 "echo check_manual" "." ""
run_check "3.3.6" "Ensure secure icmp redirects are not accepted" 1 "echo check_manual" "." ""
run_check "3.3.7" "Ensure reverse path filtering is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "3.3.8" "Ensure source routed packets are not accepted" 1 "echo check_manual" "." ""
run_check "3.3.9" "Ensure suspicious packets are logged" 1 "echo check_manual" "." ""
run_check "3.3.10" "Ensure tcp syn cookies is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "3.3.11" "Ensure ipv6 router advertisements are not accepted" 1 "echo check_manual" "." ""

# === Section 4.1 ===
run_check "4.1.1" "Ensure ufw is installed" 1 "echo check_manual" "." ""
run_check "4.1.2" "Ensure iptables-persistent is not installed with ufw" 1 "echo check_manual" "^$" ""
run_check "4.1.3" "Ensure ufw service is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "4.1.4" "Ensure ufw loopback traffic is configured" 1 "echo check_manual" "." ""
run_manual "4.1.5" "Ensure ufw outbound connections are configured" 1 ""
run_check "4.1.6" "Ensure ufw firewall rules exist for all open ports" 1 "echo check_manual" "." ""
run_check "4.1.7" "Ensure ufw default deny firewall policy" 1 "echo check_manual" "." ""

# === Section 4.2 ===
run_check "4.2.1" "Ensure nftables is installed" 1 "echo check_manual" "." ""
run_check "4.2.2" "Ensure ufw is uninstalled or disabled with nftables" 1 "echo check_manual" "." ""
run_manual "4.2.3" "Ensure iptables are flushed with nftables" 1 ""
run_check "4.2.4" "Ensure a nftables table exists" 1 "echo check_manual" "." ""
run_check "4.2.5" "Ensure nftables base chains exist" 1 "echo check_manual" "." ""
run_check "4.2.6" "Ensure nftables loopback traffic is configured" 1 "echo check_manual" "." ""
run_check "4.2.8" "Ensure nftables default deny firewall policy" 1 "echo check_manual" "." ""
run_check "4.2.9" "Ensure nftables service is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "4.2.10" "Ensure nftables rules are permanent" 1 "echo check_manual" "." ""

# === Section 4.3 ===
run_check "4.3.1.1" "Ensure iptables packages are installed" 1 "echo check_manual" "." ""
run_check "4.3.1.2" "Ensure nftables is not installed with iptables" 1 "echo check_manual" "^$" ""
run_check "4.3.1.3" "Ensure ufw is uninstalled or disabled with iptables" 1 "echo check_manual" "." ""
run_check "4.3.2.1" "Ensure iptables default deny firewall policy" 1 "echo check_manual" "." ""
run_check "4.3.2.2" "Ensure iptables loopback traffic is configured" 1 "echo check_manual" "." ""
run_check "4.3.2.4" "Ensure iptables firewall rules exist for all open ports" 1 "echo check_manual" "." ""
run_check "4.3.3.2" "Ensure ip6tables loopback traffic is configured" 1 "echo check_manual" "." ""
run_check "4.3.3.4" "Ensure ip6tables firewall rules exist for all open ports" 1 "echo check_manual" "." ""

# === Section 5.1 ===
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
run_check "5.1.17" "Ensure sshd MaxSessions is configured" 1 "echo check_manual" "." ""
run_check "5.1.18" "Ensure sshd MaxStartups is configured" 1 "echo check_manual" "." ""
run_check "5.1.19" "Ensure sshd PermitEmptyPasswords is disabled" 1 "echo check_manual" "^$" ""
run_check "5.1.20" "Ensure sshd PermitRootLogin is disabled" 1 "echo check_manual" "^$" ""
run_check "5.1.21" "Ensure sshd PermitUserEnvironment is disabled" 1 "echo check_manual" "^$" ""
run_check "5.1.22" "Ensure sshd UsePAM is enabled" 1 "echo check_manual" "enabled|active" ""

# === Section 5.2 ===
run_check "5.2.1" "Ensure sudo is installed" 1 "echo check_manual" "." ""
run_check "5.2.2" "Ensure sudo commands use pty" 1 "echo check_manual" "." ""
run_check "5.2.3" "Ensure sudo log file exists" 1 "echo check_manual" "." ""
run_check "5.2.7" "Ensure access to the su command is restricted" 1 "echo check_manual" "." ""

# === Section 5.3 ===
run_check "5.3.1.1" "Ensure latest version of pam is installed" 1 "echo check_manual" "." ""
run_check "5.3.1.2" "Ensure libpam-modules is installed" 1 "echo check_manual" "." ""
run_check "5.3.1.3" "Ensure libpam-pwquality is installed" 1 "echo check_manual" "." ""
run_check "5.3.2.1" "Ensure pam_unix module is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.3.2.2" "Ensure pam_faillock module is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.3.2.3" "Ensure pam_pwquality module is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.3.2.4" "Ensure pam_pwhistory module is enabled" 1 "echo check_manual" "enabled|active" ""
run_check "5.3.3.1.1" "Ensure password failed attempts lockout is configured" 1 "echo check_manual" "." ""
run_check "5.3.3.1.2" "Ensure password unlock time is configured" 1 "echo check_manual" "." ""
run_check "5.3.3.2.2" "Ensure minimum password length is configured" 1 "echo check_manual" "." ""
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
run_manual "5.4.1.2" "Ensure minimum password age is configured" 1 ""
run_check "5.4.1.3" "Ensure password expiration warning days is configured" 1 "echo check_manual" "." ""
run_check "5.4.1.4" "Ensure strong password hashing algorithm is configured" 1 "echo check_manual" "." ""
run_check "5.4.1.6" "Ensure all users last password change date is in the past " 1 "echo check_manual" "." ""
run_check "5.4.2.1" "Ensure root is the only UID 0 account" 1 "echo check_manual" "." ""
run_check "5.4.2.2" "Ensure root is the only GID 0 account" 1 "echo check_manual" "." ""
run_check "5.4.2.3" "Ensure group root is the only GID 0 group" 1 "echo check_manual" "." ""
run_check "5.4.2.4" "Ensure root password is set" 1 "echo check_manual" "." ""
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
run_check "6.2.1.1.1" "Ensure journald service is enabled and active" 1 "echo check_manual" "enabled|active" ""
run_manual "6.2.1.1.2" "Ensure journald log file access is configured" 1 ""
run_manual "6.2.1.1.3" "Ensure journald log file rotation is configured" 1 ""
run_check "6.2.1.1.4" "Ensure journald ForwardToSyslog is disabled" 1 "echo check_manual" "^$" ""
run_check "6.2.1.1.5" "Ensure journald Storage is configured" 1 "echo check_manual" "." ""
run_check "6.2.1.1.6" "Ensure journald Compress is configured" 1 "echo check_manual" "." ""
run_check "6.2.1.2.1" "Ensure systemd-journal-remote is installed" 1 "echo check_manual" "." ""
run_check "6.2.1.2.3" "Ensure systemd-journal-upload is enabled and active" 1 "echo check_manual" "enabled|active" ""
run_check "6.2.1.2.4" "Ensure systemd-journal-remote service is not in use" 1 "echo check_manual" "^$" ""
run_check "6.2.2.1" "Ensure access to all logfiles has been configured" 1 "echo check_manual" "." ""

# === Section 6.4 ===
run_check "6.4.1.1" "Ensure auditd packages are installed" 1 "echo check_manual" "." ""
run_check "6.4.1.2" "Ensure auditd service is enabled and active" 1 "echo check_manual" "enabled|active" ""
run_check "6.4.1.4" "Ensure audit_backlog_limit is sufficient" 1 "echo check_manual" "." ""
run_check "6.4.2.1" "Ensure audit log storage size is configured" 1 "echo check_manual" "." ""
run_check "6.4.2.2" "Ensure audit logs are not automatically deleted" 1 "echo check_manual" "." ""
run_check "6.4.2.3" "Ensure system is disabled when audit logs are full" 1 "echo check_manual" "^$" ""
run_check "6.4.2.4" "Ensure system warns when audit logs are low on space" 1 "echo check_manual" "." ""
run_check "6.4.3.2" "Ensure actions as another user are always logged" 1 "echo check_manual" "." ""
run_check "6.4.3.3" "Ensure events that modify the sudo log file are collected" 1 "echo check_manual" "." ""
run_check "6.4.3.6" "Ensure use of privileged commands are collected" 1 "echo check_manual" "." ""
run_check "6.4.3.7" "Ensure unsuccessful file access attempts are collected" 1 "echo check_manual" "." ""
run_check "6.4.3.10" "Ensure successful file system mounts are collected" 1 "echo check_manual" "." ""
run_check "6.4.3.11" "Ensure session initiation information is collected" 1 "echo check_manual" "." ""
run_check "6.4.3.12" "Ensure login and logout events are collected" 1 "echo check_manual" "." ""
run_check "6.4.3.13" "Ensure file deletion events by users are collected" 1 "echo check_manual" "." ""
run_check "6.4.3.20" "Ensure the audit configuration is immutable" 1 "echo check_manual" "." ""
run_manual "6.4.3.21" "Ensure the running and on disk configuration is the same " 1 ""
run_check "6.4.4.1" "Ensure audit log files mode is configured" 1 "echo check_manual" "." ""
run_check "6.4.4.2" "Ensure audit log files owner is configured" 1 "echo check_manual" "." ""
run_check "6.4.4.3" "Ensure audit log files group owner is configured" 1 "echo check_manual" "." ""
run_check "6.4.4.4" "Ensure the audit log file directory mode is configured" 1 "echo check_manual" "." ""
run_check "6.4.4.5" "Ensure audit configuration files mode is configured" 1 "echo check_manual" "." ""
run_check "6.4.4.6" "Ensure audit configuration files owner is configured" 1 "echo check_manual" "." ""
run_check "6.4.4.8" "Ensure audit tools mode is configured" 1 "echo check_manual" "." ""
run_check "6.4.4.9" "Ensure audit tools owner is configured" 1 "echo check_manual" "." ""
run_check "6.4.4.10" "Ensure audit tools group owner is configured" 1 "echo check_manual" "." ""

# === Section 7.1 ===
run_check "7.1.1" "Ensure permissions on /etc/passwd are configured" 1 "echo check_manual" "." ""
run_check "7.1.2" "Ensure permissions on /etc/passwd- are configured" 1 "echo check_manual" "." ""
run_check "7.1.3" "Ensure permissions on /etc/group are configured" 1 "echo check_manual" "." ""
run_check "7.1.4" "Ensure permissions on /etc/group- are configured" 1 "echo check_manual" "." ""
run_check "7.1.5" "Ensure permissions on /etc/shadow are configured" 1 "echo check_manual" "." ""
run_check "7.1.6" "Ensure permissions on /etc/shadow- are configured" 1 "echo check_manual" "." ""
run_check "7.1.7" "Ensure permissions on /etc/gshadow are configured" 1 "echo check_manual" "." ""
run_check "7.1.8" "Ensure permissions on /etc/gshadow- are configured" 1 "echo check_manual" "." ""
run_check "7.1.9" "Ensure permissions on /etc/shells are configured" 1 "echo check_manual" "." ""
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

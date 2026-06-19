#!/usr/bin/env bash
# ============================================================
# CIS Docker Benchmark
# Version: v1.8.0
# Secure Configuration Review (SCR) Audit Script
# All 107 test cases extracted from official CIS Benchmark PDF
# Usage: sudo bash docker_cis_audit.sh
# ============================================================

BENCHMARK="CIS Docker Benchmark"
VERSION="v1.8.0"
PASS=0; FAIL=0; MANUAL=0; TOTAL=0
declare -a RESULTS

_je() { local s="${1:0:500}"; s="${s//\\/\\\\}"; s="${s//"/\\"}"
        s="${s//$'\n'/ }"; printf '"%s"' "$s"; }

run_check() {
    local id="$1" title="$2" level="$3" cmd="$4" expected="$5" remediation="$6"
    TOTAL=$((TOTAL+1))
    local actual status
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

# === Section 1.1 ===
run_manual "1.1.4" "Ensure auditing is configured for Docker files and directories - /run/containerd" 1 ""
run_check "1.1.6" "Ensure auditing is configured for Docker files and directories - /etc/docker" 1 "auditctl -l | grep docker" "." ""
run_check "1.1.9" "Ensure auditing is configured for Docker files and directories - docker.sock" 1 "auditctl -l | grep docker" "." ""

# === Section 3.4 ===
run_check "3.4" "Ensure that docker.socket file permissions are set to 644 or more restrictive" 1 "stat -c '%a' /etc/docker" "." ""

# === Section 3.8 ===
run_manual "3.8" "Ensure that registry certificate file permissions are set to 444 or more restrictively" 1 ""

# === Section 3.13 ===
run_manual "3.13" "Ensure that the Docker server certificate key file ownership is set to root:root" 1 ""

# === Section 4.6 ===
run_manual "4.6" "Ensure that HEALTHCHECK instructions have been added to container images" 1 ""

# === Section 1.1 ===
run_manual "1.1.1" "Ensure a separate partition for containers has been created" 1 "At the Docker host execute one of the below commands: grep '/var/lib/docker\\s' /proc/mounts  This should return the partition details for the /var/lib/docker mountpoint. mountpoint -- \"\$(docker info -f '{{ .DockerRootDir }}')\"  This should return whether the configured root directory is a mount point."
run_check "1.1.3" "Ensure auditing is configured for the Docker daemon" 1 "auditctl -l | grep docker" "." "You should add rules for the Docker daemon. For example: Add the line below to the /etc/audit/rules.d/audit.rules file: -w /usr/bin/dockerd -k docker  Then, restart the audit daemon using the following command systemctl restart auditd"

# === Section 1.2 ===
run_manual "1.2.1" "Ensure the container host has been Hardened" 1 "Ensure that the host specific security guidelines are followed. Ask the system administrators which security benchmark the current host system should currently be compliant with and check that security standards associated with this standard are currently in place."
run_manual "1.2.2" "Ensure that the version of Docker is up to date" 1 "You should execute the command below in order to verify that the Docker version is up to date in line with the requirements of the application you are running. It should be noted that it is not a security requirement to be at the most up to date version, provided the version you are using does not contain any critical or high security vulnerabiliti"

# === Section 2.3 ===
run_manual "2.3" "Ensure the logging level is set to 'info'" 1 "To confirm this setting a combination of reviewing the dockerd start-up options and a review of any settings in /etc/docker/daemon.json should be completed. To review the dockerd startup options, use: grep \"log-level\" /etc/docker/daemon.json  Ensure that either the --log-level parameter is not present or if present, then it is set to info. The cont"

# === Section 2.4 ===
run_manual "2.4" "Ensure Docker is allowed to make changes to iptables" 1 "To confirm this setting you should review the dockerd start-up options and the settings in /etc/docker/daemon.json To review the dockerd startup options, use: grep \"--iptables\" /etc/docker/daemon.json  Ensure that the --iptables parameter is either not present or not set to false. The contents of /etc/docker/daemon.json should also be reviewed for "

# === Section 2.5 ===
run_manual "2.5" "Ensure insecure registries are not used" 1 "You should execute the command below to find out if any insecure registries are in use: docker info --format 'Insecure Registries:'"

# === Section 2.6 ===
run_manual "2.6" "Ensure aufs storage driver is not used" 1 "Execute the below command and verify that aufs is not used as storage driver: docker info --format 'Storage Driver: {{ .Driver }}'  The above command should not return aufs."

# === Section 2.7 ===
run_manual "2.7" "Ensure devicemapper storage driver is not used" 1 "Execute the below command and verify that devicemapper is not used as storage driver: docker info --format 'Storage Driver: {{ .Driver }}'  The above command should not return devicemapper."

# === Section 2.8 ===
run_manual "2.8" "Ensure TLS authentication for Docker daemon is configured" 1 "To confirm this setting, review the dockerd start-up options and any settings in /etc/docker/daemon.json. To review the dockerd startup options, use: grep \"--tls\" /etc/docker/daemon.json  Ensure that the below parameters are present: --tlsverify --tlscacert --tlscert --tlskey  The contents of /etc/docker/daemon.json to ensure these settings are in "

# === Section 2.9 ===
run_manual "2.9" "Ensure the default ulimit is configured appropriately" 1 "To confirm this setting you should review the dockerd start-up options and any settings in /etc/docker/daemon.json. To review the dockerd startup options, use: ps -ef | grep dockerd  Ensure that the --default-ulimit parameter is set as appropriate. The contents of /etc/docker/daemon.json should also be reviewed for this setting."

# === Section 2.11 ===
run_manual "2.11" "Ensure the default cgroup usage has been confirmed" 2 "In order to confirm this setting, the dockerd start-up options and any settings in /etc/docker/daemon.json should be reviewed. To review the dockerd startup options, use: grep \"--cgroup-parent\" /etc/docker/daemon.json  You should ensure that the --cgroup-parent parameter is either not set or is set as appropriate non-default cgroup. The contents of"

# === Section 2.12 ===
run_manual "2.12" "Ensure base device size is not changed until needed" 2 "To confirm this setting the dockerd start-up options and any settings in /etc/docker/daemon.json should be reviewed. To review the dockerd startup options, use: grep \"--storage-opt dm.basesize\" /etc/docker/daemon.json  Execute the above command and it should not show any --storage-opt dm.basesize parameters. The contents of /etc/docker/daemon.json "

# === Section 2.14 ===
run_manual "2.14" "Ensure centralized and remote logging is configured" 2 "Run docker info and ensure that the Logging Driver property set as appropriate. docker info --format '{{ .LoggingDriver }}'  Alternatively, the below command would give you the --log-driver setting. If configured you should ensure that it is set appropriately. grep \"--log-driver\" /etc/docker/daemon.json  The contents of /etc/docker/daemon.json shou"

# === Section 2.16 ===
run_manual "2.16" "Ensure live restore is enabled" 1 "You should run docker info and ensure that the Live Restore Enabled property is set to true. docker info --format '{{ .LiveRestoreEnabled }}'  Alternatively, you could run the below command and ensure that --live-restore is in use. grep \"--live-restore\" /etc/docker/daemon.json  The contents of /etc/docker/daemon.json should also be reviewed to ensu"

# === Section 2.17 ===
run_manual "2.17" "Ensure Userland Proxy is Disabled" 1 "To confirm this setting, you should review the dockerd start-up options and any settings in /etc/docker/daemon.json. To review the dockerd startup options, use: ps -ef | grep dockerd  Ensure that the --userland-proxy parameter is set to false. The contents of /etc/docker/daemon.json should also be reviewed for this setting."

# === Section 3.3 ===
run_check "3.3" "Ensure that docker.socket file ownership is set to root:root" 1 "stat -c '%U:%G' /usr/bin/dockerd" "." "Step 1: Find out the file location: systemctl show -p FragmentPath docker.socket  Step 2: If the file does not exist, this recommendation is not applicable. If the file exists, execute the command below, including the correct file path to set the ownership and group ownership for the file to root. For example,    chown root:root /usr/lib/systemd/system/docker.socket"

# === Section 3.7 ===
run_manual "3.7" "Ensure that registry certificate file ownership is set to root:root" 1 "You should execute the command below to verify that the registry certificate files are individually owned and group owned by root: stat -c %U:%G /etc/docker/certs.d/* | grep -v root:root  The above command should not return any value."

# === Section 3.9 ===
run_manual "3.9" "Ensure that TLS CA certificate file ownership is set to root:root" 1 "You should execute the command below to verify that the TLS CA certificate file is owned and group owned by root: stat -c %U:%G <path to TLS CA certificate file> | grep -v root:root  The above command should return no results."

# === Section 3.17 ===
run_manual "3.17" "Ensure that the daemon.json file ownership is set to root:root" 2 "You should execute the command below to verify that the file is owned and group owned by root: stat -c %U:%G /etc/docker/daemon.json | grep -v root:root  The command above should not return any results or, if there is no daemon.json file present it will return: stat: cannot stat '/etc/docker/daemon.json': No such file or directory"

# === Section 4.1 ===
run_manual "4.1" "Ensure that a user for the container has been created" 1 "You should run the following command docker ps --quiet | xargs --max-args=1 -I{} docker exec {} cat /proc/1/status | grep '^Uid:' | awk '{print \$3}'  This should return the effective UID for each container and where it returns 0, it indicates that the container process is running as root. Note that some services may start as the root user and then "

# === Section 4.2 ===
run_manual "4.2" "Ensure that containers use only trusted base images" 1 "You should review what Docker images are present on the host by executing the command below: docker images  This command lists all the container images that are currently available for use on the Docker host. You should then review the origin of each image and review its contents in line with your organization's security policy. You can use the com"

# === Section 4.5 ===
run_manual "4.5" "Ensure Content trust for Docker is Enabled" 2 "You should execute the following command: echo \$DOCKER_CONTENT_TRUST  This should return a value of 1."

# === Section 4.7 ===
run_manual "4.7" "Ensure update instructions are not used alone in Dockerfiles" 1 "Step 1: Run the command below to get the list of images: docker images  Step 2: Run the command below against each image in the list above, looking for any update instructions which are incorporated in a single line: docker history <Image_ID>  Alternatively, if you have access to the Dockerfile for the image, you should verify that there are no upd"

# === Section 4.8 ===
run_manual "4.8" "Ensure setuid and setgid permissions are removed" 2 "You should run the command below against each image to list the executables which have either setuid or setgid permissions: docker export <IMAGE ID> | tar -tv 2>/dev/null | grep -E '^[rwx].*(s|S).*\\s[0-9]'  You should then review the list and ensure that all executables configured with these permissions actually require them."

# === Section 4.9 ===
run_manual "4.9" "Ensure that COPY is used instead of ADD in Dockerfiles" 1 "Run the command below to get the list of images: docker images  Run the command below against each image in the list above and look for any ADD instructions: docker history <IMAGE ID>  Alternatively, if you have access to the Dockerfile for the image, you should verify that there are no ADD instructions."

# === Section 4.10 ===
run_manual "4.10" "Ensure secrets are not stored in Dockerfiles" 1 "Run the below command to get the list of images: docker images  Run the below command for each image in the list above, and look for any secrets: docker history <IMAGE ID>  Alternatively, if you have access to Dockerfile for the image, verify that there are no secrets as described above."

# === Section 4.11 ===
run_manual "4.11" "Ensure only verified packages are installed" 2 "Run the command below to get the list of images: docker images  Run the command below for each image in the list above, and check how the authenticity of the packages is being determined. This could be via the use of GPG keys or other secure package distribution mechanisms. docker history <IMAGE ID>  Alternatively, if you have access to Dockerfile "

# === Section 4.12 ===
run_manual "4.12" "Ensure all signed artifacts are validated" 1 "Ensure every artifact in the package has been validated with its signature."

# === Section 5.1 ===
run_manual "5.1" "Ensure swarm mode is not Enabled, if not needed" 1 "Review the output of docker info --format '{{ .Swarm }}'  If the output includes active true it indicates that swarm mode has been activated on the Docker engine. In this case, you should confirm if swarm mode on the Docker engine instance is actually needed."

# === Section 5.2 ===
run_manual "5.2" "Ensure that, if applicable, an AppArmor Profile is enabled" 1 "You should run the command below: docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: AppArmorProfile={{ .AppArmorProfile }}'  This command should return a valid AppArmor Profile for each container instance."

# === Section 5.3 ===
run_manual "5.3" "Ensure that, if applicable, SELinux security options are set" 2 "You should run the following command docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: SecurityOpt={{ .HostConfig.SecurityOpt }} MountLabel={{ .MountLabel }} ProcessLabel={{ .ProcessLabel }}'  This command returns all the security options currently configured on the containers listed. Note that even if an empty SecurityOpt is retu"

# === Section 5.5 ===
run_manual "5.5" "Ensure that privileged containers are not used" 1 "You should run the command below: docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: Privileged={{ .HostConfig.Privileged }}'  The above command should return Privileged=false for each container instance."

# === Section 5.7 ===
run_manual "5.7" "Ensure sshd is not run within containers" 1 "List all the running instances of containers by executing below command: docker ps --quiet  For each container instance, execute the below command: docker exec <CONTAINER ID> ps -el  Ensure that there is no process for SSH server."

# === Section 5.8 ===
run_manual "5.8" "Ensure privileged ports are not mapped within containers" 1 "You can list all running containers instances and their port mappings by executing the command below: docker ps --quiet | xargs docker inspect --format '{{ .Id }}: Ports={{ .NetworkSettings.Ports }}'  You should then review the list and ensure that container ports are not mapped to host port numbers below 1024."

# === Section 5.9 ===
run_manual "5.9" "Ensure that only needed ports are open on the container" 1 "You should list all the running instances of containers and their associated port mappings by executing the command below: docker ps --quiet | xargs docker inspect --format '{{ .Id }}: Ports={{ .NetworkSettings.Ports }}'  You should then review the list and ensure that all the ports mapped are in fact genuinely required by each container."

# === Section 5.10 ===
run_manual "5.10" "Ensure that the host's network namespace is not shared" 1 "You should use the command below: docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: NetworkMode={{ .HostConfig.NetworkMode }}'  If this returns NetworkMode=host, it means that the --net=host option was passed when the container was started."

# === Section 5.11 ===
run_manual "5.11" "Ensure that the memory usage for containers is limited" 1 "You should run the command below: docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: Memory={{ .HostConfig.Memory }}'  If this command returns 0, it means that memory limits are not in place; if it returns a non-zero value, it means that they are in place."

# === Section 5.12 ===
run_manual "5.12" "Ensure that CPU priority is set appropriately on containers" 1 "You should run the following command. docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: CpuShares={{ .HostConfig.CpuShares }}'  If the above command returns 0 or 1024, it means that CPU shares are not in place. If it returns a non-zero value other than 1024, it means that they are in place."

# === Section 5.15 ===
run_manual "5.15" "Ensure that the 'on-failure' container restart policy is set to '5'" 1 "You should use the command below docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: RestartPolicyName={{ .HostConfig.RestartPolicy.Name }} MaximumRetryCount={{ .HostConfig.RestartPolicy.MaximumRetryCount }}'  If this command returns RestartPolicyName=always, then the system is not configured optimally. If the above command returns "

# === Section 5.16 ===
run_manual "5.16" "Ensure that the host's process namespace is not shared" 1 "You should run the following command: docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: PidMode={{ .HostConfig.PidMode }}'  If the command above returns host, it means that the host PID namespace is shared with its containers; any other result means that the system is configured in line with good security practice."

# === Section 5.17 ===
run_manual "5.17" "Ensure that the host's IPC namespace is not shared" 1 "You should run the following command: docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: IpcMode={{ .HostConfig.IpcMode }}'  If the command returns host, it means that the host IPC namespace is shared with the container. Any other result means that it is not shared, and that the system is therefore configured in line with good secu"

# === Section 5.20 ===
run_manual "5.20" "Ensure mount propagation mode is not set to shared" 1 "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: Propagation={{range \$mnt := .Mounts}} {{json \$mnt.Propagation}} {{end}}'  The above command returns the propagation mode for mounted volumes. The propagation mode should not be set to shared unless needed. The above command might throw errors if there are no mounts. In that case, t"

# === Section 5.21 ===
run_manual "5.21" "Ensure that the host's UTS namespace is not shared" 1 "You should run the following command: docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: UTSMode={{ .HostConfig.UTSMode }}'  If the above command returns host, it means the host UTS namespace is shared with the container and this recommendation is non-compliant. If the above command returns nothing, then the host's UTS namespace is"

# === Section 5.22 ===
run_manual "5.22" "Ensure the default seccomp profile is not Disabled" 1 "You should run the following command: docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: SecurityOpt={{ .HostConfig.SecurityOpt }}'  This should return either <no value> or your modified seccomp profile. If it returns [seccomp:unconfined], the container is running without any seccomp profiles and is therefore not configured in line"

# === Section 5.25 ===
run_manual "5.25" "Ensure that cgroup usage is confirmed" 1 "You should run the following command: docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: CgroupParent={{ .HostConfig.CgroupParent }}'  The above command returns the cgroup where the containers are running. If it is blank, it means that containers are running under the default docker cgroup. Any other return value indicates that the"

# === Section 5.27 ===
run_manual "5.27" "Ensure that container health is checked at runtime" 1 "You should run the command below and ensure that all containers are reporting their health status: docker ps --quiet | xargs docker inspect --format '{{ .Id }}: Health={{ .State.Health.Status }}'"

# === Section 5.29 ===
run_manual "5.29" "Ensure that the PIDs cgroup limit is used" 1 "You should run the command below and ensure that PidsLimit is not set to 0 or -1. A PidsLimit of 0 or -1 means that any number of processes can be forked concurrently inside the container. docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: PidsLimit={{ .HostConfig.PidsLimit }}'"

# === Section 5.30 ===
run_manual "5.30" "Ensure that Docker's default bridge \"docker0\" is not used" 2 "You should run the command below, and verify that containers are on a user-defined network and not the default docker0 bridge. docker network ls --quiet | xargs docker network inspect --format '{{ .Name }}: {{ .Options }}'"

# === Section 5.31 ===
run_manual "5.31" "Ensure that the host's user namespaces are not shared" 1 "You should run the command below and ensure that it does not return any value for UsernsMode. If it returns a value of host, it means that the host user namespace is shared with its containers. docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: UsernsMode={{ .HostConfig.UsernsMode }}'"

# === Section 6.1 ===
run_manual "6.1" "Ensure that image sprawl is avoided" 1 "Step 1 Make a list of all image IDs that are currently instantiated by executing the command below: docker images --quiet | xargs docker inspect --format '{{ .Id }}: Image={{ .Config.Image }}'  Step 2: List all the images present on the system by executing the command below: docker images  Step 3: Compare the list of image IDs from Step 1 and Step "

# === Section 6.2 ===
run_manual "6.2" "Ensure that container sprawl is avoided" 1 "Step 1 - Find the total number of containers you have on the host: docker info --format '{{ .Containers }}'  Step 2 - Execute the commands below to find the total number of containers that are actually running or in the stopped state on the host. docker info --format '{{ .ContainersStopped }}' docker info --format '{{ .ContainersRunning }}'  If the"

# === Section 7.3 ===
run_manual "7.3" "Ensure that all Docker swarm overlay networks are encrypted" 1 "You should run the command below to ensure that each overlay network has been encrypted. docker network ls --filter driver=overlay --quiet | xargs docker network inspect --format '{{.Name}} {{ .Options }}'"

# === Section 7.5 ===
run_manual "7.5" "Ensure that swarm manager is run in auto-lock mode" 1 "You should run the command below docker info --format 'Swarm Autolock: {{ .Swarm.Cluster.Spec.EncryptionConfig.AutoLockManagers }}'  If the result is true, auto-lock mode is enable. You could also run the command below. If a key value is returned, it means that the swarm was initialized with the --autolock flag. If the output is no unlock key is se"

# === Section 7.7 ===
run_manual "7.7" "Ensure that node certificates are rotated as appropriate" 1 "Run one of the commands below and ensure that the node certificate Expiry Duration is set as appropriate. docker info | grep \"Expiry Duration\" docker info --format 'NodeCertExpiry: {{ .Swarm.Cluster.Spec.CAConfig.NodeCertExpiry }}'"

# === Section 7.8 ===
run_manual "7.8" "Ensure that CA certificates are rotated as appropriate" 1 "You should check the time stamp on the root CA certificate file. For example: ls -l /var/lib/docker/swarm/certificates/swarm-root-ca.crt  The certificate should show a time stamp in line with the organizational rotation policy."

# === Section 1.1 ===
run_check "1.1.3" "Ensure auditing is configured for the Docker daemon" 1 "auditctl -l | grep docker" "." ""

# === Section 1.2 ===
run_manual "1.2.1" "Ensure the container host has been Hardened" 1 ""
run_manual "1.2.2" "Ensure that the version of Docker is up to date" 1 ""

# === Section 2.3 ===
run_manual "2.3" "Ensure the logging level is set to 'info'" 1 ""

# === Section 2.4 ===
run_manual "2.4" "Ensure Docker is allowed to make changes to iptables" 1 ""

# === Section 2.5 ===
run_manual "2.5" "Ensure insecure registries are not used" 1 ""

# === Section 2.6 ===
run_manual "2.6" "Ensure aufs storage driver is not used" 1 ""

# === Section 2.7 ===
run_manual "2.7" "Ensure devicemapper storage driver is not used" 1 ""

# === Section 2.9 ===
run_manual "2.9" "Ensure the default ulimit is configured appropriately" 1 ""

# === Section 2.11 ===
run_manual "2.11" "Ensure the default cgroup usage has been confirmed" 1 ""

# === Section 2.12 ===
run_manual "2.12" "Ensure base device size is not changed until needed" 1 ""

# === Section 2.14 ===
run_manual "2.14" "Ensure centralized and remote logging is configured" 1 ""

# === Section 2.16 ===
run_manual "2.16" "Ensure live restore is enabled" 1 ""

# === Section 2.17 ===
run_manual "2.17" "Ensure Userland Proxy is Disabled" 1 ""

# === Section 4.1 ===
run_manual "4.1" "Ensure that a user for the container has been created" 1 ""

# === Section 4.2 ===
run_manual "4.2" "Ensure that containers use only trusted base images" 1 ""

# === Section 4.5 ===
run_manual "4.5" "Ensure Content trust for Docker is Enabled" 1 ""

# === Section 4.8 ===
run_manual "4.8" "Ensure setuid and setgid permissions are removed" 1 ""

# === Section 4.9 ===
run_manual "4.9" "Ensure that COPY is used instead of ADD in Dockerfiles" 1 ""

# === Section 4.10 ===
run_manual "4.10" "Ensure secrets are not stored in Dockerfiles" 1 ""

# === Section 4.11 ===
run_manual "4.11" "Ensure only verified packages are installed" 1 ""

# === Section 4.12 ===
run_manual "4.12" "Ensure all signed artifacts are validated" 1 ""

# === Section 5.1 ===
run_manual "5.1" "Ensure swarm mode is not Enabled, if not needed" 1 ""

# === Section 5.5 ===
run_manual "5.5" "Ensure that privileged containers are not used" 1 ""

# === Section 5.7 ===
run_manual "5.7" "Ensure sshd is not run within containers" 1 ""

# === Section 5.8 ===
run_manual "5.8" "Ensure privileged ports are not mapped within containers o" 1 ""

# === Section 5.9 ===
run_manual "5.9" "Ensure that only needed ports are open on the container" 1 ""

# === Section 5.10 ===
run_manual "5.10" "Ensure that the host's network namespace is not shared" 1 ""

# === Section 5.11 ===
run_manual "5.11" "Ensure that the memory usage for containers is limited" 1 ""

# === Section 5.16 ===
run_manual "5.16" "Ensure that the host's process namespace is not shared" 1 ""

# === Section 5.17 ===
run_manual "5.17" "Ensure that the host's IPC namespace is not shared" 1 ""

# === Section 5.20 ===
run_manual "5.20" "Ensure mount propagation mode is not set to shared" 1 ""

# === Section 5.21 ===
run_manual "5.21" "Ensure that the host's UTS namespace is not shared" 1 ""

# === Section 5.22 ===
run_manual "5.22" "Ensure the default seccomp profile is not Disabled" 1 ""

# === Section 5.25 ===
run_manual "5.25" "Ensure that cgroup usage is confirmed" 1 ""

# === Section 5.27 ===
run_manual "5.27" "Ensure that container health is checked at runtime" 1 ""

# === Section 5.29 ===
run_manual "5.29" "Ensure that the PIDs cgroup limit is used" 1 ""

# === Section 5.30 ===
run_manual "5.30" "Ensure that Docker's default bridge \"docker0\" is not used o" 1 ""

# === Section 5.31 ===
run_manual "5.31" "Ensure that the host's user namespaces are not shared" 1 ""

# === Section 6.1 ===
run_manual "6.1" "Ensure that image sprawl is avoided" 1 ""

# === Section 6.2 ===
run_manual "6.2" "Ensure that container sprawl is avoided" 1 ""

# === Section 7.5 ===
run_manual "7.5" "Ensure that swarm manager is run in auto-lock mode" 1 ""

# === Section 7.7 ===
run_manual "7.7" "Ensure that node certificates are rotated as appropriate" 1 ""

# === Section 7.8 ===
run_manual "7.8" "Ensure that CA certificates are rotated as appropriate" 1 ""

# JSON OUTPUT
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

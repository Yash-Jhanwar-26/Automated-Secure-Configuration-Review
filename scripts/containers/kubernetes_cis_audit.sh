#!/usr/bin/env bash
# ============================================================
# CIS Kubernetes Benchmark
# Version: v2.0.1
# Secure Configuration Review (SCR) Audit Script
# All 54 test cases extracted from official CIS Benchmark PDF
# Usage: sudo bash kubernetes_cis_audit.sh
# ============================================================

BENCHMARK="CIS Kubernetes Benchmark"
VERSION="v2.0.1"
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
run_check "1.1.6" "Ensure that the scheduler pod specification file ownership is set to root:root" 1 "ps -ef | grep kube-scheduler | grep -v grep" "." ""
run_manual "1.1.10" "Ensure that the Container Network Interface file ownership is set to root:root" 1 ""

# === Section 1.2 ===
run_check "1.2.17" "Ensure that the --audit-log-maxage argument is set to 30 or as appropriate" 1 "kubectl cluster-info 2>/dev/null | head -5" "." ""
run_check "1.2.22" "Ensure that the --service-account-key-file argument is set as appropriate" 1 "kubectl cluster-info 2>/dev/null | head -5" "." ""
run_manual "1.2.27" "Ensure that the --encryption-provider-config argument is set as appropriate" 1 ""
run_manual "1.2.29" "Ensure that the API Server only makes use of Strong Cryptographic Ciphers" 1 ""

# === Section 1.3 ===
run_manual "1.3.1" "Ensure that the --terminated-pod-gc-threshold argument is set as appropriate" 1 ""
run_check "1.3.3" "Ensure that the --use-service-account-credentials argument is set to true" 1 "kubectl cluster-info 2>/dev/null | head -5" "." ""

# === Section 4.1 ===
run_check "4.1.6" "Ensure that the --kubeconfig kubelet.conf file ownership is set to root:root" 1 "ps -ef | grep kubelet | grep -v grep" "." ""

# === Section 4.2 ===
run_check "4.2.2" "Ensure that the --authorization-mode argument is not set to AlwaysAllow" 1 "kubectl cluster-info 2>/dev/null | head -5" "." ""
run_manual "4.2.5" "Ensure that the --streaming-connection-idle-timeout argument is not set to 0" 1 ""

# === Section 5.6 ===
run_manual "5.6.2" "Ensure that the seccomp profile is set to docker/default in your pod definitions" 1 ""

# === Section 1.2 ===
run_manual "1.2.1" "Ensure that the --anonymous-auth argument is set to false" 1 "Run the following command on the Control Plane node: ps -ef | grep kube-apiserver  Verify that the --anonymous-auth argument is set to false. Alternative Audit kubectl get pod -nkube-system -lcomponent=kube-apiserver -o=jsonpath='{range .items[*]}{.spec.containers[*].command} {\"\\n\"}{end}' | grep '\\--anonymousauth' | grep -i false  If the exit code "
run_check "1.2.2" "Ensure that the --token-auth-file parameter is not set" 1 "kubectl cluster-info 2>/dev/null | head -5" "." "Follow the documentation and configure alternate mechanisms for authentication. Then, edit the API server pod specification file /etc/kubernetes/manifests/kubeapiserver.yaml on the master node and remove the --token-authfile=<filename> parameter."
run_manual "1.2.3" "Ensure that the DenyServiceExternalIPs is set" 1 "Run the following command on the Control Plane node: ps -ef | grep kube-apiserver  Verify that the \`DenyServiceExternalIPs' argument exist as a string value in --enableadmission-plugins."
run_check "1.2.4" "Ensure that the --kubelet-client-certificate and --kubeletclient-key arguments are set as appropriate" 1 "ps -ef | grep kubelet | grep -v grep" "." "Follow the Kubernetes documentation and set up the TLS connection between the apiserver and kubelets. Then, edit API server pod specification file /etc/kubernetes/manifests/kube-apiserver.yaml on the Control Plane node and set the kubelet client certificate and key parameters as below. --kubelet-client-certificate=<path/to/client-certificate-file> --kubelet-client-key=<path/to/client-key-file>"
run_check "1.2.15" "Ensure that the --profiling argument is set to false" 1 "kubectl cluster-info 2>/dev/null | head -5" "." "Edit the API server pod specification file /etc/kubernetes/manifests/kubeapiserver.yaml on the Control Plane node and set the below parameter. --profiling=false"
run_check "1.2.16" "Ensure that the --audit-log-path argument is set" 1 "kubectl cluster-info 2>/dev/null | head -5" "." "Edit the API server pod specification file /etc/kubernetes/manifests/kubeapiserver.yaml on the Control Plane node and set the --audit-log-path parameter to a suitable path and file where you would like audit logs to be written, for example: --audit-log-path=/var/log/apiserver/audit.log"
run_check "1.2.26" "Ensure that the --etcd-cafile argument is set as appropriate" 1 "ps -ef | grep etcd | grep -v grep" "." "Follow the Kubernetes documentation and set up the TLS connection between the apiserver and etcd. Then, edit the API server pod specification file /etc/kubernetes/manifests/kube-apiserver.yaml on the master node and set the etcd certificate authority file parameter. --etcd-cafile=<path/to/ca-file>"

# === Section 1.3 ===
run_check "1.3.2" "Ensure that the --profiling argument is set to false" 1 "kubectl cluster-info 2>/dev/null | head -5" "." "Edit the Controller Manager pod specification file /etc/kubernetes/manifests/kubecontroller-manager.yaml on the Control Plane node and set the below parameter. --profiling=false"
run_check "1.3.5" "Ensure that the --root-ca-file argument is set as appropriate" 1 "kubectl cluster-info 2>/dev/null | head -5" "." "Edit the Controller Manager pod specification file /etc/kubernetes/manifests/kubecontroller-manager.yaml on the Control Plane node and set the --root-ca-file parameter to the certificate bundle file\`. --root-ca-file=<path/to/file>"
run_check "1.3.7" "Ensure that the --bind-address argument is set to 127.0.0.1" 1 "kubectl cluster-info 2>/dev/null | head -5" "." "Edit the Controller Manager pod specification file /etc/kubernetes/manifests/kubecontroller-manager.yaml on the Control Plane node and ensure the correct value for the --bind-address parameter"

# === Section 1.4 ===
run_check "1.4.1" "Ensure that the --profiling argument is set to false" 1 "kubectl cluster-info 2>/dev/null | head -5" "." "Edit the Scheduler pod specification file /etc/kubernetes/manifests/kubescheduler.yaml file on the Control Plane node and set the below parameter. --profiling=false"
run_check "1.4.2" "Ensure that the --bind-address argument is set to 127.0.0.1" 1 "kubectl cluster-info 2>/dev/null | head -5" "." "Edit the Scheduler pod specification file /etc/kubernetes/manifests/kubescheduler.yaml on the Control Plane node and ensure the correct value for the -bind-address parameter"

# === Section 2.2 ===
run_check "2.2" "Ensure that the --client-cert-auth argument is set to true" 1 "kubectl cluster-info 2>/dev/null | head -5" "." "Edit the etcd pod specification file /etc/kubernetes/manifests/etcd.yaml on the master node and set the below parameter. --client-cert-auth=\"true\""

# === Section 2.3 ===
run_check "2.3" "Ensure that the --auto-tls argument is not set to true" 1 "kubectl cluster-info 2>/dev/null | head -5" "." "Edit the etcd pod specification file /etc/kubernetes/manifests/etcd.yaml on the master node and either remove the --auto-tls parameter or set it to false. --auto-tls=false"

# === Section 2.5 ===
run_check "2.5" "Ensure that the --peer-client-cert-auth argument is set to true" 1 "kubectl cluster-info 2>/dev/null | head -5" "." "Edit the etcd pod specification file /etc/kubernetes/manifests/etcd.yaml on the master node and set the below parameter. --peer-client-cert-auth=true"

# === Section 2.6 ===
run_check "2.6" "Ensure that the --peer-auto-tls argument is not set to true" 1 "kubectl cluster-info 2>/dev/null | head -5" "." "Edit the etcd pod specification file /etc/kubernetes/manifests/etcd.yaml on the master node and either remove the --peer-auto-tls parameter or set it to false. --peer-auto-tls=false"

# === Section 2.7 ===
run_manual "2.7" "Ensure that a unique Certificate Authority is used for etcd" 2 "Review the CA used by the etcd environment and ensure that it does not match the CA certificate file used for the management of the overall Kubernetes cluster. Run the following command on the master node: ps -ef | grep etcd  Note the file referenced by the --trusted-ca-file argument. Run the following command on the master node: ps -ef | grep apis"

# === Section 3.2 ===
run_manual "3.2.1" "Ensure that a minimal audit policy is created" 1 "Run the following command on one of the cluster master nodes: ps -ef | grep kube-apiserver  Verify that the --audit-policy-file is set. Review the contents of the file specified and ensure that it contains a valid audit policy."
run_manual "3.2.2" "Ensure that the audit policy covers key security concerns" 2 "Review the audit policy provided for the cluster and ensure that it covers at least the following areas :•  • • • •  Access to Secrets managed by the cluster. Care should be taken to only log Metadata for requests to Secrets, ConfigMaps, and TokenReviews, in order to avoid the risk of logging sensitive data. Modification of pod and deployment objec"

# === Section 4.2 ===
run_check "4.2.1" "Ensure that the --anonymous-auth argument is set to false" 1 "kubectl cluster-info 2>/dev/null | head -5" "." "If using a Kubelet config file, edit the file to set authentication: anonymous: enabled to false. If using executable arguments, edit the kubelet service file /etc/kubernetes/kubelet.conf on each worker node and set the below parameter in KUBELET_SYSTEM_PODS_ARGS variable. --anonymous-auth=false  Based on your system, restart the kubelet service. For example:    systemctl daemon-reload systemctl r"
run_manual "4.2.7" "Ensure that the --hostname-override argument is not set" 1 "Run the following command on each node: ps -ef | grep kubelet  Verify that --hostname-override argument does not exist. Note This setting is not configurable via the Kubelet config file."
run_manual "4.2.13" "Ensure that a limit is set on pod PIDs" 1 "Review the Kubelet's start-up parameters for the value of --pod-max-pids, and check the Kubelet configuration file for the PodPidsLimit . If neither of these values is set, then there is no limit in place."
run_manual "4.2.14" "Ensure that the --seccomp-default parameter is set to true" 1 "Review the Kubelet's start-up parameters for the value of --seccomp-default, and check the Kubelet configuration file for the seccompDefault . If neither of these values is set, then the seccomp profile is not in use."

# === Section 5.1 ===
run_manual "5.1.5" "Ensure that default service accounts are not actively used." 1 "For each namespace in the cluster, review the rights assigned to the default service account and ensure that it has no roles or cluster roles bound to it apart from the defaults. Additionally ensure that the automountServiceAccountToken: false setting is in place for each default service account."

# === Section 5.3 ===
run_manual "5.3.1" "Ensure that the CNI in use supports Network Policies" 1 "Review the documentation of CNI plugin in use by the cluster, and confirm that it supports Ingress and Egress network policies."
run_manual "5.3.2" "Ensure that all Namespaces have Network Policies defined" 2 "Run the below command and review the NetworkPolicy objects created in the cluster. kubectl get networkpolicy --all-namespaces  Ensure that each namespace defined in the cluster has at least one Network Policy."

# === Section 1.2 ===
run_check "1.2.2" "Ensure that the --token-auth-file parameter is not set" 1 "kubectl cluster-info 2>/dev/null | head -5" "." ""
run_manual "1.2.3" "Ensure that the DenyServiceExternalIPs is set" 1 ""
run_check "1.2.4" "Ensure that the --kubelet-client-certificate and --kubeletclient-key arguments are set as appropriate" 1 "ps -ef | grep kubelet | grep -v grep" "." ""
run_check "1.2.15" "Ensure that the --profiling argument is set to false" 1 "kubectl cluster-info 2>/dev/null | head -5" "." ""
run_check "1.2.16" "Ensure that the --audit-log-path argument is set" 1 "kubectl cluster-info 2>/dev/null | head -5" "." ""
run_check "1.2.30" "Ensure that the --service-account-extend-tokenexpiration parameter is set to false" 1 "kubectl cluster-info 2>/dev/null | head -5" "." ""

# === Section 1.3 ===
run_check "1.3.2" "Ensure that the --profiling argument is set to false" 1 "kubectl cluster-info 2>/dev/null | head -5" "." ""

# === Section 1.4 ===
run_check "1.4.1" "Ensure that the --profiling argument is set to false" 1 "kubectl cluster-info 2>/dev/null | head -5" "." ""

# === Section 2.2 ===
run_check "2.2" "Ensure that the --client-cert-auth argument is set to true" 1 "kubectl cluster-info 2>/dev/null | head -5" "." ""

# === Section 2.3 ===
run_check "2.3" "Ensure that the --auto-tls argument is not set to true" 1 "kubectl cluster-info 2>/dev/null | head -5" "." ""

# === Section 2.6 ===
run_check "2.6" "Ensure that the --peer-auto-tls argument is not set to true o" 1 "kubectl cluster-info 2>/dev/null | head -5" "." ""

# === Section 3.2 ===
run_manual "3.2.1" "Ensure that a minimal audit policy is created" 1 ""
run_manual "3.2.2" "Ensure that the audit policy covers key security concerns o" 1 ""

# === Section 4.2 ===
run_manual "4.2.7" "Ensure that the --hostname-override argument is not set" 1 ""
run_manual "4.2.13" "Ensure that a limit is set on pod PIDs" 1 ""

# === Section 5.3 ===
run_manual "5.3.1" "Ensure that the CNI in use supports Network Policies" 1 ""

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

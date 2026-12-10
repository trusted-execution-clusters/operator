#!/bin/bash

# SPDX-FileCopyrightText: Yair Podemsky <ypodemsk@redhat.com>
#
# SPDX-License-Identifier: CC0-1.0

# Cleans up the trusted-execution-clusters operator deployment
# and restores the cluster to a clean state.
#
# Undoes install-azure-test.sh. Pass it the same --namespace and
# --machineset-name you installed with.

set -euo pipefail

# BASH_SOURCE, not $0: $0 is the caller when this file is sourced, which
# would resolve SCRIPT_DIR (and OPERATOR_DIR below) to the wrong directory.
# readlink -f as well, because dirname of a symlink gives the link's
# directory, not the script's, and OPERATOR_DIR is derived from it.
SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"

usage() {
    cat <<EOF
Usage: $0 [options]

Optional:
  --namespace <ns>             Namespace (default: trusted-execution-clusters)
  --machineset-name <name>     Machineset to delete (default: conf-workers)
  --keep-cert-manager          Do not remove cert-manager
  --keep-shared                Leave everything another install could be
                               using: the CRDs, the ClusterRoles whose names
                               carry no namespace, the boot image settings,
                               and cert-manager. Deletes only the objects
                               named after this namespace.
  --force                      Proceed even when --namespace and
                               --machineset-name do not match what is on the
                               cluster
  -h, --help                   Show this help

By default everything this install created is removed, including objects a
second install in another namespace may share. Use --keep-shared there.

--namespace and --machineset-name must both be the values you installed
with. They are checked before anything is deleted.
EOF
    exit 1
}

NAMESPACE="trusted-execution-clusters"
MACHINESET_NAME="conf-workers"
KEEP_CERT_MANAGER=false
KEEP_SHARED=false
FORCE=false
MACHINE_API_NS="openshift-machine-api"
# Upper bound on the poll loops. Override for a slow cluster.
WAIT_TIMEOUT="${WAIT_TIMEOUT:-600}"
MACHINE_CONFIGURATION="machineconfigurations.operator.openshift.io"

# Must match install-azure-test.sh.
OWNER_LABEL="trusted-execution-clusters.io/install-namespace"
BOOT_IMAGE_ANNOTATION="trusted-execution-clusters.io/pre-install-boot-image-config"
BOOT_IMAGE_EXCLUDE_LABEL="custom-boot-image"
# The operator adds this to the nodes it manages and clears it on deletion.
# Must match NODE_FINALIZER in operator/src/register_server.rs.
NODE_FINALIZER="trusted-execution-clusters.io/node"

while [[ $# -gt 0 ]]; do
    case $1 in
        --namespace)         NAMESPACE="$2"; shift 2 ;;
        --machineset-name)   MACHINESET_NAME="$2"; shift 2 ;;
        --keep-cert-manager) KEEP_CERT_MANAGER=true; shift ;;
        --keep-shared)       KEEP_SHARED=true; shift ;;
        --force)             FORCE=true; shift ;;
        -h|--help)           usage ;;
        *)                   echo "Unknown option: $1"; usage ;;
    esac
done

# cert-manager is the clearest shared dependency there is, so keeping shared
# state has to keep it too.
if [[ "${KEEP_SHARED}" == "true" ]]; then
    KEEP_CERT_MANAGER=true
fi

# Check the tools before the cluster: without this, a missing oc reports
# "not connected to any cluster" and sends you after the wrong problem.
# jq rewrites the boot image settings in step 3, and go reads the
# cert-manager version in step 9.
for cmd in oc jq go; do
    if ! command -v "${cmd}" &>/dev/null; then
        echo "Error: required command '${cmd}' not found. Install it and ensure it is on PATH." >&2
        exit 1
    fi
done

if ! oc whoami &>/dev/null; then
    echo "Error: not connected to any cluster" >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# Pre-flight: check both names point at something real
#
# --namespace and --machineset-name fail independently and silently. A wrong
# machineset name makes every machine-side step a no-op while the
# namespace-side steps still delete the operator, Trustee and the whole
# namespace. That leaves a confidential machineset running with nothing to
# attest against, and the run finishes by reporting success. The node then
# degrades, keeps its role label, and breaks the next install's pool.
#
# So: look up what the given names match, discover independently what is
# actually on the cluster, and refuse when the two disagree.
# ---------------------------------------------------------------------------
echo "=== Checking what this will remove ==="

found() { [[ -n "$1" ]] && echo "found" || echo "not found"; }

PF_MACHINESET=$(oc get machineset "${MACHINESET_NAME}" -n "${MACHINE_API_NS}" -o name 2>/dev/null || true)
PF_MCP=$(oc get machineconfigpool "${MACHINESET_NAME}" -o name 2>/dev/null || true)
PF_NODES=$(oc get nodes -l "node-role.kubernetes.io/${MACHINESET_NAME}" -o name 2>/dev/null || true)
PF_NS=$(oc get namespace "${NAMESPACE}" -o name 2>/dev/null || true)
PF_OWNED=$(oc get clusterrole,clusterrolebinding,scc,crd -l "${OWNER_LABEL}=${NAMESPACE}" -o name 2>/dev/null || true)
# An install that failed before the pool or the namespace existed still
# changed the cluster: step 1 of the installer patches the boot image
# settings and records the previous state in this annotation. Without
# checking it, such a run looks like a clean cluster and the settings are
# left behind for good.
PF_BOOTIMG=$(oc get "${MACHINE_CONFIGURATION}" cluster \
    -o jsonpath="{.metadata.annotations.${BOOT_IMAGE_ANNOTATION//./\\.}}" 2>/dev/null || true)

printf '  %-22s %-28s %s\n' "machineset"       "${MACHINESET_NAME}" "$(found "${PF_MACHINESET}")"
printf '  %-22s %-28s %s\n' "machineconfigpool" "${MACHINESET_NAME}" "$(found "${PF_MCP}")"
printf '  %-22s %-28s %s\n' "labelled nodes"   "${MACHINESET_NAME}" "$(found "${PF_NODES}")"
printf '  %-22s %-28s %s\n' "namespace"        "${NAMESPACE}"       "$(found "${PF_NS}")"
printf '  %-22s %-28s %s\n' "cluster-scoped"   "${NAMESPACE}"       "$(found "${PF_OWNED}")"
printf '  %-22s %-28s %s\n' "boot image record" "(cluster-wide)"    "$(found "${PF_BOOTIMG}")"

# Independent discovery, so a typo shows up as a mismatch rather than silence.
ALL_CONF_MS=$(oc get machinesets -A -l "${BOOT_IMAGE_EXCLUDE_LABEL}" \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null | sed '/^$/d' || true)
ALL_INSTALL_NS=$(oc get clusterrole,clusterrolebinding,scc,crd -l "${OWNER_LABEL}" -o json 2>/dev/null \
    | jq -r --arg k "${OWNER_LABEL}" '[.items[].metadata.labels[$k] // empty] | unique | .[]' 2>/dev/null || true)

OTHER_MS=$(grep -vxF "${MACHINESET_NAME}" <<<"${ALL_CONF_MS}" | sed '/^$/d' || true)
OTHER_NS=$(grep -vxF "${NAMESPACE}" <<<"${ALL_INSTALL_NS}" | sed '/^$/d' || true)

MACHINE_SIDE=false
[[ -n "${PF_MACHINESET}${PF_MCP}${PF_NODES}" ]] && MACHINE_SIDE=true
NS_SIDE=false
[[ -n "${PF_NS}${PF_OWNED}" ]] && NS_SIDE=true
BOOT_SIDE=false
[[ -n "${PF_BOOTIMG}" ]] && BOOT_SIDE=true

if [[ -n "${OTHER_MS}${OTHER_NS}" ]]; then
    echo ""
    echo "  Also on this cluster, not matching your flags:"
    [[ -n "${OTHER_MS}" ]] && echo "${OTHER_MS}" | sed 's/^/    confidential machineset: /'
    [[ -n "${OTHER_NS}" ]] && echo "${OTHER_NS}" | sed 's/^/    install namespace:       /'
fi

pf_abort() {
    echo "" >&2
    echo "Error: $1" >&2
    echo "       Re-run with the --namespace and --machineset-name you installed with," >&2
    echo "       or pass --force to proceed anyway." >&2
    exit 1
}

if [[ "${MACHINE_SIDE}" == "false" && "${NS_SIDE}" == "false" ]]; then
    if [[ "${BOOT_SIDE}" == "true" ]]; then
        # Installer failed early: it got as far as the boot image settings
        # and no further. There is still something to undo.
        echo ""
        echo "Only the boot image record found - an install that stopped before"
        echo "the pool and the namespace existed. Restoring those settings."
    elif [[ -n "${ALL_CONF_MS}${ALL_INSTALL_NS}" ]]; then
        [[ "${FORCE}" == "true" ]] || pf_abort "nothing matches these flags, but this cluster does have an install."
    else
        echo ""
        echo "Nothing to clean up."
        exit 0
    fi
elif [[ "${MACHINE_SIDE}" != "${NS_SIDE}" ]]; then
    # One half matches and the other does not. Harmless after a partial
    # cleanup; a typo when the missing half exists under a different name.
    echo "" >&2
    if [[ "${NS_SIDE}" == "true" ]]; then
        echo "Warning: the namespace side matches but nothing matches machineset '${MACHINESET_NAME}'." >&2
        echo "         Removing the namespace strands any confidential machineset still running:" >&2
        echo "         its nodes lose the operator they attest against." >&2
    else
        echo "Warning: the machine side matches but nothing matches namespace '${NAMESPACE}'." >&2
    fi
    if [[ -n "${OTHER_MS}${OTHER_NS}" ]]; then
        [[ "${FORCE}" == "true" ]] || pf_abort "the other half exists under a different name, listed above."
        echo "         Continuing anyway (--force)." >&2
    else
        echo "         No other candidates found, so this looks like a partial cleanup. Continuing." >&2
    fi
fi

# ---------------------------------------------------------------------------
# 1. Scale down and delete machineset
#
# Before the MachineConfigPool, not after. The confidential nodes are cloned
# from a worker machineset, so they also carry the worker role. Deleting the
# pool first hands them back to the worker pool, whose rendered config has
# the stock osImageURL. The MCO would then drain and rebase nodes that are
# about to be deleted anyway.
# ---------------------------------------------------------------------------
echo "=== [1/9] Removing machineset ==="
if oc get machineset "${MACHINESET_NAME}" -n "${MACHINE_API_NS}" &>/dev/null; then
    echo "Scaling ${MACHINESET_NAME} to 0..."
    oc scale machineset "${MACHINESET_NAME}" -n "${MACHINE_API_NS}" --replicas=0
    echo "Waiting for machines to terminate..."
    WAIT_START=${SECONDS}
    until [[ $(oc get machines -n "${MACHINE_API_NS}" -l "machine.openshift.io/cluster-api-machineset=${MACHINESET_NAME}" --no-headers 2>/dev/null | wc -l) -eq 0 ]]; do
        if (( SECONDS - WAIT_START >= WAIT_TIMEOUT )); then
            echo "Warning: machines still present after ${WAIT_TIMEOUT}s:" >&2
            oc get machines -n "${MACHINE_API_NS}" \
                -l "machine.openshift.io/cluster-api-machineset=${MACHINESET_NAME}" 2>&1 | sed 's/^/  /' >&2
            echo "         Continuing; the node sweep below still runs." >&2
            break
        fi
        sleep 5
    done
    oc delete machineset "${MACHINESET_NAME}" -n "${MACHINE_API_NS}"
    echo "Machineset deleted"
else
    echo "Machineset ${MACHINESET_NAME} not found, skipping"
fi

# Delete Node objects the machines left behind.
#
# A node that fails to drain outlives its Machine. It keeps the role label,
# so the next install's MachineConfigPool adopts it the moment that pool is
# created. The pool then never settles, and the MachineConfigDaemon on a
# NotReady node keeps the whole machine-config operator Degraded.
#
# Outside the block above on purpose: the nodes can outlive the machineset
# too, so this has to run even when the machineset is already gone.

# The operator puts NODE_FINALIZER on the nodes it manages. Normally it
# clears the finalizer itself and the delete completes. When the operator is
# already gone - a partial teardown, or a previous run that removed the
# namespace but not the machineset - nothing is left to clear it, and the
# node sits in Terminating for ever. That is a worse orphan than the one
# this sweep exists to remove, because it cannot be deleted at all.
delete_node() {
    local node=$1
    local finalizers remaining

    if oc delete "${node}" --ignore-not-found --timeout=120s &>/dev/null; then
        echo "  deleted ${node}"
        return 0
    fi
    if ! oc get "${node}" &>/dev/null; then
        echo "  deleted ${node}"
        return 0
    fi

    finalizers=$(oc get "${node}" -o jsonpath='{.metadata.finalizers}' 2>/dev/null || true)
    if [[ "${finalizers}" != *"${NODE_FINALIZER}"* ]]; then
        echo "  Warning: ${node} did not delete, and not because of ${NODE_FINALIZER}:" >&2
        oc get "${node}" -o wide 2>&1 | sed 's/^/    /' >&2
        return 0
    fi

    echo "  ${node} is held by ${NODE_FINALIZER} with no operator to clear it" >&2
    # Drop only our finalizer; anything else on the node belongs to someone
    # else and is not ours to discard.
    remaining=$(oc get "${node}" -o json 2>/dev/null |
        jq -c --arg f "${NODE_FINALIZER}" '[(.metadata.finalizers // [])[] | select(. != $f)]')
    oc patch "${node}" --type=merge \
        -p "$(jq -nc --argjson f "${remaining}" '{metadata:{finalizers:$f}}')" &>/dev/null || true

    if oc get "${node}" &>/dev/null; then
        echo "  Warning: ${node} still present after clearing the finalizer" >&2
    else
        echo "  deleted ${node} (finalizer cleared)"
    fi
}

STALE_NODES=$(oc get nodes -l "node-role.kubernetes.io/${MACHINESET_NAME}" -o name 2>/dev/null || true)
if [[ -n "${STALE_NODES}" ]]; then
    echo "Removing nodes still labelled node-role.kubernetes.io/${MACHINESET_NAME}:"
    while read -r node; do
        [[ -n "${node}" ]] || continue
        delete_node "${node}"
    done <<<"${STALE_NODES}"
else
    echo "No leftover nodes carry node-role.kubernetes.io/${MACHINESET_NAME}"
fi

# ---------------------------------------------------------------------------
# 2. Remove MachineConfig and MachineConfigPool for confidential workers
#
# Both names derive from --machineset-name, the way install-azure-test.sh
# builds them. Delete nothing else: a MachineConfig this install did not
# create belongs to somebody else, and dropping one rebases their nodes.
# ---------------------------------------------------------------------------
echo ""
echo "=== [2/9] Removing MachineConfig and MachineConfigPool ==="
MACHINE_CONFIG="99-${MACHINESET_NAME}"
if oc get machineconfig "${MACHINE_CONFIG}" &>/dev/null; then
    oc delete machineconfig "${MACHINE_CONFIG}"
    echo "MachineConfig ${MACHINE_CONFIG} deleted"
fi
if oc get machineconfigpool "${MACHINESET_NAME}" &>/dev/null; then
    oc delete machineconfigpool "${MACHINESET_NAME}"
    echo "MachineConfigPool ${MACHINESET_NAME} deleted"
fi

# ---------------------------------------------------------------------------
# 3. Restore MCO boot image management
#
# install-azure-test.sh makes two cluster-wide changes that outlive every
# namespaced resource, so deleting the namespace does not undo them:
#
#   * a managedBootImages machinesets entry, which lets a labelled machineset
#     opt out of boot image updates and leaves every other machineset managed
#   * bootImageSkewEnforcement mode None, which stops the custom RHCOS version
#     from blocking minor version upgrades, and fires the
#     MCCBootImageSkewEnforcementNone alert for as long as it is set
#
# The installer records the state of both fields before it touches them, in
# the BOOT_IMAGE_ANNOTATION annotation on the same resource. Restoring from
# that record puts back exactly what was there, instead of removing the
# fields and hoping the cluster default happens to match.
#
# The step is skipped while another install still needs the settings. That is
# detectable: every confidential machineset carries BOOT_IMAGE_EXCLUDE_LABEL,
# so a surviving labelled machineset means a second install is live. Removing
# the exclusion would let the boot image controller rewrite its VHD reference
# to stock RHCOS, and restoring skew enforcement could block cluster upgrades
# while its custom-image nodes run.
#
# Runs after the machineset is gone, so our own machineset cannot match that
# check, and re-enabling management cannot rewrite a boot image on the way out.
# ---------------------------------------------------------------------------
echo ""
echo "=== [3/9] Restoring MCO boot image management ==="
OTHER_MACHINESETS=""
if [[ "${KEEP_SHARED}" != "true" ]] && oc get "${MACHINE_CONFIGURATION}" cluster &>/dev/null; then
    OTHER_MACHINESETS=$(oc get machinesets -A -l "${BOOT_IMAGE_EXCLUDE_LABEL}" \
        -o jsonpath='{range .items[*]}{.metadata.name}{" "}{end}' 2>/dev/null || true)
    OTHER_MACHINESETS=$(echo "${OTHER_MACHINESETS}" | tr -s ' ' | sed 's/^ *//; s/ *$//')
fi

if [[ "${KEEP_SHARED}" == "true" ]]; then
    echo "  Skipping (--keep-shared): boot image settings are cluster-wide"
elif ! oc get "${MACHINE_CONFIGURATION}" cluster &>/dev/null; then
    echo "  ${MACHINE_CONFIGURATION}/cluster not found, skipping"
elif [[ -n "${OTHER_MACHINESETS}" ]]; then
    echo "  Another confidential install is still using these settings, keeping them"
    echo "    machinesets labelled '${BOOT_IMAGE_EXCLUDE_LABEL}': ${OTHER_MACHINESETS}"
    echo "    they will be restored by that install's cleanup"
else
    SAVED=$(oc get "${MACHINE_CONFIGURATION}" cluster \
        -o jsonpath="{.metadata.annotations.${BOOT_IMAGE_ANNOTATION//./\\.}}" 2>/dev/null || true)
    if [[ -z "${SAVED}" ]]; then
        # Installed by an older copy of the script, which recorded nothing.
        echo "  No pre-install record found, falling back to removing our changes"
        SAVED='{"machinesetsEntry":null,"bootImageSkewEnforcement":null}'
    fi

    # Rebuild machineManagers: every entry for another resource, plus the
    # recorded machinesets entry if there was one. A merge patch replaces the
    # whole list, so the entries that stay have to be sent back with it.
    PATCH=$(oc get "${MACHINE_CONFIGURATION}" cluster -o json |
        jq -c --argjson saved "${SAVED}" '
          [ (.spec.managedBootImages.machineManagers // [])[]
            | select((.resource != "machinesets") or (.apiGroup != "machine.openshift.io")) ]
          + (if $saved.machinesetsEntry == null then [] else [ $saved.machinesetsEntry ] end)
          | { managers: ., skew: $saved.bootImageSkewEnforcement }')

    MANAGERS=$(jq -c '.managers' <<<"${PATCH}")
    if [[ "${MANAGERS}" == "[]" ]]; then
        if oc patch "${MACHINE_CONFIGURATION}" cluster --type=json \
            -p '[{"op": "remove", "path": "/spec/managedBootImages"}]' &>/dev/null; then
            echo "  managedBootImages: removed, as it was before the install"
        else
            echo "  managedBootImages: already absent"
        fi
    else
        oc patch "${MACHINE_CONFIGURATION}" cluster --type=merge \
            -p "$(jq -nc --argjson m "${MANAGERS}" '{spec:{managedBootImages:{machineManagers:$m}}}')" >/dev/null
        echo "  managedBootImages: restored $(jq length <<<"${MANAGERS}") entry/entries"
    fi

    SKEW=$(jq -c '.skew' <<<"${PATCH}")
    if [[ "${SKEW}" == "null" ]]; then
        if oc patch "${MACHINE_CONFIGURATION}" cluster --type=json \
            -p '[{"op": "remove", "path": "/spec/bootImageSkewEnforcement"}]' &>/dev/null; then
            echo "  bootImageSkewEnforcement: removed, as it was before the install"
        else
            echo "  bootImageSkewEnforcement: already absent"
        fi
    else
        oc patch "${MACHINE_CONFIGURATION}" cluster --type=merge \
            -p "$(jq -nc --argjson s "${SKEW}" '{spec:{bootImageSkewEnforcement:$s}}')" >/dev/null
        echo "  bootImageSkewEnforcement: restored to $(jq -r '.mode // "<no mode>"' <<<"${SKEW}")"
    fi

    # Verify, because both patches are version and platform dependent.
    NOW=$(oc get "${MACHINE_CONFIGURATION}" cluster -o json)
    MANAGERS_OK=$(jq -r --argjson saved "${SAVED}" '
        [ (.spec.managedBootImages.machineManagers // [])[]
          | select((.resource == "machinesets") and (.apiGroup == "machine.openshift.io")) ][0] // null
        | . == $saved.machinesetsEntry' <<<"${NOW}")
    SKEW_OK=$(jq -r --argjson saved "${SAVED}" \
        '(.spec.bootImageSkewEnforcement // null) == $saved.bootImageSkewEnforcement' <<<"${NOW}")
    if [[ "${MANAGERS_OK}" != "true" || "${SKEW_OK}" != "true" ]]; then
        echo "  Warning: boot image settings do not match the pre-install record" >&2
        echo "    machinesets entry restored: ${MANAGERS_OK}, skew restored: ${SKEW_OK}" >&2
    else
        # Consume the record, so a later install captures fresh state.
        oc annotate "${MACHINE_CONFIGURATION}" cluster "${BOOT_IMAGE_ANNOTATION}-" >/dev/null 2>&1 || true
        echo "  Pre-install record consumed and removed"
    fi
fi

# ---------------------------------------------------------------------------
# 4. Delete the ignition secret
#
# The name derives from --machineset-name, the way install-azure-test.sh
# builds it. The MCO-managed secret it extends is not ours to delete: the
# MCO owns it and removes it with the pool in step 2.
# ---------------------------------------------------------------------------
echo ""
echo "=== [4/9] Removing the ignition secret ==="
IGNITION_SECRET="${MACHINESET_NAME}-user-data-managed-cocl"
if oc get secret "${IGNITION_SECRET}" -n "${MACHINE_API_NS}" &>/dev/null; then
    oc delete secret "${IGNITION_SECRET}" -n "${MACHINE_API_NS}"
    echo "Secret ${IGNITION_SECRET} deleted"
fi

# ---------------------------------------------------------------------------
# 5. Delete TrustedExecutionCluster CR
# ---------------------------------------------------------------------------
echo ""
echo "=== [5/9] Deleting TrustedExecutionCluster ==="
if oc get trustedexecutioncluster trusted-execution-cluster -n "${NAMESPACE}" &>/dev/null; then
    oc delete trustedexecutioncluster trusted-execution-cluster -n "${NAMESPACE}" --timeout=120s
    echo "TrustedExecutionCluster deleted"
else
    echo "TrustedExecutionCluster not found, skipping"
fi

# ---------------------------------------------------------------------------
# 6. Revert LoadBalancer services and delete any routes
# ---------------------------------------------------------------------------
echo ""
echo "=== [6/9] Cleaning up service exposure ==="
for svc in kbs-service register-server attestation-key-register; do
    if oc get svc "${svc}" -n "${NAMESPACE}" &>/dev/null 2>&1; then
        oc patch svc "${svc}" -n "${NAMESPACE}" --type merge -p '{"spec":{"type":"ClusterIP"}}' 2>/dev/null || true
        echo "  Reverted ${svc} to ClusterIP"
    fi
    if oc get route "${svc}" -n "${NAMESPACE}" &>/dev/null 2>&1; then
        oc delete route "${svc}" -n "${NAMESPACE}"
        echo "  Deleted route: ${svc}"
    fi
done

# ---------------------------------------------------------------------------
# 7. Delete namespace (cascades operator, CRs, secrets, RBAC)
#
# The operator's own CRs go first, while the operator is still running.
# Machine, ApprovedImage and AttestationKey all carry finalizers that only
# the operator services. Deleting the namespace kills the operator, so a CR
# still holding a finalizer at that point leaves the namespace Terminating
# with nothing able to release it.
# ---------------------------------------------------------------------------
echo ""
echo "=== [7/9] Deleting namespace ==="
if oc get namespace "${NAMESPACE}" &>/dev/null; then
    for kind in machines approvedimages attestationkeys; do
        crd="${kind}.trusted-execution-clusters.io"
        oc get "${crd}" -n "${NAMESPACE}" &>/dev/null || continue
        [[ -n "$(oc get "${crd}" -n "${NAMESPACE}" -o name 2>/dev/null)" ]] || continue

        echo "  Deleting ${kind} while the operator can still finalize them..."
        oc delete "${crd}" -n "${NAMESPACE}" --all --timeout=60s &>/dev/null || true

        # Whatever is left is wedged on a finalizer. These are our own CRs
        # and the namespace is going anyway, so clear them.
        while read -r cr; do
            [[ -n "${cr}" ]] || continue
            echo "  Clearing finalizers on ${cr}" >&2
            oc patch "${cr}" -n "${NAMESPACE}" --type=merge \
                -p '{"metadata":{"finalizers":[]}}' &>/dev/null || true
        done <<<"$(oc get "${crd}" -n "${NAMESPACE}" -o name 2>/dev/null || true)"
    done

    if ! oc delete namespace "${NAMESPACE}" --timeout=120s; then
        echo "Warning: namespace ${NAMESPACE} did not finish deleting." >&2
        oc get namespace "${NAMESPACE}" \
            -o jsonpath='  phase={.status.phase}{"\n"}  finalizers={.spec.finalizers}{"\n"}' 2>&1 >&2
        echo "  Anything still holding a finalizer in it will block this." >&2
        echo "  Continuing; the remaining steps do not depend on it." >&2
    else
        echo "Namespace ${NAMESPACE} deleted"
    fi
else
    echo "Namespace ${NAMESPACE} not found, skipping"
fi

# ---------------------------------------------------------------------------
# 8. Clean up cluster-scoped RBAC and CRDs
#
# Found by the ownership label the installer applies, not by name. Names
# cannot be derived reliably: config/rbac/kustomization.yaml.in hardcodes the
# two ClusterRoleBinding names, and the ClusterRoles scaffolded per CRD
# (metrics-auth-role, *-admin-role, *-viewer-role, ...) carry no namespace at
# all. Those unprefixed names are also why a second install in another
# namespace shares them - hence --keep-shared.
# ---------------------------------------------------------------------------
echo ""
echo "=== [8/9] Cleaning up cluster-scoped RBAC and CRDs ==="
OWNED=$(oc get clusterrole,clusterrolebinding,scc,crd \
    -l "${OWNER_LABEL}=${NAMESPACE}" -o name 2>/dev/null || true)

if [[ -z "${OWNED}" ]]; then
    echo "  Nothing labelled ${OWNER_LABEL}=${NAMESPACE}"
    echo "  (an install from before ownership labels leaves these behind; delete them by hand)"
else
    while read -r res; do
        [[ -n "${res}" ]] || continue
        # With --keep-shared, delete only what is named after this namespace.
        # Everything else may be in use by an install in another namespace.
        if [[ "${KEEP_SHARED}" == "true" && "${res##*/}" != "${NAMESPACE}-"* ]]; then
            echo "  Kept (shared): ${res}"
            continue
        fi
        oc delete "${res}" --ignore-not-found
        echo "  Deleted ${res}"
    done <<<"${OWNED}"
fi

# ---------------------------------------------------------------------------
# 9. Remove cert-manager
# ---------------------------------------------------------------------------
echo ""
echo "=== [9/9] Removing cert-manager ==="
if [[ "${KEEP_CERT_MANAGER}" == "true" ]]; then
    echo "Skipping (--keep-cert-manager)"
else
    if oc get namespace cert-manager &>/dev/null; then
        OPERATOR_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
        # No fallback version: a wrong version deletes the manifest of a
        # release that was never installed, then reports success while
        # cert-manager keeps running. Fail instead, and show go's error.
        if ! CRT_MGR_VERSION=$(cd "${OPERATOR_DIR}" && go list -m -f '{{.Version}}' github.com/cert-manager/cert-manager); then
            echo "Error: could not read the cert-manager version from ${OPERATOR_DIR}" >&2
            exit 1
        fi
        oc delete -f "https://github.com/cert-manager/cert-manager/releases/download/${CRT_MGR_VERSION}/cert-manager.yaml" --ignore-not-found
        echo "cert-manager removed"
    else
        echo "cert-manager not found, skipping"
    fi
fi

# ---------------------------------------------------------------------------
# Final report
#
# Re-read the cluster rather than assume the steps above did what they meant
# to. "Ready for other tests" is a claim, and it is only printed when it is
# true: a surviving confidential machineset or node is exactly what breaks
# the next install.
# ---------------------------------------------------------------------------
echo ""
echo "=== Cleanup complete ==="

LEFT_MS=$(oc get machinesets -A -l "${BOOT_IMAGE_EXCLUDE_LABEL}" \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null | sed '/^$/d' || true)
LEFT_NODES=$(oc get nodes -l "node-role.kubernetes.io/${MACHINESET_NAME}" -o name 2>/dev/null || true)
LEFT_OWNED=$(oc get clusterrole,clusterrolebinding,scc,crd -l "${OWNER_LABEL}=${NAMESPACE}" -o name 2>/dev/null || true)
LEFT_NS=$(oc get namespace "${NAMESPACE}" -o name 2>/dev/null || true)
# Still set means step 3 did not restore the boot image settings, either
# because it was skipped or because it failed. Those are cluster-wide.
LEFT_BOOTIMG=$(oc get "${MACHINE_CONFIGURATION}" cluster \
    -o jsonpath="{.metadata.annotations.${BOOT_IMAGE_ANNOTATION//./\\.}}" 2>/dev/null || true)

if [[ -z "${LEFT_MS}${LEFT_NODES}${LEFT_OWNED}${LEFT_NS}${LEFT_BOOTIMG}" ]]; then
    echo "Nothing from this install remains. The cluster is ready for other tests."
    exit 0
fi

echo "Still present:"
[[ -n "${LEFT_MS}"    ]] && echo "${LEFT_MS}"    | sed 's/^/  confidential machineset: /'
[[ -n "${LEFT_NODES}" ]] && echo "${LEFT_NODES}" | sed 's/^/  node:                    /'
[[ -n "${LEFT_NS}"    ]] && echo "  namespace:               ${NAMESPACE}"
[[ -n "${LEFT_OWNED}" ]] && echo "${LEFT_OWNED}" | sed 's/^/  cluster-scoped:          /'
[[ -n "${LEFT_BOOTIMG}" ]] && echo "  boot image settings:     not restored (cluster-wide)"
echo ""

if [[ "${KEEP_SHARED}" == "true" ]]; then
    echo "Some of this was kept on purpose (--keep-shared)."
fi
if [[ -n "${LEFT_MS}${LEFT_NODES}" ]]; then
    echo "A confidential machineset or node survived. The cluster is NOT clean:" >&2
    echo "a leftover node keeps its role label and will be adopted by the next" >&2
    echo "install's MachineConfigPool, which then never settles." >&2
    exit 1
fi
echo "No confidential machineset or node remains."

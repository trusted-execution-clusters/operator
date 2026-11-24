#!/bin/bash

# SPDX-FileCopyrightText: Yair Podemsky <ypodemsk@redhat.com>
#
# SPDX-License-Identifier: CC0-1.0

# Values and names that install-azure-test.sh and cleanup-azure-test.sh must
# agree on. Cleanup finds what the installer created, so a change on one side
# alone strands resources on the cluster.
#
# Source this file. Do not run it.

# The scripts that source it read these. shellcheck sees this file on its own
# and reports every one of them as unused.
# shellcheck disable=SC2034

# Defaults for the two flags both scripts accept.
NAMESPACE="trusted-execution-clusters"
MACHINESET_NAME="conf-workers"

MACHINE_API_NS="openshift-machine-api"
MACHINE_CONFIGURATION="machineconfigurations.operator.openshift.io"

# Upper bound on every poll loop. Override for a slow cluster.
WAIT_TIMEOUT="${WAIT_TIMEOUT:-600}"

# The label that keeps the MCO's boot image controller away from the
# confidential machineset. The installer applies it to the machineset it
# creates, and excludes every machineset that carries it. Cleanup reads it to
# find out whether another install still needs the cluster-wide settings.
#
# Domain-qualified, because cleanup reads it cluster-wide: one machineset
# carrying this key is how it decides another install still needs the shared
# boot image settings. An unrelated machineset with a generic key of the same
# name would block the restore for good.
BOOT_IMAGE_EXCLUDE_LABEL="trusted-execution-clusters.io/custom-boot-image"

# Marks every cluster-scoped object an install creates with the namespace it
# belongs to. Cluster-scoped objects have no namespace of their own, and their
# names are not all namespace-derived, so cleanup finds them by this label.
OWNER_LABEL="trusted-execution-clusters.io/install-namespace"

# Holds the state of the two boot image fields from before an install, so
# cleanup can restore them.
BOOT_IMAGE_ANNOTATION="trusted-execution-clusters.io/pre-install-boot-image-config"

# The operator adds this to the nodes it manages and clears it on deletion.
# Must match NODE_FINALIZER in operator/src/register_server.rs.
NODE_FINALIZER="trusted-execution-clusters.io/node"

# The operator's own CRDs. The manifest file is "<group>_<plural>.yaml" and
# the resource is "<plural>.<group>", so both sides derive from one list.
OPERATOR_CRD_GROUP="trusted-execution-clusters.io"
OPERATOR_CRD_PLURALS=(
    trustedexecutionclusters
    machines
    approvedimages
    attestationkeys
)

# ---------------------------------------------------------------------------
# Names derived from --machineset-name
#
# Each one reads MACHINESET_NAME when it is called, so both scripts must parse
# their arguments first. The installer creates these objects and cleanup
# deletes them, so the two sides cannot derive the names apart.
# ---------------------------------------------------------------------------
managed_secret_name() {
    printf '%s-user-data-managed' "${MACHINESET_NAME}"
}

ignition_secret_name() {
    printf '%s-cocl' "$(managed_secret_name)"
}

machine_config_name() {
    printf '99-%s' "${MACHINESET_NAME}"
}

# ---------------------------------------------------------------------------
# Reject a machineset name that already names a cluster-wide node role
#
# --machineset-name becomes the role label on the new nodes, the pool name and
# the role of MachineConfig 99-<name>. Every OpenShift node already carries
# node-role.kubernetes.io/worker, and the control plane carries master and
# control-plane. Pass one of those names and the real pool selects the new
# MachineConfig, so every node in it rebases to the custom image. Cleanup then
# deletes those nodes. Neither step is reversible.
#
# Only these three. An installation may well have its own infra or storage
# pool, and those names are free to use.
# ---------------------------------------------------------------------------
validate_machineset_name() {
    local reserved
    for reserved in worker master control-plane; do
        if [[ "${MACHINESET_NAME}" == "${reserved}" ]]; then
            echo "Error: --machineset-name '${MACHINESET_NAME}' is a cluster-wide node role." >&2
            echo "       The real ${reserved} pool would adopt this install's" >&2
            echo "       MachineConfig, and every ${reserved} node would rebase." >&2
            echo "       Choose a name of its own, for example 'conf-workers'." >&2
            return 1
        fi
    done
}

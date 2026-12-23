# Deploying Confidential Workers on Azure OpenShift

This guide explains the deployment of the trusted-execution-clusters operator on an Azure OpenShift cluster and the provisioning of confidential worker nodes with encrypted root volumes and hardware-based attestation.

## Automated alternative

Two scripts in this repository perform the whole procedure:

| Script | Purpose |
|--------|---------|
| `scripts/install-azure-test.sh` | Runs every step in this guide, in order |
| `scripts/cleanup-azure-test.sh` | Removes the deployment and restores the cluster |

Run each with `--help` for its usage and options.

The installer defines one shell function per step, so you can run a single step instead of all of them. Source it in **bash**, and pass the same flags you would pass for a full run:

```sh
source scripts/install-azure-test.sh --source-only \
    --registry <registry> --tag <tag> \
    --approved-image <approved-image> \
    --vhd-resource-id <vhd-resource-id> \
    --source-machineset <existing-worker-machineset>

run_step step_create_machineconfig_pool
```

> **Start every step with `run_step`.** Each step needs `errexit` to stop at the first `oc` command that fails. The script does not set `errexit` in your shell, because there it closes your terminal at the first failure of any kind. `run_step` applies the option for the length of one step and drops it again. Call a step directly and it runs on past its own errors.

> **Source it in bash.** The script reads `BASH_SOURCE` to find its own directory. Other shells leave that empty, and the script would then read manifests from the wrong place. It refuses to source anywhere but bash. Run `bash` first if your shell is zsh.

> **A single step needs the same flags as a full run.** `--source-only` without `--registry` skips argument validation altogether, and the unset values stay empty. Nothing stops you. `run_step step_create_machineconfig_pool` then applies a MachineConfig with an empty `osImageURL`, which is precisely the mistake section 3 exists to prevent.

> **Each step still expects the cluster to be in the state the earlier steps leave it in.** A step reads what it needs back from the cluster, so it does not matter whether the earlier steps ran in this shell or an hour ago. It does matter that they ran. A step whose inputs are missing stops with a message naming what to run first, rather than proceeding on empty values.

This guide explains what those steps do and why. Read it before you run the scripts on a cluster you care about.

## Prerequisites

### Repositories

This guide uses artifacts and manifests from three repositories. Clone them and note their local paths:

| Short name | Repository | Contains |
|------------|-----------|----------|
| **operator** | [trusted-execution-clusters/operator](https://github.com/trusted-execution-clusters/operator) | Operator source, CRDs, RBAC, deployment manifests, `make` targets, the install and cleanup scripts used in this guide |
| **investigations** | [trusted-execution-clusters/investigations](https://github.com/trusted-execution-clusters/investigations) | `coreos/justfile` for building the bootable container image and the VHD, and `approved-image-compatibility.md` |
| **install-operator** | [confidential-clusters/install-operator](https://github.com/confidential-clusters/install-operator) | The OLM-based tech-preview install path, `load-image-azure.sh` for uploading the VHD to an Azure Compute Gallery, upgrade-test tooling, and `create-confidential-node.py`, which creates the machineset and node a different way |

You need **install-operator** even when you follow this guide, because it holds `load-image-azure.sh`. This guide installs the operator from source, so it does not use that repository's `install-operator.sh` OLM path.

All `config/` and `scripts/` paths in this guide are relative to the **operator** repository root. All `just` commands are run from the **investigations** repository's `coreos/` directory.

### Requirements

- An Azure OpenShift cluster with `oc` access. **The operator requires OCP 4.21 or later on Azure.** See [Cluster version](#cluster-version).
- A container registry accessible from the cluster (e.g., `quay.io/<your-username>`)
- Operator images built and pushed to the registry (from **operator**: `make push-all`)
- A custom RHCOS bootable container image (see [Building the OS image](#building-the-os-image))
- A VHD disk image built from the same container image (see [Building the OS image](#building-the-os-image))
- `make`, `go`, `cargo`, `jq`, `yq`, `python3`, and `base64` on your workstation
- `just` and `podman` on the workstation that builds the OS image
- Azure CLI (`az`) logged in to the subscription that hosts the cluster

### Required information

| Parameter | Example | Description |
|-----------|---------|-------------|
| Registry | `quay.io/myuser` | Container registry for operator images |
| Tag | `v0.2.3` | Operator version (semantic version) |
| Approved image | `quay.io/myuser/rhcos-confidential@sha256:abc...` | Custom RHCOS container image **by digest** |
| VHD resource ID | `/resourceGroups/.../images/.../versions/0.1.0` | Azure Compute Gallery image version |
| Source machineset | `mycluster-worker-westeurope1-abcde` | An existing worker machineset to use as a template |
| Machineset name | `conf-workers` | Name for the confidential machineset you create |
| Namespace | `trusted-execution-clusters` | Namespace for the operator |

> The approved image must use a `@sha256:` digest, not a tag. Obtain it with:
> `skopeo inspect docker://<image>:<tag> --format '{{.Digest}}'`

### Building the OS image

The bootable container image and the VHD must originate from the same build. The container image is a custom RHCOS layer that adds `clevis-pin-trustee`, `trustee-attester`, a custom ignition binary, and the dracut modules that include them in the initramfs. The VHD is an Azure disk image produced from that container image.

Both artifacts are built from the **investigations** repository using the `coreos/justfile`:

```sh
cd coreos

# Show which config repo, branch and repos the build will use
just os=rhcos info

# cosa init + cosa build, in one target
just os=rhcos build

# Produce the Azure VHD from that build
just os=rhcos azure
```

`build` runs `cosa init` and `cosa build` in one pass, using the TEC overlay config. `azure` turns that build into a VHD, which lands in `coreos/cache/builds/`.

> **Run `just os=rhcos info` before every build.** It prints the config repository, the branch, and the package repositories the build will use. Those are what decide the contents of the image.

RHCOS builds need Red Hat internal package repositories and a registry credential:

```sh
RHCOS_REPO=<internal-yum-repo-url> REGISTRY_AUTH_FILE=<path-to-auth.json> \
    just os=rhcos build
```

The container image must be pushed to a registry by digest. The VHD must be uploaded to an Azure Compute Gallery in the same region as the cluster (or at minimum, the region where the confidential VMs will be provisioned). Azure cannot create a VM from a gallery image in a different region. `load-image-azure.sh` in **install-operator** does the upload.

#### Matching the RHCOS base to your OCP version

The custom image layers CoCl components onto an RHCOS base. **That base must be compatible with the OCP version on your cluster.** The kubelet and the ignition binary come from the base, and both must match what the cluster expects.

**For a first deployment, and for general use, the default base is the right choice.** Skip the rest of this subsection.

You need to pick the base deliberately in two situations:

- You target an OCP version other than the one the default base tracks.
- The built image fails in a way that points at the base rather than the CoCl layer. Typical signs: the node boots but never joins the cluster, the kubelet reports a version mismatch, or ignition rejects the config it is served.

Find the RHCOS base that belongs to a given OCP release:

```sh
oc adm release info --image-for=rhel-coreos \
    quay.io/openshift-release-dev/ocp-release:<version>-x86_64
# e.g. quay.io/openshift-release-dev/ocp-v4.0-art-dev@sha256:<digest>
```

Read what your cluster is actually running:

```sh
# The release the cluster is on
oc get clusterversion version -o jsonpath='{.status.desired.version}{"\n"}'

# The RHCOS version the existing nodes booted
oc get nodes -o jsonpath='{range .items[*]}{.status.nodeInfo.osImage}{"\n"}{end}' | sort -u
```

The base version is selected by the cosa overlay config, `rhel-coreos-tec-config`, which the justfile clones during `build`. Point the build at a different branch of it with `RHCOS_TEC_BRANCH`, and at the matching package repositories with `RHCOS_REPO`:

```sh
RHCOS_TEC_BRANCH=<branch> RHCOS_REPO=<internal-yum-repo-url> \
    REGISTRY_AUTH_FILE=<path-to-auth.json> just os=rhcos build
```

Confirm what you are about to build before you start it:

```sh
just os=rhcos info
cat cache/src/config/build-args.conf   # STREAM, VERSION and BUILDER_IMG for this build
```

> **Reference values must exist for the RHEL version you choose.** `compute-pcrs` looks up MOK variables under `mok-variables/{os_id}-{os_version_id}` in the [reference-values](https://github.com/trusted-execution-clusters/reference-values) repository. If your base is RHEL 9.6, that repository needs `mok-variables/rhel-9.6`. Without it, PCR computation fails and attestation cannot succeed. Check before you build, not after.

> **For the OCP-to-RHEL version table and the upgrade-testing matrix, see `approved-image-compatibility.md` in the investigations repository.** Build the image with the commands above.

If the two artifacts come from different builds, the PCR values computed from the container image will not match the measurements reported by the VHD at boot, and attestation will fail. If the `osImageURL` in the MachineConfig references a different image than the VHD, the MCO will rebase the node after first boot, replacing the custom initramfs and breaking the LUKS unlock on subsequent boots.

### Generating the operator manifests

Most `config/` content is **generated, not checked in**. `make manifests` produces it:

| Path | Status |
|------|--------|
| `config/crd/` | Generated |
| `config/deploy/` | Generated |
| `config/rbac/role.yaml` | Generated |
| `config/rbac/kustomization.yaml` | Generated |
| `config/rbac/*` (everything else) | Checked in |
| `config/openshift/scc.yaml` | Checked in |

Generate them before you start, from the **operator** repository root:

```sh
make REGISTRY=<registry> TAG=<tag> NAMESPACE=<namespace> APPROVED_IMAGE=<approved-image> manifests
```

This writes the CRD definitions, the RBAC manifests, the operator Deployment, the TrustedExecutionCluster CR, and the ApprovedImage CR.

> **This is a prerequisite, not an optional step.** Sections 5, 6, 7 and 11 read files that only exist after `make manifests` runs. On a fresh checkout those paths are absent, and `oc apply` fails with a file-not-found error.

> **The `manifests` target already builds `trusted-cluster-gen`.** You do not need to run `make trusted-cluster-gen` first.

> **Do not apply the generated `config/deploy/trusted_execution_cluster_cr.yaml`.** It carries no LoadBalancer address. Section 11 creates the CR with the real address instead. The field is immutable, so applying the generated file first forces you to delete and recreate the CR.

## 1. Configure MCO boot image management

Confidential nodes boot a custom RHCOS image. That collides with two independent Machine Config Operator features, and both must be settled **before** anything else.

### Cluster version

Two different version floors apply here, and confusing them wastes time:

| Capability | Floor on Azure |
|------------|----------------|
| This operator | **OCP 4.21** |
| `managedBootImages` and `bootImageSkewEnforcement` | **after OCP 4.22** |

So on a 4.21 cluster the operator works, but neither MCO feature is enforced on Azure yet. This whole section is then a no-op. Do not spend time debugging a patch that the cluster was never going to act on.

Check the version first:

```sh
oc get clusterversion version -o jsonpath='{.status.desired.version}{"\n"}'
```

Then check whether each feature is actually in effect, rather than assuming it from the version:

```sh
MACHINE_CONFIGURATION=machineconfigurations.operator.openshift.io

# Does this cluster's API even have the skew field?
oc get crd ${MACHINE_CONFIGURATION} -o json | jq '[.spec.versions[]
  | select(.name=="v1")
  | .schema.openAPIV3Schema.properties.spec.properties
  | has("bootImageSkewEnforcement")] | any'

# What the MCO reports back. Empty means nothing is being enforced.
oc get ${MACHINE_CONFIGURATION} cluster -o jsonpath='{.status.bootImageSkewEnforcementStatus.mode}{"\n"}'
oc get ${MACHINE_CONFIGURATION} cluster -o jsonpath='{.status.managedBootImagesStatus}{"\n"}'
```

> **Status, not spec, tells you what is enforced.** A value in `spec` that the MCO never acknowledged in `status` is doing nothing. On a cluster where the feature is not active you can set `spec` and see no effect at all.

> **Apply this section anyway on 4.21.** The settings are harmless where the features are inert, and they are already correct when the cluster is later upgraded past 4.22. Just do not expect the status fields to reflect them yet.

### Record the previous state

Both settings are cluster-wide and outlive every namespaced resource. Deleting the operator namespace does not undo them. Record what was there before you patch, so cleanup can put it back exactly:

```sh
SAVED=$(oc get ${MACHINE_CONFIGURATION} cluster -o json | jq -c '{
  machinesetsEntry: ([(.spec.managedBootImages.machineManagers // [])[]
    | select(.resource=="machinesets" and .apiGroup=="machine.openshift.io")][0] // null),
  bootImageSkewEnforcement: (.spec.bootImageSkewEnforcement // null)
}')
echo "${SAVED}"

oc annotate ${MACHINE_CONFIGURATION} cluster \
    trusted-execution-clusters.io/pre-install-boot-image-config="${SAVED}"
```

`cleanup-azure-test.sh` reads this annotation to restore the settings. Run the `oc annotate` command above, or cleanup removes the settings instead of restoring them.

> **The command has no `--overwrite` on purpose.** `oc annotate` fails when a record already exists, which protects the first capture. `install-azure-test.sh` applies the same write-once rule in `save_pre_install_boot_image_config`.

> **Record it once, before the first patch.** Reading the cluster after you patch captures your own changes. A later cleanup would then faithfully restore the settings it is meant to remove.

> An explicit `null` means the field was absent. That is different from having no record at all.

### managedBootImages

The boot image controller rewrites the boot image reference of the MachineSets it manages. Left alone, it replaces your custom VHD with the stock RHCOS image. Machines scaled up later then boot an image that cannot be attested.

The confidential machineset opts out with a label. The MCO is told to manage every machineset that does **not** carry it:

```sh
BOOT_IMAGE_EXCLUDE_LABEL=trusted-execution-clusters.io/custom-boot-image
MACHINE_CONFIGURATION=machineconfigurations.operator.openshift.io
```

Inspect the current state before you patch:

```sh
oc get ${MACHINE_CONFIGURATION} cluster -o json | jq '.spec.managedBootImages.machineManagers // []'
```

What you do next depends on what is already there:

| Existing `machinesets` entry | Action |
|------------------------------|--------|
| None | Create one, with your exclusion as the only expression |
| `mode: None` | Nothing is managed, so your machineset is already safe. **Change nothing.** |
| `mode: Partial` | **Append** your expression to the existing `matchExpressions` |
| `mode: All` | Convert to `Partial` with your expression. `All` leaves no way to exclude anything |

> **Append, do not replace.** `machineResourceSelector` is a standard LabelSelector, and its `matchExpressions` are ANDed. Appending gives the union of both exclusions, so somebody else's exclusion keeps working alongside yours. Replacing the entry silently removes their protection, and the boot image controller starts rewriting their boot images.

> **Preserve entries for other resources.** A merge patch replaces the whole `machineManagers` list. Any entry for `controlplanemachinesets` must be sent back with your patch, or you delete it.

For a cluster with no existing entry:

```sh
oc patch ${MACHINE_CONFIGURATION} cluster --type=merge -p "$(cat <<EOF
{"spec":{"managedBootImages":{"machineManagers":[{
  "resource":"machinesets",
  "apiGroup":"machine.openshift.io",
  "selection":{"mode":"Partial","partial":{"machineResourceSelector":{
    "matchExpressions":[{"key":"${BOOT_IMAGE_EXCLUDE_LABEL}","operator":"DoesNotExist"}]
  }}}
}]}}}
EOF
)"
```

> On platforms the boot image controller does not support, the `managed-bootimages-platform-check` ValidatingAdmissionPolicy rejects this patch. Nothing updates boot images there, so the rejection is harmless.

### bootImageSkewEnforcement

Skew enforcement compares the RHCOS version a node booted from against the cluster version. It sets `Upgradeable=False` when the skew is too large, which blocks minor version upgrades. The custom image carries a version the MCO cannot reason about.

This is a cluster-wide switch with no per-pool granularity, so enforcement must be turned off entirely:

```sh
oc patch ${MACHINE_CONFIGURATION} cluster --type=merge \
    -p '{"spec":{"bootImageSkewEnforcement":{"mode":"None"}}}'
```

Confirm the MCO accepted it. It mirrors the config into status:

```sh
oc get ${MACHINE_CONFIGURATION} cluster -o jsonpath='{.status.bootImageSkewEnforcementStatus.mode}'
```

> **The `MCCBootImageSkewEnforcementNone` alert will fire, and that is expected.** It stays firing for as long as enforcement is off. Do not silence it permanently - it is the only signal that the cluster is in this state.

> **Older clusters have no `bootImageSkewEnforcement` field.** They prune it without an error, so the patch appears to succeed and does nothing. Nothing enforces skew on those clusters either, so there is nothing to disable. Check first:
> `oc get crd ${MACHINE_CONFIGURATION} -o json | jq '[.spec.versions[] | select(.name=="v1") | .schema.openAPIV3Schema.properties.spec.properties | has("bootImageSkewEnforcement")] | any'`

## 2. Install cert-manager

All operator services use TLS. cert-manager issues and manages the certificates.

```sh
CRT_MGR_VERSION=$(go list -m -f '{{.Version}}' github.com/cert-manager/cert-manager)

# Who is there first. The apply below is idempotent, so afterwards nothing
# tells an existing cert-manager apart from one you installed.
oc get namespace cert-manager &>/dev/null && CM_PREEXISTING=true || CM_PREEXISTING=false

oc apply -f "https://github.com/cert-manager/cert-manager/releases/download/${CRT_MGR_VERSION}/cert-manager.yaml"

if [ "${CM_PREEXISTING}" = false ]; then
  oc label namespace cert-manager --overwrite \
      trusted-execution-clusters.io/install-namespace=${NAMESPACE}
fi

oc wait --for=condition=Available deployment/cert-manager -n cert-manager --timeout=120s
oc wait --for=condition=Available deployment/cert-manager-webhook -n cert-manager --timeout=120s
oc wait --for=condition=Available deployment/cert-manager-cainjector -n cert-manager --timeout=120s
```

`Available` on the three deployments is not enough. The webhook validates every Issuer and Certificate, and its own TLS certificate is injected separately. Poll until it actually answers:

```sh
until oc apply --dry-run=server -n cert-manager -f - <<'PROBE' 2>/dev/null
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: probe
spec:
  selfSigned: {}
PROBE
do sleep 3; done
```

> **Wait for the webhook.** If you create certificates as soon as the deployments report Available, the webhook's own TLS certificate may not be injected yet. Requests then fail with `certificate signed by unknown authority`. The probe above is a server-side dry run, so it creates nothing - it only proves the webhook is answering.

> **Label the namespace only when you installed cert-manager.** It serves the whole cluster, and other workloads may hold certificates from it. `cleanup-azure-test.sh` removes cert-manager only when this label names your install.

## 3. Create the MachineConfig and MachineConfigPool

The Machine Config Operator (MCO) must know which OS image confidential workers should run. Without a MachineConfig that sets `osImageURL`, the MCO rebases confidential nodes to the stock RHCOS image after they join the cluster, destroying the custom initramfs and its attestation tooling.

Choose a name for the machineset (e.g., `conf-workers`). The MachineConfig, MachineConfigPool, and node role label all derive from this name.

```sh
MACHINESET_NAME=conf-workers

oc apply -f - <<EOF
apiVersion: machineconfiguration.openshift.io/v1
kind: MachineConfig
metadata:
  name: 99-${MACHINESET_NAME}
  labels:
    machineconfiguration.openshift.io/role: ${MACHINESET_NAME}
    machine.openshift.io/cluster-api-machineset: ${MACHINESET_NAME}
    trusted-execution-clusters.io/install-namespace: ${NAMESPACE}
spec:
  osImageURL: <approved-image>
---
apiVersion: machineconfiguration.openshift.io/v1
kind: MachineConfigPool
metadata:
  name: ${MACHINESET_NAME}
  labels:
    trusted-execution-clusters.io/install-namespace: ${NAMESPACE}
spec:
  machineConfigSelector:
    matchExpressions:
      - key: machineconfiguration.openshift.io/role
        operator: In
        values:
          - worker
          - ${MACHINESET_NAME}
  nodeSelector:
    matchLabels:
      node-role.kubernetes.io/${MACHINESET_NAME}: ""
EOF
```

The MachineConfigPool selects both `worker` and the machineset-specific role. This ensures confidential workers receive the standard worker configuration plus the custom OS image.

Wait for the MCO to render the configuration. Two waits are needed, in this order:

```sh
# 1. Wait for the MachineConfig to appear in the pool's rendered sources
until oc get mcp ${MACHINESET_NAME} \
    -o jsonpath='{.status.configuration.source[*].name}' | grep -q "99-${MACHINESET_NAME}"; do
  sleep 5
done

# 2. Only then wait for the pool to report Updated
until oc get mcp ${MACHINESET_NAME} \
    -o jsonpath='{.status.conditions[?(@.type=="Updated")].status}' | grep -q True; do
  sleep 5
done
```

> **Do not wait on `Updated=True` alone.** A pool with no nodes is trivially up to date, so `oc wait mcp/... --for=condition=Updated=True` returns immediately - before the MCO has picked up your new MachineConfig. The managed user data secret you extend in section 12 would then carry no custom `osImageURL`, and every node that boots from it gets rebased to stock RHCOS. Always wait for the MachineConfig to appear in `.status.configuration.source` first.

> **The MCO creates a managed user data secret** named `${MACHINESET_NAME}-user-data-managed` in `openshift-machine-api`. This secret contains the ignition config with the rendered MachineConfig, including the custom `osImageURL`. You will extend this secret in section 12 rather than the generic `worker-user-data`.

> **Never use `worker`, `master` or `control-plane` as `MACHINESET_NAME`.** The name becomes the role of MachineConfig `99-${MACHINESET_NAME}`, and every OpenShift node already carries one of those roles. The real pool would select this MachineConfig, and every node in it would rebase to the custom image. `install-azure-test.sh` refuses these three names.

> **Both objects carry `trusted-execution-clusters.io/install-namespace`.** `cleanup-azure-test.sh` deletes them by a name you pass on the command line, and it refuses to delete either one without this label. See [Cleanup](#cleanup).

## 4. Create the namespace and SecurityContextConstraints

```sh
NAMESPACE=trusted-execution-clusters
oc create namespace ${NAMESPACE}
oc label namespace ${NAMESPACE} --overwrite \
    trusted-execution-clusters.io/install-namespace=${NAMESPACE}

SCC=$(sed "s/<NAMESPACE>/${NAMESPACE}/g" config/openshift/scc.yaml | oc apply -f - -o name)
oc label "${SCC}" --overwrite \
    trusted-execution-clusters.io/install-namespace=${NAMESPACE}
```

The SCC is named `${NAMESPACE}-trusted-cluster-scc`, and it is cluster-scoped.

> **Label the namespace.** `cleanup-azure-test.sh` deletes the namespace by the name you give it on the command line. The label is the only thing that tells it apart from an unrelated namespace of the same name, and cleanup refuses to delete one without it.

> **Label the SCC in this step, not later.** It is cluster-scoped, so cleanup finds it by the label alone. An install that stops between the apply and the label leaves an SCC that no cleanup can find.

## 5. Apply CRDs

`config/crd/` holds two groups of CRDs, and they are not treated the same. Apply them separately rather than applying the whole directory:

| File | Owner |
|------|-------|
| `trusted-execution-clusters.io_trustedexecutionclusters.yaml` | This operator |
| `trusted-execution-clusters.io_machines.yaml` | This operator |
| `trusted-execution-clusters.io_approvedimages.yaml` | This operator |
| `trusted-execution-clusters.io_attestationkeys.yaml` | This operator |
| `cert-manager.io_issuers.yaml` | cert-manager |
| `cert-manager.io_certificates.yaml` | cert-manager |

Apply the operator's own CRDs. Label only the ones this install creates, so check first which are absent:

```sh
for crd in trustedexecutionclusters machines approvedimages attestationkeys; do
  NAME=${crd}.trusted-execution-clusters.io
  oc get crd ${NAME} &>/dev/null && MINE=false || MINE=true

  oc apply --server-side --force-conflicts \
      -f config/crd/trusted-execution-clusters.io_${crd}.yaml

  if [ "${MINE}" = true ]; then
    oc label crd ${NAME} --overwrite \
        trusted-execution-clusters.io/install-namespace=${NAMESPACE}
  fi
done
```

> **Check before the apply, and label only what was absent.** Deleting a CRD deletes every custom resource of that kind on the whole cluster. Cleanup deletes a labelled CRD, so a CRD that another install or an OLM deployment already owns must stay unlabelled, even though the apply above updates it.

Then apply the cert-manager CRDs, with no label:

```sh
for crd in issuers certificates; do
  oc apply --server-side --force-conflicts -f config/crd/cert-manager.io_${crd}.yaml
done
```

> **Why label cluster-scoped objects.** CRDs, ClusterRoles, ClusterRoleBindings and SCCs have no namespace of their own. Without a marker, cleanup has to guess their names, and the names are not all derived from your namespace - see section 6. The label records which install created them.

> **Never label the cert-manager CRDs.** They belong to cert-manager, which other workloads may also use. A cleanup that deletes by this label must not reach them.

## 6. Apply RBAC

The operator's RBAC manifests require namespace substitution. Copy the RBAC directory, replace the `system` namespace placeholder, and apply with kustomize:

```sh
RBAC_TMP=$(mktemp -d)
cp -r config/rbac/* "${RBAC_TMP}/"

sed -i "s/namespace: system/namespace: ${NAMESPACE}/g" "${RBAC_TMP}/service_account.yaml"
sed -i "s/namespace: system/namespace: ${NAMESPACE}/g" "${RBAC_TMP}/leader_election_role.yaml"
sed -i "s/namespace: system/namespace: ${NAMESPACE}/g" "${RBAC_TMP}/leader_election_role_binding.yaml"
sed -i "s/name: trusted-cluster-operator-role/name: ${NAMESPACE}-trusted-cluster-operator-role/g" "${RBAC_TMP}/role.yaml"
sed -i "s/name: manager-rolebinding/name: ${NAMESPACE}-manager-rolebinding/g; \
        s/name: trusted-cluster-operator-role/name: ${NAMESPACE}-trusted-cluster-operator-role/g; \
        s/namespace: system/namespace: ${NAMESPACE}/g" "${RBAC_TMP}/role_binding.yaml"

cp config/rbac/kustomization.yaml.in "${RBAC_TMP}/kustomization.yaml"
sed -i "s/namespace: NAMESPACE/namespace: ${NAMESPACE}/g" "${RBAC_TMP}/kustomization.yaml"

APPLIED=$(oc apply --server-side --force-conflicts -k "${RBAC_TMP}" -o name)
echo "${APPLIED}"
rm -rf "${RBAC_TMP}"
```

Label everything this created, so cleanup can find it:

```sh
echo "${APPLIED}" | while read -r res; do
  oc label "${res}" -n ${NAMESPACE} --overwrite \
      trusted-execution-clusters.io/install-namespace=${NAMESPACE}
done
```

> **Take the list from `oc apply -o name`, not from a list of names you wrote down.** Then the label follows whatever the cluster actually accepted.

This step creates more cluster-scoped objects than the names above suggest, and most of them are **not** namespace-prefixed:

| Object | Name |
|--------|------|
| ClusterRole | `${NAMESPACE}-trusted-cluster-operator-role` |
| ClusterRoleBinding | `trusted-execution-clusters-manager-rolebinding` |
| ClusterRoleBinding | `trusted-execution-clusters-metrics-auth-rolebinding` |
| ClusterRole | `metrics-auth-role`, `metrics-reader` |
| ClusterRole | `trustedexecutioncluster-{admin,editor,viewer}-role` |
| ClusterRole | `machine-{admin,viewer}-role` |
| ClusterRole | `approvedimage-{admin,viewer}-role` |

> **Two ClusterRoleBinding names ignore your namespace.** `config/rbac/kustomization.yaml.in` patches them to the literal `trusted-execution-clusters-*`, whatever you pass as `NAMESPACE`. With the default namespace the two strings coincide, which hides this. With any other namespace they do not.

> **A second install in another namespace shares most of this.** The generically named ClusterRoles are reused, and the two ClusterRoleBindings are overwritten to point at whichever install ran last. Installing twice into one cluster is not currently safe. Keep that in mind before cleanup, too - see [Cleanup](#cleanup).

> **The SCC is not part of this kustomization.** Section 4 applies and labels it, because the operator needs it before it starts.

## 7. Deploy the operator

```sh
oc apply -f config/deploy/operator.yaml
oc wait --for=condition=Available deployment/trusted-cluster-operator \
    -n ${NAMESPACE} --timeout=300s
```

## 8. Set up TLS certificates

Create a self-signed CA chain using cert-manager. All three operator services (Trustee/KBS, register-server, attestation-key-register) receive individual certificates.

```sh
oc apply -n ${NAMESPACE} -f - <<EOF
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: root-issuer
spec:
  selfSigned: {}
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: root-cert
spec:
  secretName: root-secret
  isCA: true
  commonName: selfsigned-ca
  issuerRef:
    name: root-issuer
---
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: issuer
spec:
  ca:
    secretName: root-secret
EOF

# Wait for the root CA secret before creating any service certificate
until oc get secret root-secret -n ${NAMESPACE} &>/dev/null; do sleep 2; done
```

Each service has its own certificate name, secret name, and DNS name. These three must stay consistent through sections 10 and 11:

| Service | Certificate | Secret |
|---------|-------------|--------|
| `register-server` | `reg-srv-cert` | `reg-srv-secret` |
| `kbs-service` | `trustee-cert` | `trustee-secret` |
| `attestation-key-register` | `att-reg-cert` | `att-reg-secret` |

Create placeholder certificates now. Section 10 reissues them with the real LoadBalancer addresses:

```sh
for pair in "reg-srv-cert:reg-srv-secret:register-server" \
            "trustee-cert:trustee-secret:kbs-service" \
            "att-reg-cert:att-reg-secret:attestation-key-register"; do
  IFS=: read -r cert_name secret_name svc_name <<< "${pair}"
  oc apply -n ${NAMESPACE} -f - <<EOF
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: ${cert_name}
spec:
  secretName: ${secret_name}
  dnsNames:
    - ${svc_name}.${NAMESPACE}.svc
  issuerRef:
    name: issuer
EOF
done

for secret in reg-srv-secret trustee-secret att-reg-secret; do
  until oc get secret ${secret} -n ${NAMESPACE} &>/dev/null; do sleep 2; done
done
```

> **The secret names are not free-form.** The TrustedExecutionCluster CR in section 11 references `trustee-secret`, `reg-srv-secret` and `att-reg-secret` by name, and those fields are immutable. Change a secret name here and you must change it there, before you create the CR.

## 9. Create the services as LoadBalancer

The operator's services must be reachable from booting nodes that are not yet part of the cluster network. On Azure, LoadBalancer services provide direct IP access.

> **Do not use OpenShift Routes for these services.** Passthrough routes require DNS resolution of the route hostname. During early boot (when the LUKS root volume is being unlocked), DNS may not be available yet. LoadBalancer services provide direct IP access that works before DNS is configured.

**Create the services yourself, before the CR exists.** This is the opposite of what it looks like you should do:

```sh
for pair in "kbs-service:8080:kbs" \
            "register-server:8000:register-server" \
            "attestation-key-register:8001:attestation-key-register"; do
  IFS=: read -r svc_name svc_port app_label <<< "${pair}"
  oc apply -n ${NAMESPACE} -f - <<EOF
apiVersion: v1
kind: Service
metadata:
  name: ${svc_name}
spec:
  type: LoadBalancer
  selector:
    app: ${app_label}
  ports:
    - port: ${svc_port}
      targetPort: ${svc_port}
EOF
done
```

> **Why not patch the operator's services instead?** They do not exist yet. The operator creates them only after you create the TrustedExecutionCluster CR - and the CR needs the LoadBalancer address, which needs the services. Creating the services first breaks the cycle.

> **The operator will not fight you for them.** It creates its services with "create if absent" semantics, so it logs that the service already exists and leaves your LoadBalancer definition alone. The selectors and ports above must match what the operator expects, or its pods never receive traffic.

> **These services are not owned by the CR.** The operator's own services carry an owner reference and are cascade-deleted with it. Services you create by hand are not. They are removed when the namespace is deleted.

> **These three addresses are public.** Azure gives a LoadBalancer service a public IP by default. Any client on the internet can then reach the registration endpoint and the KBS. This guide adds no access control in front of them.
>
> Restrict the source addresses when you know the subnets your nodes boot from:
>
> ```sh
> oc patch svc register-server -n ${NAMESPACE} --type=merge \
>     -p '{"spec":{"loadBalancerSourceRanges":["10.0.0.0/16"]}}'
> ```
>
> Use the same patch on `kbs-service` and `attestation-key-register`. Keep the range wide enough for every node subnet. A node that cannot reach the register-server never completes first boot.
>
> Treat this deployment as a test setup. Do not expose a production cluster this way.

Wait for each service to receive an external address. Azure usually assigns an IP; some configurations assign a hostname. Handle both:

```sh
for svc in kbs-service register-server attestation-key-register; do
  until oc get svc ${svc} -n ${NAMESPACE} \
      -o jsonpath='{.status.loadBalancer.ingress[0].ip}{.status.loadBalancer.ingress[0].hostname}' \
      | grep -q .; do
    sleep 5
  done
  oc get svc ${svc} -n ${NAMESPACE} \
      -o jsonpath="${svc} -> {.status.loadBalancer.ingress[0].ip}{.status.loadBalancer.ingress[0].hostname}{'\n'}"
done
```

Record the three addresses. Sections 10, 11 and 12 all need them.

## 10. Issue certificates for the LoadBalancer addresses

Reissue each certificate for the address a node will actually connect to. Use `ipAddresses` when the LoadBalancer gave an IP, and `dnsNames` when it gave a hostname:

```sh
KBS_ADDR=<kbs-service LoadBalancer address>

oc apply -n ${NAMESPACE} -f - <<EOF
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: trustee-cert
spec:
  secretName: trustee-secret
  ipAddresses: ["${KBS_ADDR}"]
  issuerRef:
    name: issuer
EOF
```

Repeat for `reg-srv-cert` / `register-server` and `att-reg-cert` / `attestation-key-register`.

Then wait until each Secret actually carries its address. cert-manager records the names it issued for in annotations on the Secret:

```sh
for pair in "trustee-secret:${KBS_ADDR}" \
            "reg-srv-secret:${REG_SRV_ADDR}" \
            "att-reg-secret:${ATT_REG_ADDR}"; do
  IFS=: read -r secret addr <<< "${pair}"
  until oc get secret ${secret} -n ${NAMESPACE} -o jsonpath='
      {.metadata.annotations.cert-manager\.io/ip-sans}
      {.metadata.annotations.cert-manager\.io/alt-names}' \
      | tr ', ' '\n' | grep -qxF "${addr}"; do
    sleep 5
  done
  echo "${secret} covers ${addr}"
done
```

> **Waiting for the Secret to exist proves nothing here.** Section 8 already created these three Secrets with the service DNS names. They exist from that moment, so a wait on existence returns at once, and you would move on with certificates that omit the LoadBalancer address. Every client then rejects the TLS handshake.

> **Replace the certificate, do not patch it.** Reapplying the whole Certificate with only the address field present removes the placeholder `dnsNames` from section 8. A merge patch leaves them in place unless you explicitly clear them.

> **No deployment restart is needed here.** The operator-managed deployments do not exist yet - they are created by the CR in section 11, and they pick up the current secrets at that point. A restart only becomes necessary if you reissue a certificate *after* the deployments are running.

## 11. Create the TrustedExecutionCluster CR

Now that the KBS address is known, create the CR:

```sh
oc apply -n ${NAMESPACE} -f - <<EOF
apiVersion: trusted-execution-clusters.io/v1alpha1
kind: TrustedExecutionCluster
metadata:
  name: trusted-execution-cluster
  namespace: ${NAMESPACE}
spec:
  publicTrusteeAddr: ${KBS_ADDR}:8080
  registerServerPort: 8000
  trusteeKbsPort: 8080
  trusteeSecret: trustee-secret
  registerServerSecret: reg-srv-secret
  attestationKeyRegisterSecret: att-reg-secret
EOF
```

Apply the ApprovedImage, then wait for the operator to converge:

```sh
oc apply -f config/deploy/approved_image_cr_*.yaml

# The operator creates these three deployments in response to the CR
for depl in trustee-deployment register-server attestation-key-register; do
  until oc get deployment ${depl} -n ${NAMESPACE} &>/dev/null; do sleep 2; done
  oc wait --for=condition=Available deployment/${depl} -n ${NAMESPACE} --timeout=300s
done

APPROVED_NAME=$(oc get approvedimages -n ${NAMESPACE} -o jsonpath='{.items[0].metadata.name}')
oc wait --for=condition=Committed approvedimage/${APPROVED_NAME} -n ${NAMESPACE} --timeout=300s
oc wait --for=condition=Installed trustedexecutioncluster/trusted-execution-cluster \
    -n ${NAMESPACE} --timeout=300s
```

### Azure-specific: do not set publicAttestationKeyRegisterAddr

On Azure, the vTPM does not support the Attestation Key registration flow. The `publicAttestationKeyRegisterAddr` field must **not** be set on the TrustedExecutionCluster CR. This field is for KubeVirt environments only.

> Setting `publicAttestationKeyRegisterAddr` on Azure causes the `trustee-attester` binary to attempt AK creation via `tpm2_createak` as a subprocess. This fails on Azure's vTPM, and the node cannot complete attestation.

The `attestation-key-register` service and its certificate are still created. They stay unused on Azure.

### Immutable fields

**Every field in the CR spec is immutable.** The CRD enforces this with `self == oldSelf` validation rules:

- `publicTrusteeAddr`
- `publicAttestationKeyRegisterAddr`
- `trusteeSecret`
- `registerServerSecret`
- `attestationKeyRegisterSecret`
- `registerServerPort`
- `trusteeKbsPort`
- `attestationKeyRegisterPort`

The CRD also enforces that a field set at creation can never be removed, and that a field absent at creation can never be added.

> **Get the LoadBalancer addresses before you create this CR.** There is no way to correct `publicTrusteeAddr` afterwards. Fixing it means deleting the TrustedExecutionCluster, which cascade-deletes every resource the operator manages.

## 12. Create the ignition secret

The ignition secret tells booting nodes where to find the register-server and how to verify its TLS certificate. Use the MCO-managed user data secret as the base - it contains the rendered MachineConfig with the correct `osImageURL`.

```sh
MANAGED_SECRET=${MACHINESET_NAME}-user-data-managed
IGNITION_SECRET=${MANAGED_SECRET}-cocl
REG_SERVER_ADDR=<register-server LoadBalancer address>

# The MCO creates the managed secret asynchronously after section 3
until oc get secret ${MANAGED_SECRET} -n openshift-machine-api &>/dev/null; do sleep 5; done
```

Extract the root CA certificate and percent-encode it:

```sh
ROOT_CA_PEM=$(oc get secret root-secret -n ${NAMESPACE} -o jsonpath='{.data.ca\.crt}' | base64 -d)
ROOT_CA_ENCODED=$(python3 -c "
import sys
data = sys.stdin.buffer.read()
print(''.join(chr(b) if chr(b).isascii() and chr(b).isalnum() else f'%{b:02X}' for b in data), end='')
" <<< "${ROOT_CA_PEM}")
```

Extend the managed secret with the register-server merge URL and CA:

```sh
oc get secret ${MANAGED_SECRET} -n openshift-machine-api -o jsonpath='{.data.userData}' \
  | base64 -d \
  | jq --arg url "https://${REG_SERVER_ADDR}:8000/ignition-clevis-pin-trustee" \
       --arg ca "data:,${ROOT_CA_ENCODED}" \
    '
      .ignition.version = "3.6.0" |
      .ignition.config.merge += [{"source": $url}] |
      .ignition.security.tls.certificateAuthorities += [{"source": $ca}]
    ' > /tmp/ignition.json

oc create secret generic ${IGNITION_SECRET} -n openshift-machine-api \
    --from-file=userData=/tmp/ignition.json --dry-run=client -o yaml \
  | oc apply -f -
rm /tmp/ignition.json
```

> **Apply, do not create.** A plain `oc create` fails the second time you run this step. Do not delete the Secret first either: the machineset references it by name, and a machine that boots while it is missing never joins.

> **Use the MCO-managed secret, not `worker-user-data`.** The generic `worker-user-data` secret does not contain the custom `osImageURL`. Nodes that boot from it will join the cluster, then the MCO will rebase them to stock RHCOS - destroying the custom initramfs and breaking LUKS unlock on the next reboot.

> **Append the merge URL and CA, do not replace.** The base ignition config already contains merge entries for the Machine Config Server and CA entries for the cluster root CA. Replacing them (with `=` instead of `+=`) breaks the MCS connection and the node cannot complete first boot.

> **Set the ignition version to 3.6.0.** The register-server returns an ignition 3.6 config. The base config may use an older version. Setting the version explicitly ensures compatibility.

> **Percent-encode the CA certificate.** Use the `data:,<percent-encoded>` format for the CA data URI. Other formats (`data:;base64,...`, `data:text/plain;charset=utf-8;base64,...`) may not be recognized by all ignition versions.

## 13. Create the confidential machineset

Create a machineset based on an existing worker machineset, modified for confidential VMs:

```sh
SOURCE_MACHINESET=<existing-worker-machineset>
REPLICAS=1

oc get machineset ${SOURCE_MACHINESET} -n openshift-machine-api -o json | \
  jq --arg name "${MACHINESET_NAME}" \
     --arg image "<vhd-resource-id>" \
     --arg user_data "${IGNITION_SECRET}" \
     --arg exclude_label "${BOOT_IMAGE_EXCLUDE_LABEL}" \
     --argjson replicas "${REPLICAS}" \
  '
  del(.metadata.uid, .metadata.resourceVersion, .metadata.creationTimestamp,
      .metadata.generation, .metadata.managedFields, .status) |
  .metadata.name = $name |
  .metadata.namespace = "openshift-machine-api" |
  .metadata.labels["machine.openshift.io/cluster-api-machineset"] = $name |
  .metadata.labels[$exclude_label] = "true" |
  .spec.replicas = $replicas |
  .spec.selector.matchLabels["machine.openshift.io/cluster-api-machineset"] = $name |
  .spec.template.metadata.labels["machine.openshift.io/cluster-api-machineset"] = $name |
  .spec.template.spec.metadata.labels["node-role.kubernetes.io/" + $name] = "" |
  .spec.template.spec.providerSpec.value.acceleratedNetworking = false |
  .spec.template.spec.providerSpec.value.image = {"resourceID": $image} |
  .spec.template.spec.providerSpec.value.vmSize = "Standard_DC4ads_v5" |
  .spec.template.spec.providerSpec.value.userDataSecret.name = $user_data |
  .spec.template.spec.providerSpec.value.osDisk.managedDisk.securityProfile.securityEncryptionType = "VMGuestStateOnly" |
  .spec.template.spec.providerSpec.value.securityProfile = {
    "settings": {
      "confidentialVM": {
        "uefiSettings": {
          "secureBoot": "Enabled",
          "virtualizedTrustedPlatformModule": "Enabled"
        }
      },
      "securityType": "ConfidentialVM"
    }
  }
  ' | yq -P | tee /tmp/${MACHINESET_NAME}.yaml | oc apply -f -
```

Key machineset properties:

- **`vmSize`**: Use a DCas or DCads v5 series VM (e.g., `Standard_DC2as_v5`, `Standard_DC4ads_v5`). These are AMD SEV-SNP confidential VMs.
- **`acceleratedNetworking`**: Must be `false` - not supported on DC-series VMs.
- **`securityType`**: `ConfidentialVM` with Secure Boot and vTPM enabled.
- **`securityEncryptionType`**: `VMGuestStateOnly` - the OS disk is not encrypted by the platform; the operator handles root encryption via LUKS.
- **`userDataSecret`**: Points to the extended ignition secret from section 12.
- **Node role label**: `node-role.kubernetes.io/${MACHINESET_NAME}` - matches the MachineConfigPool's nodeSelector from section 3.
- **Exclusion label**: `trusted-execution-clusters.io/custom-boot-image: "true"` on the machineset itself.

> **The exclusion label is not optional.** It is what the selector in section 1 matches. Without it, the boot image controller treats this machineset as managed and replaces your VHD reference with the stock RHCOS image. The nodes then boot an image that cannot be attested.

> **Apply the label at creation, not afterwards.** A machineset that exists unlabelled, even briefly, is a machineset the boot image controller may rewrite.

> **Keep the rendered manifest.** The command above saves it to `/tmp` before applying. It is the exact record of what you deployed, and it is worth having when a node fails to boot. Do not write it into the repository working tree.

> **Check Azure capacity before scaling.** Azure confidential VM SKUs have limited availability per zone. A `ZonalAllocationFailed` error means the zone has the SKU but no physical hosts are available. Try a different availability zone or a smaller VM size. Check availability with:
> `az vm list-skus --location <location> --size Standard_DC --output table`

## Verification

### The operator side

Check this before you look at any node. A node cannot attest against a service that is not running.

```sh
# The operator itself, plus the three deployments it creates from the CR
for depl in trusted-cluster-operator trustee-deployment register-server attestation-key-register; do
  oc get deployment ${depl} -n ${NAMESPACE} \
      -o custom-columns=NAME:.metadata.name,READY:.status.readyReplicas --no-headers
done

# Both CRs reconciled
oc get trustedexecutioncluster trusted-execution-cluster -n ${NAMESPACE} \
    -o jsonpath='{range .status.conditions[*]}{.type}={.status}{"\n"}{end}'
oc get approvedimages -n ${NAMESPACE} \
    -o custom-columns=NAME:.metadata.name,COMMITTED:'.status.conditions[?(@.type=="Committed")].status'
```

`attestation-key-register` must be Available even though Azure never uses it. The operator creates it from the CR regardless.

All three services need an external address:

```sh
oc get svc -n ${NAMESPACE} kbs-service register-server attestation-key-register \
    -o custom-columns=NAME:.metadata.name,TYPE:.spec.type,\
EXTERNAL:'.status.loadBalancer.ingress[0].ip',HOSTNAME:'.status.loadBalancer.ingress[0].hostname'
```

> **A service stuck in `<pending>` will not fix itself.** Azure has not assigned an address, and every node that boots will fail to reach it. Resolve that before scaling the machineset.

### The node side

Monitor the machine provisioning:

```sh
oc get machines -n openshift-machine-api \
    -l machine.openshift.io/cluster-api-machineset=${MACHINESET_NAME} -w
```

The machine progresses through: `Provisioning` -> `Provisioned` -> `Running`.

Once Running, verify the node joined the cluster:

```sh
oc get nodes -l node-role.kubernetes.io/${MACHINESET_NAME}=
```

Confirm the node is on the custom OS image. If the MCO rebased it to stock RHCOS, the next reboot will fail to unlock the root volume.

> **Do not use `.status.nodeInfo.osImage` for this.** It reports `PRETTY_NAME` from `/etc/os-release`, which the custom layer does not change. A confidential node and a plain worker print the same string, so the check cannot tell them apart.

Resolve the node's applied MachineConfig instead, and read the image out of it:

```sh
NODE=<confidential-node>

# Has the node finished applying its config?
oc get node ${NODE} -o jsonpath='{.metadata.annotations.machineconfiguration\.openshift\.io/state}{"\n"}'

# Which config is applied, and what OS image does it specify?
CFG=$(oc get node ${NODE} \
    -o jsonpath='{.metadata.annotations.machineconfiguration\.openshift\.io/currentConfig}')
oc get machineconfig ${CFG} -o jsonpath='{.spec.osImageURL}{"\n"}'
```

Expect `state` to be `Done`, and the `osImageURL` to be your approved image by digest. Also check that `currentConfig` and `desiredConfig` match - differing values mean the MCO is still working, or stuck:

```sh
oc get node ${NODE} -o jsonpath='{.metadata.annotations.machineconfiguration\.openshift\.io/currentConfig}{"\n"}{.metadata.annotations.machineconfiguration\.openshift\.io/desiredConfig}{"\n"}'
```

For what the node actually booted, rather than what the MCO intends, ask rpm-ostree directly:

```sh
oc debug node/${NODE} -- chroot /host rpm-ostree status --json \
  | jq -r '.deployments[0]["container-image-reference"]'
```

### Attestation

Check the operator logs:

```sh
oc logs deployment/trustee-deployment -n ${NAMESPACE} --tail=20
```

A successful attestation shows:

```
POST /kbs/v0/attest HTTP/1.1" 200
GET /kbs/v0/resource/default/<uuid>/root HTTP/1.1" 200
```

If nothing appears, the node never reached Trustee. Check `register-server` first - it serves the ignition fragment that points the node at Trustee, so it is contacted earlier in the boot:

```sh
oc logs deployment/register-server -n ${NAMESPACE} --tail=20
```

## Troubleshooting

### Attestation succeeds and the node still does not come up

This is the case the Verification section above does **not** catch. Trustee shows both 200s, the key was released, and the node is sitting in an emergency shell on the serial console.

Read the logs in boot order, not in the order that seems natural. The register-server is contacted first, so its silence means the node never got as far as attesting:

```sh
oc logs deployment/register-server  -n ${NAMESPACE} --tail=30
oc logs deployment/trustee-deployment -n ${NAMESPACE} --tail=50
```

| What you see | Where the node stopped |
|---|---|
| Nothing in either | Never reached the network, or cannot route to the LoadBalancer |
| `Created Machine: machine-<uuid>`, Trustee silent | Fetched the ignition fragment; attestation never started |
| `POST /kbs/v0/attest` 401 or 403 | Attested and was **rejected** - PCR mismatch, or missing reference values |
| `attest` 200 but no `resource/.../root` | Attested, key not released |
| `attest` 200 **and** `resource/.../root` 200 | The key was released. **Everything above this line is fine - look at the node.** |

On that last row, stop investigating attestation entirely. Go to the console:

```sh
systemctl --failed --no-pager
lsblk -f
journalctl -b --no-pager | grep -iE 'ignition|luks|crypt|sysroot' | tail -50
```

`lsblk` showing the `root` device unlocked and mounted under `/sysroot` confirms the LUKS side worked.

### The container image and the VHD must come from the same build

Attestation passing does not prove they match. The policy checks the kernel and the MOK variables, so two builds that share a kernel both pass while differing everywhere in userspace - including in `prepare-root.conf`. When a node attests successfully but behaves unlike the image you inspected, compare the deployment on disk against the container image you built, rather than assuming they agree.

### A MachineConfigPool never settles

Covered in section 3. The usual cause is a leftover `NotReady` node that the new pool adopted; see [Deleting leftover Node objects](#deleting-leftover-node-objects).

## Cleanup

`scripts/cleanup-azure-test.sh` performs this procedure. The order below matters, and some of it reaches beyond your namespace. Read this section before you remove anything from a shared cluster.

### The ownership label decides what gets deleted

The script takes the namespace and the machineset name from the command line, so a wrong flag names somebody else's object. For everything it deletes by name - the namespace, the MachineConfig, the MachineConfigPool and cert-manager - it first reads `trusted-execution-clusters.io/install-namespace` and compares it with the namespace you passed.

It keeps the object and warns when the label is missing or names another install. `--force` deletes it anyway.

So a deployment made by hand must carry the labels this guide applies in sections 2, 3, 4, 5 and 6. Without them cleanup refuses almost everything, and tells you to pass `--force`.

The script exits non-zero when a command failed, or when anything it meant to remove is still there. `--keep-shared` excuses the CRDs, the shared ClusterRoles and the boot image settings. It never excuses the namespace.

### Check what you are about to remove

Cleanup is driven by two independent names: the namespace and the machineset. **They fail independently and silently.**

Get the machineset name wrong and every machine-side action matches nothing, while the namespace-side actions still delete the operator, Trustee, the register-server and the namespace. The result is a confidential machineset still running with nothing left to attest against. Its nodes cannot unlock on their next reboot, go `NotReady`, and keep their role label - which then breaks the *next* install, because a new MachineConfigPool adopts them the moment it is created.

Confirm both names resolve before deleting anything:

```sh
oc get machineset ${MACHINESET_NAME} -n openshift-machine-api
oc get machineconfigpool ${MACHINESET_NAME}
oc get nodes -l node-role.kubernetes.io/${MACHINESET_NAME}
oc get namespace ${NAMESPACE}
```

And check what is actually on the cluster, independently of what you typed:

```sh
oc get machinesets -A -l trusted-execution-clusters.io/custom-boot-image
oc get clusterrole,clusterrolebinding,scc,crd -l trusted-execution-clusters.io/install-namespace
```

If the second pair shows an install the first pair missed, stop. You have the wrong names.

### Recommended order

1. **Scale the machineset to zero, wait for the machines to terminate, then delete the machineset.**
2. **Delete any Node objects left behind** (see below).
3. **Delete the MachineConfig and MachineConfigPool.**
4. **Restore the boot image settings** (see below).
5. **Delete the extended ignition secret** from `openshift-machine-api`.
6. **Delete the TrustedExecutionCluster CR.** This cascade-deletes the resources the operator manages.
7. **Revert the LoadBalancer services to ClusterIP**, so Azure releases the load balancers and public IPs cleanly.
8. **Delete the operator's own CRs, then the namespace** (see below).
9. **Delete the cluster-scoped objects** (see below).
10. **Remove cert-manager**, if nothing else uses it.

> **Delete the machines before the MachineConfigPool.** Confidential nodes are cloned from a worker machineset, so they also carry the `worker` role. Removing the pool while they are alive hands them back to the `worker` pool, whose rendered config has the stock `osImageURL`. The MCO then drains and rebases nodes you are about to delete anyway.

### Deleting leftover Node objects

Waiting for the Machines to disappear is not enough. A node that fails to drain outlives its Machine, and the Node object keeps the role label:

```sh
oc get nodes -l node-role.kubernetes.io/${MACHINESET_NAME}
oc delete node <name>
```

Do this **while the operator is still running**. The operator puts a finalizer on the nodes it manages:

```
trusted-execution-clusters.io/node
```

It clears that finalizer itself during a normal delete. With the operator already gone, nothing clears it and the node sits in `Terminating` indefinitely - an orphan you cannot remove by ordinary means. If you reach that state, drop just that finalizer and leave any others alone:

```sh
REMAINING=$(oc get node <name> -o json \
  | jq -c '[(.metadata.finalizers // [])[] | select(. != "trusted-execution-clusters.io/node")]')
oc patch node <name> --type=merge -p "$(jq -nc --argjson f "$REMAINING" '{metadata:{finalizers:$f}}')"
```

A leftover node is also what keeps `machine-config` Degraded: its MachineConfigDaemon pod never becomes Ready, so the DaemonSet never finishes rolling out.

### Restoring the boot image settings

The two settings from section 1 are cluster-wide. Deleting the namespace does not touch them. Left behind, the `MCCBootImageSkewEnforcementNone` alert keeps firing and the cluster keeps a boot-image policy it did not have before.

Restore them from the state you recorded in section 1. Removing the fields outright is a weaker substitute: it assumes the cluster default matches whatever was there before, which is only true if nothing was configured.

When you rebuild `managedBootImages.machineManagers`, keep every entry for other resources. A merge patch replaces the whole list.

> **Check first whether another install still needs these settings.** Every confidential machineset carries the `trusted-execution-clusters.io/custom-boot-image` label, so one query answers it:
> ```sh
> oc get machinesets -A -l trusted-execution-clusters.io/custom-boot-image
> ```
> If anything comes back, leave both settings alone. Removing the exclusion lets the boot image controller rewrite that machineset's VHD reference to stock RHCOS. Restoring skew enforcement can block cluster upgrades while its custom-image nodes run. Run this check after the machineset is deleted, so your own does not match.

### Deleting the operator's CRs before the namespace

`Machine`, `ApprovedImage` and `AttestationKey` all carry finalizers that only the operator services. Deleting the namespace kills the operator, so a CR still holding a finalizer at that moment leaves the namespace stuck in `Terminating` with nothing able to release it.

Delete them first, while the operator is still running:

```sh
for kind in machines approvedimages attestationkeys; do
  oc delete ${kind}.trusted-execution-clusters.io -n ${NAMESPACE} --all --timeout=60s
done
oc delete namespace ${NAMESPACE}
```

If the namespace still hangs, something in it is holding a finalizer:

```sh
oc get namespace ${NAMESPACE} -o jsonpath='{.status.conditions}' | jq .
oc api-resources --verbs=list --namespaced -o name \
  | xargs -n1 oc get -n ${NAMESPACE} --ignore-not-found -o name 2>/dev/null
```

### Deleting the cluster-scoped objects

If you applied the ownership labels from sections 5 and 6, you can find everything without guessing names:

```sh
oc get clusterrole,clusterrolebinding,scc,crd \
    -l trusted-execution-clusters.io/install-namespace=${NAMESPACE} -o name
```

Review that list before deleting it. Not everything on it is exclusively yours:

| Object | Shared? |
|--------|---------|
| `${NAMESPACE}-trusted-cluster-operator-role`, `${NAMESPACE}-trusted-cluster-scc` | No - named after your namespace |
| `trusted-execution-clusters-*-rolebinding` | Yes - the name ignores your namespace |
| `metrics-auth-role`, `metrics-reader`, `*-admin-role`, `*-viewer-role` | Yes - no namespace in the name |
| The four operator CRDs | Yes - cluster-wide by definition |

> **Deleting a CRD deletes every custom resource of that kind, cluster-wide.** That includes resources in namespaces you did not install into.

> **On a cluster that hosts only your install, delete all of it.** That is the only way the cluster returns to its prior state.

> **On a shared cluster, delete only the objects named after your namespace.** Leave the rest for the other install, and remove them when the last install goes.

> **Never delete the cert-manager CRDs on the strength of this label.** Section 5 deliberately leaves them unlabelled for exactly this reason.

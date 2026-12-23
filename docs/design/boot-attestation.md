# Boot and attestation process

## Overview

On first boot, the node registers through the Trustee proxy and configures
encrypted root storage. On subsequent boots, Clevis uses the configuration in
the LUKS header to request the root key after attestation.

## Clevis and Clevis Pins

**Clevis** is a framework for managing encrypted volumes that provides automated decryption of LUKS devices. It works through a plugin system called "pins" that implement specific key retrieval mechanisms. 

### Custom Clevis Pin for Trustee

The registration server includes the node's UUID in the Trustee pin's key path.
The example below assumes the node already trusts the KBS certificate.

```json
{
  "servers": [
    {
      "url": "https://kbs-service.trusted-execution-clusters.svc.cluster.local:8080",
      "cert": ""
    }
  ],
  "path": "default/12345678-1234-4234-8234-123456789abc/root"
}
```

Clevis stores the pin configuration in the LUKS header. The pin uses the configured
Trustee Key Broker Service (KBS) and resource path to request the key after attestation.
For a private CA, the registration server includes the PEM certificate in `cert`.

## Operator Coordination

The **Trusted Execution Cluster Operator** serves as the central coordinator for the attestation and registration process. It orchestrates the entire workflow from initial cluster deployment through node attestation and secret management.

### Operator Responsibilities

1. **Ignition Generation**: Creates Ignition configurations containing Clevis pin settings with unique node identifiers
2. **Registration Service**: Provides HTTP endpoints where the Ignition with the Clevin pin configuration is served
3. **Secret Management**: Generates and registers the LUKS keys in Trustee
4. **Policy Updates**: Dynamically updates attestation and resource policies to allow authenticated nodes access to their secrets

## Firstboot Phase

On first boot, Ignition fetches the node's registration configuration through the
Trustee proxy. The initramfs must include an Ignition build that supports
`trustee://` and a version of `trustee-attester` that supports `get-resource`.
KBS must serve HTTPS and have
the `registration` upstream configured with `encrypt_response = true`.

The [example Ignition configuration](../../examples/ignition-coreos.json) uses
the in-cluster KBS address. For a VM outside the cluster, replace the host and
port with the KBS address reachable from the VM (`spec.publicTrusteeAddr`).

```json
{
  "ignition": {
    "version": "3.7.0-experimental",
    "config": {
      "merge": [
        {
          "source": "trustee://kbs-service.trusted-execution-clusters.svc.cluster.local:8080/proxy/registration/ignition-clevis-pin-trustee"
        }
      ]
    }
  }
}
```

If the initramfs does not already trust the KBS certificate, include the KBS CA
in `ignition.security.tls.certificateAuthorities` in this initial configuration.
KBS uses the registration server's CA separately when it connects to the upstream
over HTTPS.

The registration server returns an Ignition configuration through KBS. The
following excerpt shows the LUKS settings for the example node.

```json
{
  "ignition": {
    "version": "3.6.0"
  },
  "storage": {
    "luks": [
      {
        "clevis": {
          "custom": {
            "config": "{\"servers\":[{\"url\":\"https://kbs-service.trusted-execution-clusters.svc.cluster.local:8080\",\"cert\":\"\"}],\"path\":\"default/12345678-1234-4234-8234-123456789abc/root\"}",
            "needsNetwork": true,
            "pin": "trustee"
          }
        },
        "device": "/dev/disk/by-partlabel/root",
        "label": "luks-root",
        "name": "root",
        "wipeVolume": true
      }
    ]
  }
}
```

### Firstboot Process Flow

1. Ignition invokes `trustee-attester get-resource` to attest and fetch the merge configuration.
1. KBS checks the resource policy and forwards the authorized GET to the registration server.
1. The registration server creates a `Machine` and returns the node's configuration through KBS.
1. The attester decrypts the response and Ignition merges it into the initial configuration.
1. Clevis requests the root key separately from KBS during LUKS setup.
1. On Azure, `bind.service` obtains a fresh attestation token and sends the UUID and provider ID to `PUT /kbs/v0/proxy/registration/bind`. The registration server updates the `Machine`.

## Node Registration

The registration server generates a UUID and creates `machine-<UUID>` with that
UUID in `spec.id`. The operator watches for new `Machine` objects, creates a
Kubernetes Secret named after the UUID, and publishes the key to KBS at
`default/<UUID>/root`. The Clevis pin uses this same path.

### Registration and key access

The [resource policy](../../operator/src/resource.rego) allows a native TPM node
to fetch its registration configuration before it can enroll its attestation key.
This exception applies only to `GET /kbs/v0/proxy/registration/ignition-clevis-pin-trustee`
with no query parameters. Root key retrieval and the Azure bind request require
an `affirming` CPU appraisal. See the [attestation policy](../../operator/src/tpm.rego)
for the measurements Trustee checks.

![](../pics/boot.png)

## Second boot

On second boot, the attestation process is streamlined since the Clevis pin is already bound to the LUKS volume and all configuration is stored in the LUKS header.

### Second boot Process Flow

1. **Configuration Retrieval**: Pin extracts the stored attestation servers and secret path from the header metadata
1. **Attestation Execution**: Pin performs attestation with the configured Trustee servers
1. **Secret Request**: Pin requests the LUKS key from Trustee using the stored secret path
1. **Key Retrieval**: Upon successful attestation, Trustee returns the LUKS encryption key
1. **Disk Decryption**: Pin uses the retrieved key to decrypt the root disk

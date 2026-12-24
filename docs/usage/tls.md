# Securing services with cert-manager

trusted-cluster-operator's components can be secured with TLS certificates.
We strongly recommend completing all three steps for production.

This guide uses [cert-manager](https://cert-manager.io/) to create two
self-signed root certificate authorities (CAs), one for attestation signing
and one for service TLS. For each `Certificate` you apply, cert-manager
creates a `CertificateRequest` and stores the issued certificate and private
key in the Kubernetes Secret named by `spec.secretName`. The operator expects
the same Secret format if you use another PKI. See the
[cert-manager documentation](https://cert-manager.io/docs/) for other issuer
options and guidance on setting up your PKI.

HTTPS encrypts traffic and lets clients verify the identity of the service
they connect to. By checking the server certificate against a trusted CA
and the expected hostname, clients can reject an impostor or a different
service reached by mistake.

Trustee's built-in Attestation Service (AS) signs each attestation token.
When the Key Broker Service (KBS) receives a token, it verifies the signature
and checks that the signing key belongs to a trusted AS before using the
token's claims to authorize resource access. This verification is independent
of whether HTTPS is enabled.

Complete steps 1 and 2 before creating a `TrustedExecutionCluster`.
Step 3 enables HTTPS.

For an existing deployment without attestation signing credentials, complete
steps 1 and 2 before upgrading the operator.

## 1. Root issuer (required for this cert-manager setup)

Create the self-signed `root-issuer` once in the operator namespace.
This Issuer creates separate
root CAs for attestation signing and service TLS.

```yaml
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: root-issuer
  namespace: trusted-execution-clusters
spec:
  selfSigned: {}
```

## 2. Trustee attestation signing certificates (required)

Apply [the AS certificates](../../config/cert-manager/trustee-as.yaml) from the
repository root and wait for the signing certificate to become ready.

```sh
kubectl -n trusted-execution-clusters apply -f config/cert-manager/trustee-as.yaml
kubectl -n trusted-execution-clusters wait --for=condition=Ready certificate/trustee-as-signer --timeout=120s
```

Reserve `trustee-as-issuer` for AS signing. Trustee mounts
`trustee-as-signer-secret`. External PKI must supply the same Secret with
a PEM-encoded ECDSA P-256 private key in `tls.key`, the matching signing
certificate in `tls.crt`, and the trusted CA certificate in `ca.crt`.
Keep the CA private key outside Trustee.

## 3. Service TLS certificates (optional, recommended)

For HTTPS, apply the following resources to create the TLS CA and a separate
Secret for each service. Trustee and register-server each need a Secret.
Include the attestation key registration certificate only if you use that
service.

Each TLS Secret must contain `tls.key` and `tls.crt`. The Trustee and AK
registration Secrets also need `ca.crt` so register-server can provide the
CA certificates to nodes. Updating service TLS certificates is currently
unsupported.

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: root-cert
  namespace: trusted-execution-clusters
spec:
  isCA: true
  commonName: selfsigned-ca
  secretName: root-secret
  issuerRef:
    name: root-issuer
---
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: my-issuer
  namespace: trusted-execution-clusters
spec:
  ca:
    secretName: root-secret
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: register-server-cert
  namespace: trusted-execution-clusters
spec:
  secretName: reg-srv-secret
  duration: 8760h
  issuerRef:
    name: my-issuer
  dnsNames:
    - register-server.trusted-execution-clusters.svc.cluster.local
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: trustee-cert
  namespace: trusted-execution-clusters
spec:
  secretName: trustee-secret
  duration: 8760h
  issuerRef:
    name: my-issuer
  dnsNames:
    - kbs-service.trusted-execution-clusters.svc.cluster.local
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: attestation-key-register-cert
  namespace: trusted-execution-clusters
spec:
  secretName: ak-reg-secret
  duration: 8760h
  issuerRef:
    name: my-issuer
  dnsNames:
    - attestation-key-register.trusted-execution-clusters.svc.cluster.local
```

### Provide TLS Secrets to the operator

Give the names of the secrets in the `TrustedExecutionCluster` resource:

```yaml
apiVersion: trusted-execution-clusters.io/v1alpha1
kind: TrustedExecutionCluster
# ...
spec:
  # ...
  registerServerSecret: reg-srv-secret
  trusteeSecret: trustee-secret
  attestationKeyRegisterSecret: ak-reg-secret
```

### Provide the TLS CA to the node

Retrieve the root CA public key, percent-encode it and add it as a certificate authority to the Ignition given to the node:

```sh
$ kubectl get secret root-secret -n trusted-execution-clusters -o json | jq -r '.data["ca.crt"]' | base64 -d | jq -sRr @uri
-----BEGIN%20CERTIFICATE-----%0AMIIDADCCAeigAwIBAgIUFH9qhi%2BPRf%2B0wDirJF2PcQbP8DowDQYJKoZIhvcNAQEL%0ABQAwGDEWMBQGA1UEAxMNc2VsZnNpZ25lZC1jYTAeFw0yNjAyMjcyMTAzMDdaFw0y%0ANjA1MjgyMTAzMDdaMBgxFjAUBgNVBAMTDXNlbGZzaWduZWQtY2EwggEiMA0GCSqG%0ASIb3DQEBAQUAA4IBDwAwggEKAoIBAQC6icR58Bsbb80Q7Ncjtg5GQed1nO%2BPdxlL%0AmsSnrcSoLNzBSObdJvu0IcZr38S9DKERk9bx3Rfl0Td8HcgFXdDN9UZCT5Op7Yew%0Ae6eGFbe8D6jlMewA7dr6jE1W5HgDyvQTadj4%2BcnLoaNZdALaxt%2FushWX%2FgA9pAcL%0ASB7Eu8%2Bn7%2FxZPoTvPE1Vjzaun0QiXbUxmYAqPouFV4ZWaimo3vbaIpi5Qm2GneS4%0ApxCj5XRZwAwTY09jM%2FuF1pK0vwNS8Q2IVXDrLTDKMZ7Y6gw2m39%2F4XvFZaiLQG4C%0A%2B42vIAcWv%2Fud%2Bmh%2FfNuKqJNI%2FQoCLaFUpG5%2BYkzvwgYd15nH%2FbwpAgMBAAGjQjBA%0AMA4GA1UdDwEB%2FwQEAwICpDAPBgNVHRMBAf8EBTADAQH%2FMB0GA1UdDgQWBBQUsYg%2F%0A3UjNzaSFVmYCwAIA70YOSzANBgkqhkiG9w0BAQsFAAOCAQEAs6fTeBlNlAuoFql9%0AVZDrmocGs9WmaplENOIhBnmoVmNr1YDBukN54rxF2jcEXTu%2Bv06dMSZoXfwimM8l%0A4It6ZJy8LauGu1u9aj0wlGnOvFQD85u%2BK8T9DycMJSSd6wj5yy7XNvteN8RjgR7K%0A%2FdIOZ6Em0wUB2KkhHPDNd%2BY5DoGVdryo%2FEMJFMeXgrM1AXXJIlSCH6YgFuT8ctWJ%0AOHFm0sWsX9YP5dXQDHfXh4CdNVnPiIVumoj3%2FCSdYRZ9JvB0AjEUSAtqqaChmjBZ%0Aj5OMPXQriYuMg6r3i28ivHfuW8g8l0mr88JN75Wqo%2FHcWAbHG8DVBxPIkqzuKP%2BP%0AMEQwpw%3D%3D%0A-----END%20CERTIFICATE-----%0A
```

```json
{
  "ignition": {
    "config": {
      "security": {
        "tls": {
          "certificateAuthorities": [
            {
              "source": "data:,-----BEGIN%20CERTIFICATE-----%0AMIIDADCCAeigAwIBAgIUFH9qhi%2BPRf%2B0wDirJF2PcQbP8DowDQYJKoZIhvcNAQEL%0ABQAwGDEWMBQGA1UEAxMNc2VsZnNpZ25lZC1jYTAeFw0yNjAyMjcyMTAzMDdaFw0y%0ANjA1MjgyMTAzMDdaMBgxFjAUBgNVBAMTDXNlbGZzaWduZWQtY2EwggEiMA0GCSqG%0ASIb3DQEBAQUAA4IBDwAwggEKAoIBAQC6icR58Bsbb80Q7Ncjtg5GQed1nO%2BPdxlL%0AmsSnrcSoLNzBSObdJvu0IcZr38S9DKERk9bx3Rfl0Td8HcgFXdDN9UZCT5Op7Yew%0Ae6eGFbe8D6jlMewA7dr6jE1W5HgDyvQTadj4%2BcnLoaNZdALaxt%2FushWX%2FgA9pAcL%0ASB7Eu8%2Bn7%2FxZPoTvPE1Vjzaun0QiXbUxmYAqPouFV4ZWaimo3vbaIpi5Qm2GneS4%0ApxCj5XRZwAwTY09jM%2FuF1pK0vwNS8Q2IVXDrLTDKMZ7Y6gw2m39%2F4XvFZaiLQG4C%0A%2B42vIAcWv%2Fud%2Bmh%2FfNuKqJNI%2FQoCLaFUpG5%2BYkzvwgYd15nH%2FbwpAgMBAAGjQjBA%0AMA4GA1UdDwEB%2FwQEAwICpDAPBgNVHRMBAf8EBTADAQH%2FMB0GA1UdDgQWBBQUsYg%2F%0A3UjNzaSFVmYCwAIA70YOSzANBgkqhkiG9w0BAQsFAAOCAQEAs6fTeBlNlAuoFql9%0AVZDrmocGs9WmaplENOIhBnmoVmNr1YDBukN54rxF2jcEXTu%2Bv06dMSZoXfwimM8l%0A4It6ZJy8LauGu1u9aj0wlGnOvFQD85u%2BK8T9DycMJSSd6wj5yy7XNvteN8RjgR7K%0A%2FdIOZ6Em0wUB2KkhHPDNd%2BY5DoGVdryo%2FEMJFMeXgrM1AXXJIlSCH6YgFuT8ctWJ%0AOHFm0sWsX9YP5dXQDHfXh4CdNVnPiIVumoj3%2FCSdYRZ9JvB0AjEUSAtqqaChmjBZ%0Aj5OMPXQriYuMg6r3i28ivHfuW8g8l0mr88JN75Wqo%2FHcWAbHG8DVBxPIkqzuKP%2BP%0AMEQwpw%3D%3D%0A-----END%20CERTIFICATE-----%0A"
            },
			…
          ]
        }
      }
    },
    …
  },
  …
}
```

# SPDX-FileCopyrightText: Alice Frosi <afrosi@redhat.com>
#
# SPDX-License-Identifier: CC0-1.0

## TPM validation, for inclusion in ./attestation.rego
executables := 3 if {
  input.tpm.pcr04 in query_reference_value("tpm_pcr4")
  input.tpm.pcr14 in query_reference_value("tpm_pcr14")

  input.tpm.ak_public in query_reference_value("trusted_aks")
}

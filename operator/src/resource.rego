package policy
import rego.v1

default allow := false

allow if {
  cpu := input.submods.cpu0
  # Older Trustee tokens use "ear.status".
  object.get(cpu, "ear_status", object.get(cpu, "ear.status", "")) == "affirming"
}

# A native TPM node needs its registration config before it can enroll its AK.
allow if {
  data.plugin == "proxy"
  data.method == "GET"
  data["resource-path"] == ["registration", "ignition-clevis-pin-trustee"]
  data.query == {}
  input.submods.cpu0.ear_attester_claims.tee == "tpm"
}

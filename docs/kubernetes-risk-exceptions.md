# Kubernetes security assessment limitations

Author: Tariq Hussain

## RISK-K8S-001: NetworkPolicy enforcement

The payments namespace contains a default-deny ingress
and egress policy and an explicit TCP 8080 ingress rule.

The local kind cluster uses its default kindnet CNI.
NetworkPolicy objects demonstrate configuration intent,
but packet-level enforcement has not been established.

Production remediation requires a NetworkPolicy-capable
CNI such as Calico or Cilium and positive and negative
connectivity tests.

Standards: CIS Kubernetes 5.3.2, NIST SC-7,
CSA CCM IVS-04.

Status: Open technical limitation.

## RISK-K8S-002: Residual image vulnerabilities

The lab-specified hardened Nginx base image retains
HIGH and CRITICAL vulnerability findings.

Production deployment requires updated image selection,
vulnerability remediation and repeat scanning.

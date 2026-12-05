# IaC scanner coverage comparison (insecure baseline)

Author: Tariq Hussain

| Issue | Checkov ID | Trivy ID | KICS query | CIS AWS | NIST 800-53 | CCM v4 |
|---|---|---|---|---|---|---|
| SSH open to 0.0.0.0/0 | CKV_AWS_24 | AWS-0107 | Security Group With Unrestricted Access To SSH | 5.2 | SC-7 | IVS-03 |
| RDS unencrypted | CKV_AWS_16 | AWS-0080 | DB Instance Storage Not Encrypted | 2.3.1 | SC-28 | CEK-03 |
| RDS public | CKV_AWS_17 | AWS-0180 | RDS DB Instance Publicly Accessible | 2.3.3 | SC-7 | IVS-03 |
| EBS unencrypted | CKV_AWS_3 | AWS-0026 | EBS Volume Encryption Disabled | 2.2.1 | SC-28 | CEK-03 |
| IAM "*" policy | CKV_AWS_62, CKV_AWS_63 | Not reported | IAM Policies With Full Privileges; IAM Policy Grants Full Permissions | 1.16 | AC-6 | IAM-05 |
| Hard-coded DB password | Not reported | Not reported | Not reported | n/a | IA-5 | IAM-14 |

## Observations

- Checkov reported 36 failed checks with zero parsing errors.
- Trivy reported 22 failed occurrences, including one CRITICAL finding.
- KICS reported 28 findings, including 12 HIGH findings.
- Scanner coverage and identifiers differ; absence of a finding does not prove security.
- Terraform configuration scanning is not a substitute for dedicated secret scanning.

Standards mappings follow the lab reference crosswalk.
Scanner identifiers are taken from actual assessment evidence.

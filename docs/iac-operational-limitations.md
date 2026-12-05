# IaC operational limitations

Author: Tariq Hussain

## DEV-005: Additional KMS and MFA Delete remediation

KICS v1.7.13 reported two HIGH findings against the original
lab remediation configuration.

An explicit KMS key policy was added using fictional account
and role identifiers for offline assessment. Permissions are
enumerated rather than granting kms:*.

Resource "*" in this key policy refers to the key to which
the policy is attached.

The policy is illustrative and not deployment-ready.
Production principals, service integration permissions,
grant creation, administrative recovery and key access
must be independently validated before deployment.

S3 MFA Delete is declared as a desired configuration.
Actual activation requires authorized AWS account-owner
operations and MFA. No MFA credentials are stored here.

MFA Delete and lifecycle configuration compatibility must
be evaluated before production implementation.

Terraform validate, plan and static scanner results do not
demonstrate actual AWS runtime enforcement.

No Terraform apply or real AWS deployment was performed.

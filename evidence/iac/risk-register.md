# Acme Payments - Security Risk Register

Author: Tariq Hussain

Assessment date: 2026-12-05

This is a simulated security assessment. Risk owners are proposed roles.
CISO acceptance references originate from the lab scenario and do not
represent actual organizational approval.

Review dates are proposed at 90 days from assessment.

| ID | Check | Resource | Justification | Compensating control | Owner | Review date |
|---|---|---|---|---|---|---|
| RISK-001 | Docker no-new-privileges | Docker daemon | Daemon-wide enforcement may interfere with kind | Application-level no-new-privileges, non-root user, dropped capabilities and read-only filesystem | Platform Engineering | 2027-03-05 |
| RISK-002 | IPv4 forwarding | Ubuntu host | Docker and kind require IP forwarding | Disable redirects, restrict workload exposure and retain network isolation controls | Platform Engineering | 2027-03-05 |
| RISK-004 | CKV_AWS_144 | aws_s3_bucket.logs | Cross-region replication excluded from lab scope | Versioning and encryption configured; production recovery review required | Cloud Security | 2027-03-05 |
| RISK-005 | CKV2_AWS_62 | aws_s3_bucket.logs | Event notifications excluded from lab scope | Private encrypted bucket; production monitoring integration required | Cloud Security | 2027-03-05 |
| RISK-006 | CKV2_AWS_5 | aws_security_group.web | Resolved: current Checkov scan recognizes RDS security group attachment | Explicit vpc_security_group_ids reference; no suppression required | Cloud Engineering | 2027-03-05 |
| RISK-007 | CKV_AWS_353 / AWS-0133 | aws_db_instance.payments | Performance Insights not configured | Enable and validate database performance monitoring before production | Database Operations | 2027-03-05 |
| RISK-008 | CKV_AWS_118 | aws_db_instance.payments | Enhanced monitoring not configured | Configure monitoring role and collection interval before production | Database Operations | 2027-03-05 |
| RISK-009 | CKV2_AWS_30 | aws_db_instance.payments | PostgreSQL query logging not fully configured | CloudWatch log exports configured; database parameter settings require review | Database Operations | 2027-03-05 |
| RISK-010 | CKV2_AWS_61 | aws_s3_bucket.logs | Lifecycle configuration absent; MFA Delete compatibility requires review | Versioning configured; define approved retention and deletion procedures | Data Governance | 2027-03-05 |
| RISK-011 | CKV_AWS_18 / AWS-0089 / KICS | aws_s3_bucket.logs | S3 access logging not configured | Configure dedicated logging destination and validate access auditing | Cloud Security | 2027-03-05 |
| RISK-012 | KICS sensitive port exposure | aws_security_group.web | HTTPS allowed from private 10.0.0.0/16 network | Restrict to approved application subnets or security groups before deployment | Network Security | 2027-03-05 |
| RISK-013 | KICS IAM Access Analyzer | AWS account | Account-level analyzer outside offline lab scope | Enable account-level access analysis before production | Identity Security | 2027-03-05 |
| RISK-014 | KICS resource tagging | Supporting Terraform resources | Some supporting resources do not have tags | Mandatory organization tag policy passes; review tag support per resource | Cloud Governance | 2027-03-05 |
| RISK-015 | KMS policy and S3 MFA Delete | aws_kms_key.data / aws_s3_bucket_versioning.logs | Static desired configuration only; actual AWS enforcement unverified | Validate real principals, service integration, key recovery and authorized MFA activation | Cloud Security | 2027-03-05 |
| RISK-016 | Container image vulnerabilities | Hardened nginx image | Residual HIGH and CRITICAL image vulnerabilities remain | Non-root execution, restricted capabilities and scheduled image replacement | Platform Security | 2027-03-05 |
| RISK-017 | Kubernetes NetworkPolicy enforcement | payments namespace | Policy objects verified but kind CNI enforcement not demonstrated | Validate with a policy-capable CNI and connectivity tests | Platform Security | 2027-03-05 |
| RISK-018 | Residual benchmark findings | Ubuntu, Docker and Kubernetes | Remaining baseline findings outside targeted remediation scope | Retain raw evidence and prioritize production remediation | Security Assurance | 2027-03-05 |

## Assessment limitations

- No Terraform apply or actual AWS deployment was performed.
- KICS HIGH findings are zero in the final static scan.
- Five Checkov failures and two documented suppressions remain.
- Two LOW Trivy configuration findings remain.
- KICS retains two MEDIUM, one LOW and six INFO findings.
- Risk exceptions do not constitute proof of compliance.
- Refer to raw scanner reports for complete finding-level evidence.

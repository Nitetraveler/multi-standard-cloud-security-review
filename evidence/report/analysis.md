# Consolidated Security Assessment Analysis

Author: Tariq Hussain

## 1. Highest-failure control theme

The theme with the highest failure count is `secure-configuration`,
with 96 failing assessment records.
The largest contributing layer is `host`,
with 84 failing records.

| Layer | Failing records |
|---|---:|
| host | 84 |
| kubernetes | 11 |
| container | 1 |

## 2. Classification refinement

Ten reproducibly sampled unmapped records were reviewed.
The sample is preserved in unmapped-sample-before.csv.

The file_at_allow_exists finding motivated one targeted
pattern addition covering at.allow and at.deny controls
under the secure-configuration theme.

| Metric | Before | After |
|---|---:|---:|
| Unmapped | 93 | 92 |
| Coverage | 85.8% | 85.95% |
| Total records | 655 | 655 |
| Passing records | 407 | 407 |
| Failing records | 248 | 248 |

Classification improvement does not constitute remediation.
No underlying assessment status was changed.

## 3. Why mixed evidence is Partial

A theme containing both passing and failing evidence is
Partial because one satisfied control cannot compensate
for an unrelated failed control.

A theme with no failures and at least one pass is labelled
Compliant by the lab algorithm. This describes collected
evidence only and is not formal compliance certification.

## 4. Why auditors prefer per-control evidence

Aggregate scores can conceal individual high-risk failures.
Per-control evidence identifies the affected resource,
specific requirement, assessment result and remediation.

This supports traceability, ownership, risk acceptance,
repeatability and independent verification.

## 5. Assessment limitations

The report combines post-remediation host, Docker and IaC
evidence with historical Kubernetes baseline findings.
Docker warnings and Lynis recommendations are normalized
as failures for the lab reporting algorithm.

Counts represent assessment records, not unique vulnerabilities.
The report excludes some informational and skipped results.
Raw scanner reports and the risk register remain authoritative.

CIS, NIST SP 800-53 Rev. 5 and CSA CCM v4 mappings are
indicative crosswalks rather than formal equivalence claims.

No real AWS infrastructure was deployed.

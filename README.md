# Multi-Standard Cloud Security Review

### Benchmarking Host, Container, Kubernetes and IaC Configurations Against CIS, NIST and CSA CCM Controls

**Author: Tariq Hussain**

> **Public portfolio edition:** This repository contains
> privacy-reviewed implementation materials, measured
> results and 30 professional graphics. Detailed raw
> scanner evidence is retained separately in the original
> master project. See the
> [Publication Notice](docs/publication-notice.md).



![Executive Dashboard](portfolio/summary/25-executive-dashboard.png)

## Project Overview

A comprehensive hands-on cloud security assessment
and remediation project for the simulated Acme Payments
environment.

The implementation covers Ubuntu host hardening,
Docker security, Kubernetes workload protection,
Terraform infrastructure security, policy-as-code,
multi-standard compliance mapping, risk management,
audit logging and automated regression detection.

## Assessment Frameworks

- CIS Ubuntu 24.04 Level 1 Server
- CIS Docker Benchmark
- CIS Kubernetes Benchmark 1.8
- CIS AWS Foundations reference mappings
- NIST SP 800-53 Revision 5
- CSA Cloud Controls Matrix v4
- NSA/CISA Kubernetes hardening framework

Framework mappings are indicative and do not
constitute formal compliance certification.

## Architecture

![Assessment Architecture](portfolio/architecture/01-assessment-architecture.png)

## Measured Security Improvements

| Assessment | Before | After | Reduction |
|---|---:|---:|---:|
| OpenSCAP failures | 140 | 133 | 5.00% |
| Docker CIS warnings | 31 | 21 | 32.26% |
| Image HIGH/CRITICAL findings | 336 | 78 | 76.79% |
| Kubernetes CIS failures | 11 | 6 | 45.45% |
| Checkov failures | 36 | 5 | 86.11% |
| Trivy IaC findings | 22 | 2 | 90.91% |
| KICS HIGH findings | 12 | 0 | 100% |
| Terraform policy violations | 11 | 0 | 100% |
| Kubernetes workload policy violations | 5 | 0 | 100% |

![Remediation Effectiveness](portfolio/summary/26-remediation-effectiveness.png)

Additional outcomes:

- Lynis hardening index improved from 59 to 60.
- Kubernetes manifest compliance improved from 45% to 100%.
- Mapping coverage improved from 85.80% to 85.95%.
- 655 normalized assessment records.
- Nine contributing evidence sources.
- Seventeen documented risk register entries.

Scanner results have different assessment scopes.
The manifest compliance score does not represent
whole-cluster compliance.

## Main Lab Tasks

| Task | Implementation |
|---|---|
| 1 | OpenSCAP, Lynis, SSH and network hardening |
| 2 | Docker CIS, image scanning and secure runtime |
| 3 | Kubernetes CIS and Kubescape assessments |
| 4 | Restricted Pod Security and workload hardening |
| 5 | Terraform static security assessment |
| 6 | OPA and Conftest organizational policies |
| 7 | Infrastructure remediation and risk exceptions |
| 8 | Consolidated multi-standard compliance reporting |

All eight technical tasks have been implemented
and verified.

## Challenge

The challenge implements a separate audit-enabled
Kubernetes cluster while preserving the original cluster.

Security controls include:

- API server audit logging.
- Metadata-only Secret audit events.
- Audit log retention and rotation.
- API server profiling disabled.
- Live Secret create/get/delete verification.
- No Secret request or response bodies in audit events.
- Automated compliance regression detection.

| Challenge verification | Result |
|---|---:|
| Targeted CIS controls remediated | 5/5 |
| Regression tests | 6/6 |
| Challenge acceptance checks | 10/10 |
| Passing CIS controls regressed | 0 |

![Challenge Dashboard](portfolio/summary/29-challenge-results.png)

## Validation

| Acceptance assessment | Passed | Failed |
|---|---:|---:|
| Original lab validator | 33 | 1 |
| Compatibility-aware validator | 34 | 0 |
| Challenge acceptance | 10 | 0 |
| Report builder unit tests | 10 | 0 |
| Regression detection tests | 6 | 0 |

All eight main technical tasks and the challenge
were implemented and verified.

The original validator is preserved unchanged.

Its single remaining failure results from a documented
Checkov suppression-comment JSON schema incompatibility.

The separate compatibility-aware validator retains
all 34 checks and supports the actual scanner schema.

Both required risk suppression justifications were
independently verified against the raw scanner evidence.

- [Original validation](evidence/report/validation-original-final.txt)
- [Compatible validation](evidence/report/validation-compatible-final.txt)
- [Final validation summary](evidence/report/final-validation.json)
- [Validator compatibility](docs/validator-compatibility.md)


## Professional Portfolio

Thirty high-resolution graphics at 2560 x 1440 pixels:

- 8 architecture diagrams.
- 8 security analytics graphics.
- 8 security control and assurance graphics.
- 6 executive summary graphics.

[Explore the complete portfolio](portfolio/README.md)

## Repository Structure

    docker/       Container build configurations
    k8s/          Kubernetes and audit manifests
    iac/          Baseline and remediated Terraform
    policy/       Rego security policies
    scripts/      Reporting and validation automation
    evidence/     Selected assessment evidence
    docs/         Technical documentation
    portfolio/    Professional graphics

## Evidence and Documentation

- [Control matrix](evidence/report/control-matrix.md)
- [Findings CSV](evidence/report/findings.csv)
- [Summary JSON](evidence/report/summary.json)
- [Assessment analysis](evidence/report/analysis.md)
- [Risk register](evidence/iac/risk-register.md)
- [Challenge validation](evidence/report/challenge-validation.json)
- [Environment deviations](docs/environment-deviation.md)
- [Reproduction guide](docs/reproduction-guide.md)
- [Evidence inventory](docs/evidence-inventory.md)

## Operational Limitations

This project was executed in an isolated educational
environment using the supplied Ubuntu 24.04 instance.

No real AWS infrastructure was provisioned.
Terraform apply was never executed.

Risk approvals and cloud identities are simulated.
Insecure passwords are intentional synthetic fixtures.

NetworkPolicy declarations were verified, but network
enforcement was not independently demonstrated.

Residual security findings remain documented.
No claim of complete framework compliance is made.

## Author

**Tariq Hussain**

Cloud Security | DevSecOps | Kubernetes |
Infrastructure as Code | Security Assurance

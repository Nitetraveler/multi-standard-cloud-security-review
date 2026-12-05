# Reproduction Guide

Author: Tariq Hussain

## Environment

Use an isolated Ubuntu lab instance with Docker,
administrative access and sufficient storage and memory.

The executed environment used Ubuntu 24.04 LTS
with a temporary 4 GiB swap file.

Review environment-deviation.md before reproducing
the original lab.

## Toolchain

Exact executed tool versions are recorded in:

    evidence/report/tool-versions.txt

Python dependencies are recorded in:

    evidence/report/python-requirements-final.txt

Install external security tools and benchmark content
separately. These dependencies are not bundled.

## Execution Order

1. Prepare the Ubuntu lab environment.
2. Install security assessment tools.
3. Capture OpenSCAP and Lynis baseline evidence.
4. Apply SSH and network hardening.
5. Repeat host assessments.
6. Assess legacy Docker configurations and images.
7. Build and deploy the hardened Docker application.
8. Repeat Docker CIS assessment.
9. Create the cloudsec kind cluster.
10. Assess the insecure legacy Kubernetes workload.
11. Deploy the restricted payments workload.
12. Verify privileged workload admission rejection.
13. Assess the baseline Terraform configuration.
14. Run organizational policy unit tests.
15. Remediate Terraform and repeat static assessments.
16. Document residual findings and exceptions.
17. Generate the consolidated compliance report.
18. Create the audit-enabled Kubernetes cluster.
19. Verify audit logging and Secret confidentiality.
20. Repeat the Kubernetes CIS benchmark.
21. Execute regression detection tests.
22. Generate portfolio graphics.
23. Validate, commit and preserve evidence.

## Reusable Commands

From the project root, configure lab.sh for the
local tool installation and virtual environment.

### Terraform policy tests

    conftest verify --policy policy/terraform

### Hardened Kubernetes workload assessment

    conftest test k8s/payments-app.yaml -p policy/k8s

### Terraform validation

    terraform -chdir=iac/terraform init -input=false
    terraform -chdir=iac/terraform validate

Use mock AWS credentials and refresh-disabled plans.
Never run terraform apply for this lab.

### Consolidated reporting

    python3 scripts/build_report.py

Preserve original evidence before regenerating reports.

### Regression detection

    python3 scripts/build_report.py --compare \
      evidence/report/audit-comparison/summary-before.json \
      evidence/report/audit-comparison/summary-after.json

Exit codes:

- 0: no theme failure count increased.
- 1: regression detected.
- 2: invalid or incompatible input.

### Portfolio generation

    python3 scripts/generate_portfolio.py

### Live validation

    bash scripts/validate_lab.sh
    bash scripts/validate_lab_compatible.sh

Live validation requires the original lab runtime.
After cleanup, rely on preserved validation results
and checksum verification.

## Reproducibility Limitations

Scanner databases and security rules evolve.
Repeated scans may produce different findings.

The original evidence records the measured results
of this specific lab execution.

Do not deploy intentionally insecure baseline
configurations in production.

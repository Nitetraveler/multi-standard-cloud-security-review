# Environment deviation record

Project: Acme Payments Multi-Standard Cloud Security Review

Author: Tariq Hussain

## DEV-001: Host operating system

- Required by original lab: Ubuntu 22.04 LTS.
- Provided by lab provider: Ubuntu 24.04.5 LTS.
- Decision: Retain the supplied instance.
- Justification: The training platform provides the execution environment.
- Impact: Ubuntu 22.04-specific SCAP applicability cannot be assumed.
- Treatment: Use applicable Ubuntu 24.04 CIS assessment content.
- Evidence: Record actual profile, content version and scan results.
- Limitation: Host benchmark results are not directly equivalent to Ubuntu 22.04 certification.
- Remaining lab requirements: Retained wherever technically compatible.

## DEV-002: Trivy version

- Original requirement: v0.50.1.
- Installed version: v0.69.3.
- Reason: Original release download returned HTTP 404.
- Treatment: Retain equivalent image and configuration scanning.
- Limitation: Vulnerability databases and finding identifiers may differ.

## DEV-003: SCAP assessment content

- Original SCAP release: 0.1.72.
- Selected SCAP release: 0.1.83.
- Host benchmark: CIS Ubuntu 24.04 Level 1 Server.
- Profile ID: xccdf_org.ssgproject.content_profile_cis_level1_server.
- Reason: Match the actual lab provider-provided operating system.
- Evidence: evidence/host/scap-profile-info.txt.
- Before and after assessments will use identical content.

## DEV-003: SCAP assessment content

- Original SCAP release: 0.1.72.
- Selected SCAP release: 0.1.83.
- Host benchmark: CIS Ubuntu 24.04 Level 1 Server.
- Profile ID: xccdf_org.ssgproject.content_profile_cis_level1_server.
- Reason: Match the actual lab provider-provided operating system.
- Evidence: evidence/host/scap-profile-info.txt.
- Before and after assessments will use identical content.

## DEV-004: Kubernetes image loading compatibility

The standard kind image import failed with a missing
content digest.

Direct image pulls inside the kind node also failed
because the inherited host proxy points to a loopback
address unavailable inside the node.

Recovery: download images through the working host
Docker engine, export Linux AMD64 images explicitly,
and import them into the node containerd runtime.

The original Kubernetes version and workload image
tags are retained. No lab provider proxy settings are changed.

# Host Security Risk Exception

Author: Tariq Hussain

## RISK-HOST-001: IPv4 forwarding

- Setting: net.ipv4.ip_forward=1
- Status: Documented technical exception.
- Justification: Docker and Kubernetes require packet forwarding.
- Scope: Local container and Kubernetes lab host.
- Compensating controls: Container isolation, restricted workloads,
  network segmentation and workload security policies.
- Residual risk: Unintended packet forwarding.
- Review: Reassess when container workloads are removed.
- Approval: Lab scenario only; not production risk approval.

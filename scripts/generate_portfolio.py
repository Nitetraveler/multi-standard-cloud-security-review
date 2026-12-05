#!/usr/bin/env python3
"""Evidence-driven cloud security portfolio.

Author: Tariq Hussain
"""

import csv
import json
from pathlib import Path
from collections import Counter

import matplotlib
matplotlib.use("Agg")

import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import FancyBboxPatch
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
EV = ROOT / "evidence"
OUT = ROOT / "portfolio"

AUTHOR = "Tariq Hussain"
NAVY = "#0B1426"
PANEL = "#15243A"
BLUE = "#38BDF8"
GREEN = "#34D399"
RED = "#FB7185"
AMBER = "#FBBF24"
WHITE = "#F1F5F9"
MUTED = "#94A3B8"

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 12,
    "figure.facecolor": NAVY,
    "axes.facecolor": PANEL,
    "axes.labelcolor": WHITE,
    "axes.edgecolor": MUTED,
    "xtick.color": WHITE,
    "ytick.color": WHITE,
    "text.color": WHITE,
    "grid.color": "#334155",
    "savefig.facecolor": NAVY,
})

def load(path):
    return json.loads((EV / path).read_text())

host = load("host/host-comparison.json")
image = load("docker/image-comparison.json")
docker = load("docker/bench-comparison.json")
kbase = load("k8s/kubernetes-baseline.json")
manifest = load("k8s/manifest-comparison.json")
audit = load("k8s/audit-benchmark-comparison.json")
iac = load("iac/iac-comparison.json")
policy = load("report/policy-baseline.json")
summary = load("report/summary.json")
mapping = load("report/classification-comparison.json")
challenge = load("report/challenge-validation.json")
after = load("report/audit-comparison/summary-after.json")

with (EV / "report/findings.csv").open() as f:
    findings = list(csv.DictReader(f))

assert len(findings) == summary["total_findings"]

catalog = []

def figure(title, subtitle):
    fig = plt.figure(figsize=(16, 9))
    fig.text(.055, .93, title,
             fontsize=25, weight="bold")
    fig.text(.055, .875, subtitle,
             fontsize=12, color=MUTED)
    fig.text(.055, .035,
             "ACME PAYMENTS | CLOUD SECURITY ASSURANCE",
             fontsize=10, color=MUTED)
    fig.text(.945, .035,
             f"Author: {AUTHOR}",
             fontsize=10, color=BLUE, ha="right")
    return fig

def save(fig, folder, number, name, title, source):
    directory = OUT / folder
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{number:02d}-{name}.png"

    fig.savefig(path, dpi=160)
    plt.close(fig)

    catalog.append({
        "number": number,
        "file": str(path.relative_to(ROOT)),
        "title": title,
        "source": source
    })

    print(f"PASS: {path.relative_to(ROOT)}")

def diagram(number, name, title, subtitle,
            nodes, links, source):
    fig = figure(title, subtitle)
    ax = fig.add_axes([.05, .11, .90, .70])
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    for x1, y1, x2, y2 in links:
        ax.annotate(
            "", xy=(x2, y2), xytext=(x1, y1),
            arrowprops=dict(
                arrowstyle="-|>",
                color=BLUE, lw=2.5,
                shrinkA=38, shrinkB=38
            ),
            zorder=1
        )

    for x, y, heading, detail in nodes:
        box = FancyBboxPatch(
            (x-.135, y-.105), .27, .21,
            boxstyle="round,pad=0.012",
            facecolor=PANEL,
            edgecolor=BLUE, linewidth=1.8,
            zorder=2
        )
        ax.add_patch(box)
        ax.text(x, y+.04, heading,
                ha="center", va="center",
                fontsize=14, weight="bold", zorder=3)
        ax.text(x, y-.035, detail,
                ha="center", va="center",
                fontsize=10, color=MUTED, zorder=3)

    save(fig, "architecture", number,
         name, title, source)

def bars(number, folder, name, title, subtitle,
         labels, before, after_values, source,
         ylabel="Count"):
    fig = figure(title, subtitle)
    ax = fig.add_axes([.10, .17, .84, .62])
    x = np.arange(len(labels))

    a = ax.bar(x-.19, before, .38,
               color=AMBER, label="Before")
    b = ax.bar(x+.19, after_values, .38,
               color=GREEN, label="After")

    ax.bar_label(a, padding=4, color=WHITE)
    ax.bar_label(b, padding=4, color=WHITE)
    ax.set_xticks(x, labels)
    ax.set_ylabel(ylabel)
    ax.set_ylim(0, max([1]+list(before)+
                      list(after_values))*1.25)
    ax.grid(axis="y", alpha=.35)
    ax.set_axisbelow(True)
    ax.legend(facecolor=PANEL, labelcolor=WHITE)

    save(fig, folder, number, name, title, source)

def cards(number, folder, name, title, subtitle,
          items, source):
    fig = figure(title, subtitle)
    ax = fig.add_axes([.05, .12, .90, .68])
    ax.axis("off")

    cols = 3 if len(items) > 4 else 2
    rows = (len(items)+cols-1)//cols

    for i, (label, value, detail) in enumerate(items):
        col, row = i % cols, i // cols
        w, h = .94/cols, .92/rows
        x = .02 + col/cols
        y = 1 - (row+1)/rows + .035

        ax.add_patch(FancyBboxPatch(
            (x,y), w,h,
            boxstyle="round,pad=.009",
            facecolor=PANEL, edgecolor="#334155"
        ))

        ax.text(x+.025,y+h*.78,label,
                fontsize=12,color=MUTED)
        ax.text(x+.025,y+h*.44,str(value),
                fontsize=26,weight="bold",color=GREEN)
        ax.text(x+.025,y+h*.17,detail,
                fontsize=10,color=WHITE)

    save(fig, folder, number, name, title, source)

# ==================================================
# 01-08: ARCHITECTURE
# ==================================================

diagram(1, "assessment-architecture",
        "Multi-Standard Assessment Architecture",
        "Four assessment layers and centralized assurance",
        [
            (.18,.78,"Ubuntu Host","OpenSCAP / Lynis"),
            (.50,.78,"Docker","Bench / Trivy"),
            (.82,.78,"Kubernetes","kube-bench / Kubescape"),
            (.18,.25,"Terraform","Checkov / KICS / Trivy"),
            (.50,.25,"Policy Engine","OPA / Conftest"),
            (.82,.25,"Evidence Report","CIS / NIST / CCM")
        ],
        [(.18,.78,.50,.25),(.50,.78,.50,.25),
         (.82,.78,.82,.25),(.18,.25,.50,.25),
         (.50,.25,.82,.25)],
        "Lab implementation and scanner evidence")

diagram(2,"host-hardening",
        "Host Hardening Workflow",
        "Ubuntu 24.04 CIS Level 1 Server",
        [
            (.18,.75,"Baseline","OpenSCAP + Lynis"),
            (.50,.75,"SSH Hardening","Root login disabled"),
            (.82,.75,"Network Controls","Redirects disabled"),
            (.50,.25,"Reassessment","7 fewer failed rules")
        ],
        [(.18,.75,.50,.75),(.50,.75,.82,.75),
         (.82,.75,.50,.25)],
        "evidence/host/host-comparison.json")

diagram(3,"container-security",
        "Container Security Architecture",
        "Hardened image and restricted runtime",
        [
            (.18,.75,"Legacy Image","nginx:1.21"),
            (.50,.75,"Image Scan","Trivy"),
            (.82,.75,"Hardened Image","Non-root nginx"),
            (.50,.25,"Secure Runtime","Read-only / cap-drop ALL")
        ],
        [(.18,.75,.50,.75),(.50,.75,.82,.75),
         (.82,.75,.50,.25)],
        "Dockerfiles, runtime inspection and image scans")

diagram(4,"kubernetes-security",
        "Kubernetes Workload Security",
        "Restricted Pod Security and dedicated identity",
        [
            (.18,.75,"Legacy Namespace","Insecure test workload"),
            (.50,.75,"Policy Assessment","Kubescape / Conftest"),
            (.82,.75,"Payments Namespace","Restricted PSS"),
            (.18,.25,"Service Account","Token mount disabled"),
            (.50,.25,"Network Policies","Declared isolation rules"),
            (.82,.25,"Payments Web","2 non-root replicas")
        ],
        [(.18,.75,.50,.75),(.50,.75,.82,.75),
         (.82,.75,.82,.25),(.18,.25,.82,.25),
         (.50,.25,.82,.25)],
        "k8s/payments-app.yaml")

diagram(5,"terraform-security",
        "Infrastructure as Code Assurance",
        "Static analysis and offline planning; no AWS deployment",
        [
            (.18,.75,"Terraform HCL","Insecure baseline"),
            (.50,.75,"Scanner Layer","Checkov / Trivy / KICS"),
            (.82,.75,"Policy Gate","Conftest"),
            (.18,.25,"Remediation","KMS / IAM / network"),
            (.50,.25,"Offline Plan","Mock AWS credentials"),
            (.82,.25,"Risk Register","Residual exceptions")
        ],
        [(.18,.75,.50,.75),(.50,.75,.82,.75),
         (.82,.75,.18,.25),(.18,.25,.50,.25),
         (.50,.25,.82,.25)],
        "iac/terraform and evidence/iac")

diagram(6,"policy-as-code",
        "Policy-as-Code Enforcement",
        "Reusable organizational controls",
        [
            (.18,.75,"Terraform Plan","JSON input"),
            (.82,.75,"Kubernetes YAML","Workload input"),
            (.50,.50,"OPA / Conftest","Rego policy evaluation"),
            (.18,.18,"Violation","Reject insecure input"),
            (.82,.18,"Compliant Input","Pass policy gate")
        ],
        [(.18,.75,.50,.50),(.82,.75,.50,.50),
         (.50,.50,.18,.18),(.50,.50,.82,.18)],
        "policy/terraform and policy/k8s")

diagram(7,"reporting-pipeline",
        "Compliance Evidence Pipeline",
        "Normalize, classify, map and report",
        [
            (.18,.75,"Scanner Evidence","9 contributing sources"),
            (.50,.75,"Report Builder","Normalized records"),
            (.82,.75,"Control Mapping","8 security themes"),
            (.18,.25,"Findings CSV","Traceable records"),
            (.50,.25,"Summary JSON","Machine-readable metrics"),
            (.82,.25,"Control Matrix","CIS / NIST / CCM")
        ],
        [(.18,.75,.50,.75),(.50,.75,.82,.75),
         (.82,.75,.18,.25),(.82,.75,.50,.25),
         (.82,.75,.82,.25)],
        "scripts/build_report.py and scripts/mapping.json")

diagram(8,"audit-architecture",
        "Kubernetes Audit Architecture",
        "Metadata-only Secret events and benchmark reassessment",
        [
            (.18,.75,"API Requests","Create / get / delete"),
            (.50,.75,"Audit Policy","Resource-based rules"),
            (.82,.75,"Audit Log","Retention and rotation"),
            (.18,.25,"Secret Requests","Metadata only"),
            (.50,.25,"CIS Reassessment","kube-bench v0.8.0"),
            (.82,.25,"Regression Gate","Compare summary JSON")
        ],
        [(.18,.75,.50,.75),(.50,.75,.82,.75),
         (.50,.75,.18,.25),(.82,.75,.50,.25),
         (.50,.25,.82,.25)],
        "k8s/audit-policy.yaml and challenge evidence")

# ==================================================
# 09-16: MEASURED ANALYTICS
# ==================================================

bars(9,"analytics","openscap-comparison",
     "OpenSCAP Host Assessment",
     "CIS Ubuntu 24.04 Level 1 Server",
     ["PASS","FAIL","Not applicable","Not selected"],
     [host["scap_before"][k] for k in
      ["pass","fail","notapplicable","notselected"]],
     [host["scap_after"][k] for k in
      ["pass","fail","notapplicable","notselected"]],
     "evidence/host/host-comparison.json")

bars(10,"analytics","lynis-comparison",
     "Lynis Host Hardening",
     "Measured hardening index and remaining observations",
     ["Hardening index","Warnings","Suggestions"],
     [host["lynis_before"][k] for k in
      ["hardening_index","warnings","suggestions"]],
     [host["lynis_after"][k] for k in
      ["hardening_index","warnings","suggestions"]],
     "evidence/host/host-comparison.json")

bars(11,"analytics","docker-cis",
     "Docker CIS Benchmark",
     "Daemon and runtime security improvements",
     ["PASS","WARN","INFO","NOTE"],
     [docker["before"][k] for k in
      ["PASS","WARN","INFO","NOTE"]],
     [docker["after"][k] for k in
      ["PASS","WARN","INFO","NOTE"]],
     "evidence/docker/bench-comparison.json")

bars(12,"analytics","image-vulnerabilities",
     "Container Image Vulnerability Reduction",
     "Trivy HIGH and CRITICAL findings",
     ["HIGH","CRITICAL","Total"],
     [image["legacy"][k] for k in
      ["HIGH","CRITICAL","total"]],
     [image["hardened"][k] for k in
      ["HIGH","CRITICAL","total"]],
     "evidence/docker/image-comparison.json")

bars(13,"analytics","kubernetes-cis",
     "Kubernetes CIS Benchmark Comparison",
     "Original versus audit-enabled cluster",
     ["PASS","FAIL","WARN"],
     [audit["before"][k] for k in ["PASS","FAIL","WARN"]],
     [audit["after"][k] for k in ["PASS","FAIL","WARN"]],
     "evidence/k8s/audit-benchmark-comparison.json")

bars(14,"analytics","kubescape-manifests",
     "Kubernetes Manifest Compliance",
     "NSA/CISA manifest scan; not whole-cluster compliance",
     ["Compliance score"],
     [manifest["legacy_compliance_score"]],
     [manifest["hardened_compliance_score"]],
     "evidence/k8s/manifest-comparison.json",
     "Score (%)")

bars(15,"analytics","iac-scanner-comparison",
     "Infrastructure Security Findings",
     "Scanner-specific counts; not deduplicated across tools",
     ["Checkov FAIL","Trivy FAIL","KICS HIGH","Conftest"],
     [iac["before"]["checkov"]["failed"],
      iac["before"]["trivy"]["failed"],
      iac["before"]["kics"]["HIGH"],
      iac["before"]["conftest_violations"]],
     [iac["after"]["checkov"]["failed"],
      iac["after"]["trivy"]["failed"],
      iac["after"]["kics"]["HIGH"],
      iac["after"]["conftest_violations"]],
     "evidence/iac/iac-comparison.json")

bars(16,"analytics","checkov-results",
     "Checkov Assessment Outcomes",
     "Passes, failures and justified suppressions",
     ["Passed","Failed","Skipped"],
     [iac["before"]["checkov"][k] for k in
      ["passed","failed","skipped"]],
     [iac["after"]["checkov"][k] for k in
      ["passed","failed","skipped"]],
     "evidence/iac/iac-comparison.json")

# ==================================================
# 17-24: SECURITY AND ASSURANCE
# ==================================================

cards(17,"security","host-controls",
      "Host Security Control Assurance",
      "Targeted configuration changes and residual exposure",
      [
          ("SSH root login","Disabled","Effective sshd configuration"),
          ("SSH attempts","4","Maximum authentication tries"),
          ("CIS remediations",len(host["remediated_rules"]),
           "Measured FAIL-to-PASS changes"),
          ("CIS regressions",len(host["regressed_rules"]),
           "No passing rules regressed"),
          ("IP forwarding","Retained","Documented risk exception"),
          ("Lynis index",host["lynis_after"]["hardening_index"],
           "Residual findings retained")
      ],
      "Host configuration and comparison evidence")

cards(18,"security","container-controls",
      "Container Runtime Assurance",
      "Verified hardened application settings",
      [
          ("Runtime identity","UID 101","Non-root application"),
          ("Root filesystem","Read-only","Writable tmpfs exceptions"),
          ("Capabilities","ALL dropped","Reduced privileges"),
          ("Privilege escalation","Blocked","No new privileges"),
          ("Memory limit","256 MiB","Runtime resource control"),
          ("Application health","HTTP 200","Verified local endpoint")
      ],
      "evidence/docker/app-hardened-inspect.json")

cards(19,"security","workload-controls",
      "Kubernetes Workload Assurance",
      "Restricted application deployment",
      [
          ("Pod Security","Restricted","Enforced namespace policy"),
          ("Ready replicas","2 / 2","Verified application"),
          ("Service account","Dedicated","Automatic token mount off"),
          ("Security context","Non-root","UID 101 / seccomp"),
          ("Network policies","2","Presence verified; enforcement untested"),
          ("Admission probe","Denied","Privileged workload rejected")
      ],
      "Kubernetes deployment and PSA evidence")

bars(20,"security","policy-enforcement",
     "Organizational Policy Enforcement",
     "Insecure baseline rejected; hardened input accepted",
     ["Terraform","Kubernetes"],
     [policy["terraform_baseline_violations"],
      policy["kubernetes_legacy_violations"]],
     [iac["after"]["conftest_violations"],
      policy["kubernetes_hardened_violations"]],
     "Policy baseline and IaC comparison JSON")

cards(21,"security","audit-controls",
      "Audit Logging Control Assurance",
      "Effective API server configuration",
      [
          ("Audit logging","Enabled","Live events captured"),
          ("Retention","30 days","Configured maximum age"),
          ("Backup rotation","10","Configured maximum backups"),
          ("Log size","100 MB","Configured rotation threshold"),
          ("API profiling","Disabled","CIS control 1.2.16"),
          ("Secret audit level","Metadata","Request/response bodies absent")
      ],
      "Audit API server manifest and Secret probe evidence")

cards(22,"security","risk-management",
      "Residual Risk and Exception Management",
      "Documented lab exceptions; no real CISO approval",
      [
          ("Risk register","17 entries","Owners and review dates"),
          ("Checkov suppressions",iac["after"]["checkov"]["skipped"],
           "RISK-004 and RISK-005"),
          ("Residual IaC failures",iac["after"]["checkov"]["failed"],
           "Monitoring and logging gaps"),
          ("Image CRITICAL",image["hardened"]["CRITICAL"],
           "Residual vulnerability exposure"),
          ("Kubernetes CIS FAIL",audit["after"]["FAIL"],
           "Audit cluster residual findings"),
          ("Network enforcement","Unverified","Production CNI test required")
      ],
      "evidence/iac/risk-register.md")

labels = list(summary["themes"])

bars(23,"security","theme-regression",
     "Control Theme Regression Gate",
     "Controlled kube-bench evidence substitution",
     [s.replace("-","\n") for s in labels],
     [summary["themes"][s]["fail"] for s in labels],
     [after["themes"][s]["fail"] for s in labels],
     "Audit comparison summary JSON files")

cards(24,"security","regression-testing",
      "Automated Regression Detection",
      "Six positive, negative and malformed-input tests",
      [
          ("Identical reports","Exit 0","Accepted"),
          ("Improved reports","Exit 0","Accepted"),
          ("Increased failures","Exit 1","Rejected"),
          ("Mixed improvement","Exit 1","Regression rejected"),
          ("Theme mismatch","Exit 2","Invalid input rejected"),
          ("Invalid counts","Exit 2","Invalid input rejected")
      ],
      "evidence/report/compare-unit-tests.txt")

# ==================================================
# 25-30: EXECUTIVE SUMMARIES
# ==================================================

cards(25,"summary","executive-dashboard",
      "Executive Security Dashboard",
      "Measured remediation outcomes",
      [
          ("Image findings reduction",
           f'{image["reduction_percent"]:.2f}%',
           "HIGH and CRITICAL"),
          ("Docker warning reduction",
           f'{docker["warning_reduction_percent"]:.2f}%',
           "CIS benchmark"),
          ("Kubernetes CIS reduction",
           f'{audit["failure_reduction_percent"]:.2f}%',
           "Audit challenge"),
          ("Manifest score",
           f'{manifest["hardened_compliance_score"]}%',
           "NSA/CISA manifest only"),
          ("IaC policy violations",
           iac["after"]["conftest_violations"],
           "Remediated Terraform plan"),
          ("Challenge validation",
           f'{challenge["passed"]}/10',
           "All acceptance checks passed")
      ],
      "Verified comparison and challenge evidence")

fig = figure("Remediation Effectiveness",
             "Relative reduction in each scanner's own findings")

names = ["OpenSCAP FAIL","Docker WARN",
         "Image HIGH/CRITICAL","Kubernetes CIS FAIL",
         "Checkov FAIL","Trivy IaC FAIL",
         "KICS HIGH","Terraform policy"]

pairs = [
    (host["scap_before"]["fail"],host["scap_after"]["fail"]),
    (docker["before"]["WARN"],docker["after"]["WARN"]),
    (image["legacy"]["total"],image["hardened"]["total"]),
    (audit["before"]["FAIL"],audit["after"]["FAIL"]),
    (iac["before"]["checkov"]["failed"],
     iac["after"]["checkov"]["failed"]),
    (iac["before"]["trivy"]["failed"],
     iac["after"]["trivy"]["failed"]),
    (iac["before"]["kics"]["HIGH"],
     iac["after"]["kics"]["HIGH"]),
    (iac["before"]["conftest_violations"],
     iac["after"]["conftest_violations"])
]

rates = [100*(b-a)/b for b,a in pairs]

ax = fig.add_axes([.23,.15,.69,.66])
rects = ax.barh(names,rates,color=GREEN)
ax.invert_yaxis()
ax.set_xlim(0,115)
ax.set_xlabel("Reduction (%)")
ax.bar_label(rects,
             labels=[f"{r:.1f}%" for r in rates],
             padding=5)
ax.grid(axis="x",alpha=.3)
ax.set_axisbelow(True)

save(fig,"summary",26,"remediation-effectiveness",
     "Remediation Effectiveness",
     "Host, Docker, Kubernetes and IaC comparison JSON")

cards(27,"summary","classification-coverage",
      "Compliance Mapping Coverage",
      "Classification improvement without altering findings",
      [
          ("Total records",mapping["total_findings"],
           "Normalized evidence"),
          ("Coverage before",
           f'{mapping["coverage_before_percent"]:.2f}%',
           "Original mapping"),
          ("Coverage after",
           f'{mapping["coverage_after_percent"]:.2f}%',
           "Refined mapping"),
          ("Unmapped before",mapping["unmapped_before"],
           "Original classification"),
          ("Unmapped after",mapping["unmapped_after"],
           "Remaining mapping gaps"),
          ("Newly classified",mapping["newly_classified"],
           "Original pass/fail totals retained")
      ],
      "evidence/report/classification-comparison.json")

fig = figure("Evidence Source Distribution",
             "Normalized records by scanner; mixed assessment scopes")

counts = Counter(r["source"] for r in findings)
names, values = zip(*counts.most_common())

ax = fig.add_axes([.20,.15,.72,.66])
rects = ax.barh(names,values,color=BLUE)
ax.invert_yaxis()
ax.bar_label(rects,padding=5)
ax.set_xlim(0,max(values)*1.15)
ax.set_xlabel("Normalized records")
ax.grid(axis="x",alpha=.3)
ax.set_axisbelow(True)

save(fig,"summary",28,"evidence-distribution",
     "Evidence Source Distribution",
     "evidence/report/findings.csv")

cards(29,"summary","challenge-results",
      "Challenge Completion Dashboard",
      "Kubernetes audit security and regression assurance",
      [
          ("Targeted CIS controls",
           f'{len(audit["targeted_controls_passed"]) if isinstance(audit["targeted_controls_passed"], list) else audit["targeted_controls_passed"]}/5',
           "All remediated"),
          ("CIS PASS",audit["after"]["PASS"],
           "Audit-enabled cluster"),
          ("CIS FAIL",audit["after"]["FAIL"],
           "Residual findings"),
          ("Benchmark regressions",len(audit["regressions"]),
           "No passing controls regressed"),
          ("Regression tests","6 / 6","All passed"),
          ("Challenge checks",
           f'{challenge["passed"]}/10',
           "All passed")
      ],
      "Audit benchmark and challenge validation JSON")

total_pass = sum(t["pass"] for t in summary["themes"].values())
total_fail = sum(t["fail"] for t in summary["themes"].values())

cards(30,"summary","project-deliverables",
      "Project Delivery and Assurance",
      "Final technical acceptance completed",
      [
          ("Compatible validator","34 / 34",
           "All validation checks passed"),
          ("Original validator","33 / 34",
           "Documented Checkov schema mismatch"),
          ("Challenge checks","10 / 10","Verified"),
          ("Normalized PASS",total_pass,
           "Mixed-source assessment records"),
          ("Normalized FAIL",total_fail,
           "Residual and historical findings"),
          ("Evidence sources",summary["evidence_sources"],
           "Consolidated reporting")
      ],
      "Final validation and consolidated summary")

# ==================================================
# VERIFY ALL GENERATED GRAPHICS
# ==================================================

assert len(catalog) == 30
assert {r["number"] for r in catalog} == set(range(1,31))

for record in catalog:
    path = ROOT / record["file"]

    with Image.open(path) as im:
        assert im.format == "PNG"
        assert im.size == (2560,1440), im.size
        im.verify()

    record["bytes"] = path.stat().st_size

(OUT / "catalog.json").write_text(
    json.dumps(catalog,indent=2)+"\n"
)

lines = [
    "# Cloud Security Portfolio",
    "",
    f"**Author: {AUTHOR}**",
    "",
    "Thirty evidence-driven architecture and assurance graphics.",
    "",
    "Quantitative results reflect the lab assessment scope.",
    "They do not constitute formal certification.",
    ""
]

for record in catalog:
    rel = Path(record["file"]).relative_to("portfolio")
    lines.extend([
        f'## {record["number"]:02d}. {record["title"]}',
        "",
        f'![{record["title"]}]({rel.as_posix()})',
        "",
        f'**Source:** {record["source"]}',
        ""
    ])

(OUT / "README.md").write_text("\n".join(lines))

print("\n==============================================")
print(" ALL 30 PORTFOLIO GRAPHICS GENERATED")
print(" ALL PNG FILES VERIFIED")
print(" RESOLUTION: 2560 x 1440")
print(" AUTHOR: Tariq Hussain")
print(" PORTFOLIO CATALOG GENERATED")
print("==============================================")

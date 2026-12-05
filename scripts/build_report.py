#!/usr/bin/env python3
"""Multi-standard security evidence reporting.
Author: Tariq Hussain
"""
import csv
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
EV = LAB / "evidence"
OUT = EV / "report"
NS = "http://checklists.nist.gov/xccdf/1.2"

def load_json(path):
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"WARNING: {path}: {exc}", file=sys.stderr)
        return None

def finding(source, layer, fid, title, severity, status):
    return {
        "source": source,
        "layer": layer,
        "id": str(fid),
        "title": " ".join(str(title or "").split())[:160],
        "severity": str(severity or "unknown").lower(),
        "status": status
    }

def parse_oscap(path):
    out = []
    root = ET.parse(path).getroot()
    titles = {
        r.get("id"): r.findtext(f"{{{NS}}}title", "")
        for r in root.iter(f"{{{NS}}}Rule")
    }
    for r in root.iter(f"{{{NS}}}rule-result"):
        status = r.findtext(f"{{{NS}}}result")
        if status in ("pass", "fail"):
            rid = r.get("idref")
            short = rid.replace(
                "xccdf_org.ssgproject.content_rule_", "")
            out.append(finding(
                "openscap", "host", short,
                titles.get(rid, short),
                r.get("severity"), status.upper()))
    return out

def parse_lynis(path):
    out = []
    for line in path.read_text(errors="ignore").splitlines():
        if line.startswith(("warning[]=", "suggestion[]=")):
            kind, value = line.split("=", 1)
            parts = value.split("|")
            out.append(finding(
                "lynis", "host", parts[0],
                parts[1] if len(parts) > 1 else "",
                "high" if kind.startswith("warning") else "low",
                "FAIL"))
    return out

def parse_docker_bench(path):
    out = []
    data = load_json(path) or {}
    for section in data.get("tests", []):
        for r in section.get("results", []):
            if r.get("result") in ("PASS", "WARN"):
                out.append(finding(
                    "docker-bench", "container",
                    r.get("id"), r.get("desc"), "medium",
                    "PASS" if r["result"] == "PASS" else "FAIL"))
    return out

def parse_kube_bench(path):
    out = []
    data = load_json(path) or {}
    for ctl in data.get("Controls", []):
        for grp in ctl.get("tests", []):
            for r in grp.get("results", []):
                if r.get("status") in ("PASS", "FAIL"):
                    out.append(finding(
                        "kube-bench", "kubernetes",
                        r.get("test_number"),
                        r.get("test_desc"), "medium",
                        r["status"]))
    return out

def parse_kubescape(path):
    out = []
    data = load_json(path) or {}
    controls = (data.get("summaryDetails") or {}).get("controls") or {}
    if isinstance(controls, list):
        controls = [
            (c.get("controlID", c.get("id", "")), c)
            for c in controls
        ]
    else:
        controls = controls.items()
    for cid, c in controls:
        status = (
            c.get("status")
            or (c.get("statusInfo") or {}).get("status")
            or ""
        ).lower()
        if status not in ("passed", "failed"):
            continue
        factor = float(c.get("scoreFactor") or 0)
        severity = "high" if factor >= 7 else (
            "medium" if factor >= 4 else "low")
        out.append(finding(
            "kubescape", "kubernetes", cid,
            c.get("name") or c.get("controlName"),
            severity,
            "PASS" if status == "passed" else "FAIL"))
    return out

def parse_checkov(path):
    out = []
    data = load_json(path) or {}
    for rep in data if isinstance(data, list) else [data]:
        for key, status in (
            ("passed_checks", "PASS"),
            ("failed_checks", "FAIL")
        ):
            for c in rep.get("results", {}).get(key, []):
                out.append(finding(
                    "checkov", "iac", c.get("check_id"),
                    f'{c.get("check_name")} [{c.get("resource")}]',
                    c.get("severity"), status))
    return out

def parse_trivy_config(path):
    out = []
    data = load_json(path) or {}
    for r in data.get("Results") or []:
        for m in r.get("Misconfigurations") or []:
            if m.get("Status") not in ("PASS", "FAIL"):
                continue
            out.append(finding(
                "trivy", "iac", m.get("ID"),
                f'{m.get("Title")} [{r.get("Target")}]',
                m.get("Severity"), m["Status"]))
    return out

def parse_kics(path):
    out = []
    data = load_json(path) or {}
    for q in data.get("queries") or []:
        if q.get("severity") in ("INFO", "TRACE"):
            continue
        for f in q.get("files") or []:
            out.append(finding(
                "kics", "iac", q.get("query_id", "")[:8],
                f'{q.get("query_name")} '
                f'[{f.get("resource_type", "")}.'
                f'{f.get("resource_name", "")}]',
                q.get("severity"), "FAIL"))
    return out

def parse_conftest(path, layer):
    out = []
    data = load_json(path) or []
    for r in data:
        for fl in r.get("failures") or []:
            out.append(finding(
                "conftest", layer, "org-policy",
                fl.get("msg"), "high", "FAIL"))
    return out

def classify(f, themes):
    text = f'{f["id"]} {f["title"]}'
    for theme in themes:
        for pattern in theme["patterns"]:
            if re.search(pattern, text, re.IGNORECASE):
                return theme["id"]
    return "unmapped"

def theme_status(passed, failed):
    if passed == 0 and failed == 0:
        return "No evidence"
    if failed == 0:
        return "Compliant"
    if passed == 0:
        return "Gap"
    return "Partial"

def collect():
    sources = [
        parse_oscap(EV / "host/oscap-after.xml"),
        parse_lynis(EV / "host/lynis-after.dat"),
        parse_docker_bench(EV / "docker/bench-after.log.json"),
        parse_kube_bench(EV / "k8s/kube-bench.json"),
        parse_kubescape(EV / "k8s/kubescape-cluster-nsa.json"),
        parse_checkov(EV / "iac/checkov-after.json"),
        parse_trivy_config(EV / "iac/trivy-config-after.json"),
        parse_kics(EV / "iac/kics-after.json"),
        parse_conftest(EV / "iac/conftest-after.json", "iac"),
        parse_conftest(EV / "k8s/conftest-k8s.json", "kubernetes")
    ]
    return (
        [f for group in sources for f in group],
        sum(1 for g in sources if g)
    )

def main():
    mapping = json.loads(
        (LAB / "scripts/mapping.json").read_text())
    themes = mapping["themes"]
    findings, n_sources = collect()

    for f in findings:
        f["theme"] = classify(f, themes)

    OUT.mkdir(parents=True, exist_ok=True)

    with (OUT / "findings.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=[
            "source", "layer", "id", "title",
            "severity", "status", "theme"])
        w.writeheader()
        w.writerows(findings)

    stats = defaultdict(lambda: {
        "PASS": 0, "FAIL": 0,
        "layers": defaultdict(int)
    })

    for f in findings:
        s = stats[f["theme"]]
        s[f["status"]] += 1
        if f["status"] == "FAIL":
            s["layers"][f["layer"]] += 1

    summary = {
        "author": "Tariq Hussain",
        "generated": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(findings),
        "evidence_sources": n_sources,
        "themes": {}
    }

    md = [
        "# Acme Payments - Multi-Standard Control Matrix",
        "",
        "Author: Tariq Hussain",
        "",
        f"Generated: {summary['generated']}",
        f"Findings analysed: {len(findings)} from {n_sources} evidence files",
        "",
        "Framework mappings are indicative.",
        "Evidence includes historical Kubernetes baseline findings.",
        "Theme status does not establish formal certification.",
        "",
        "| Theme | CIS | NIST 800-53 r5 | CSA CCM v4 | Pass | Fail | Fails by layer | Status |",
        "|---|---|---|---|---|---|---|---|"
    ]

    print(f"Collected {len(findings)} findings from {n_sources} evidence files")
    print(f"{'theme':<22}{'pass':>6}{'fail':>6}  status")

    for t in themes + [{
        "id": "unmapped", "name": "Unmapped",
        "cis": [], "nist": [], "ccm": []
    }]:
        s = stats[t["id"]]
        status = theme_status(s["PASS"], s["FAIL"])
        layers = ", ".join(
            f"{k}:{v}" for k, v in sorted(s["layers"].items())
        ) or "-"
        summary["themes"][t["id"]] = {
            "pass": s["PASS"],
            "fail": s["FAIL"],
            "status": status
        }
        md.append(
            f"| {t['name']} | {'; '.join(t['cis'])} | "
            f"{', '.join(t['nist'])} | {', '.join(t['ccm'])} | "
            f"{s['PASS']} | {s['FAIL']} | {layers} | {status} |"
        )
        print(f"{t['id']:<22}{s['PASS']:>6}{s['FAIL']:>6}  {status}")

    high = [
        f for f in findings
        if f["status"] == "FAIL"
        and f["severity"] in ("high", "critical")
    ]

    md += [
        "",
        "## Open high/critical findings (max 25)",
        "",
        "| Source | Layer | ID | Title | Theme |",
        "|---|---|---|---|---|"
    ]

    for f in high[:25]:
        title = f["title"].replace("|", "\\|")
        md.append(
            f"| {f['source']} | {f['layer']} | "
            f"{f['id']} | {title} | {f['theme']} |")

    (OUT / "control-matrix.md").write_text("\n".join(md) + "\n")
    (OUT / "summary.json").write_text(
        json.dumps(summary, indent=2) + "\n")

    print("PASS: Three consolidated reports generated")

def compare_reports(before_path, after_path):
    before = json.loads(Path(before_path).read_text())
    after = json.loads(Path(after_path).read_text())

    old = before["themes"]
    new = after["themes"]

    if set(old) != set(new):
        print("ERROR: Summary theme sets differ", file=sys.stderr)
        return 2

    print(f"{'Theme':<24}{'Before':>8}{'After':>8}{'Delta':>8}")
    print("-" * 48)

    regressions = []

    for theme in sorted(old):
        b = old[theme]["fail"]
        a = new[theme]["fail"]

        if not all(type(v) is int and v >= 0 for v in (b, a)):
            print("ERROR: Invalid failure count", file=sys.stderr)
            return 2

        delta = a - b

        print(f"{theme:<24}{b:>8}{a:>8}{delta:>+8}")

        if delta > 0:
            regressions.append(theme)

    if regressions:
        print("FAIL: Regression detected in " + ", ".join(regressions))
        return 1

    print("PASS: No theme failure count increased")
    return 0


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="Multi-standard security assessment reporting"
    )

    parser.add_argument(
        "--compare",
        nargs=2,
        metavar=("BEFORE", "AFTER"),
        help="Compare summary JSON files and detect regressions"
    )

    args = parser.parse_args()

    if args.compare:
        try:
            sys.exit(compare_reports(*args.compare))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            sys.exit(2)

    main()

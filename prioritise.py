"""Vulnerability prioritiser - step 1: load a scan export and summarise it.

Run it with:
    python3 prioritise.py data/sample_scan.csv
"""

import csv  # Python's built-in module for reading CSV files
import sys  # gives us access to the command-line arguments
from collections import Counter  # counts how many times each value appears


def load_findings(path):
    """Read the scan CSV and return a list of findings (one dictionary per row)."""
    findings = []
    with open(path, newline="", encoding="utf-8") as f:
        # DictReader uses the header row, so each row becomes e.g.
        # {"IP": "192.0.2.10", "CVE ID": "CVE-2021-44228", "Severity": "5", ...}
        for row in csv.DictReader(f):
            # Everything in a CSV is text, so convert the number columns.
            row["Severity"] = int(row["Severity"])
            row["Asset Criticality"] = int(row["Asset Criticality"])
            row["CVSS3.1 Base"] = float(row["CVSS3.1 Base"])
            findings.append(row)
    return findings


def summarise(findings):
    """Print a quick overview of the scan."""
    # Only still-open findings matter for prioritisation.
    active = [f for f in findings if f["Status"] == "Active"]
    hosts = {f["DNS"] for f in active}  # a set keeps each host only once

    print(f"Findings in file : {len(findings)}")
    print(f"Active findings  : {len(active)}")
    print(f"Affected hosts   : {len(hosts)}")
    
    print("\nActive findings by Qualys severity:")
    by_severity = Counter(f["Severity"] for f in active)
    for severity in sorted(by_severity, reverse=True):  # 5 first
        print(f"  Severity {severity}: {by_severity[severity]}")

    print("\nActive findings by environment:")
    by_env = Counter(f["Environment"] for f in active)
    for env in sorted(by_env,):  # 5 first
        print(f"    {env}: {by_env[env]}")

    print("\nTop 5 by CVSS score (the 'traditional' way to prioritise):")
    top = sorted(active, key=lambda f: f["CVSS3.1 Base"], reverse=True)[:5]
    for f in top:
        print(f"  {f['CVSS3.1 Base']:>4}  {f['CVE ID']:<15} {f['DNS']}")


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 prioritise.py <scan.csv>")
        sys.exit(1)
    findings = load_findings(sys.argv[1])
    summarise(findings)


# This line means "only run main() when the file is run directly".
if __name__ == "__main__":
    main()

"""Vulnerability prioritiser.

Step 1: load a scan export and summarise it.
Step 2: flag findings on CISA's Known Exploited Vulnerabilities (KEV) list.
Step 3: add EPSS scores (how likely each CVE is to be exploited in the next 30 days).

Run it with:
    python3 prioritise.py data/sample_scan.csv
"""

import csv  # Python's built-in module for reading CSV files
import gzip  # opens .gz (compressed) files, the format EPSS comes in
import json  # reads JSON, the format the KEV list comes in
import os  # file and folder tools (does a file exist? how old is it?)
import sys  # gives us access to the command-line arguments
import time  # the current time, to work out how old the KEV copy is
import urllib.request  # downloads files from the internet
from collections import Counter  # counts how many times each value appears

# CISA's official, public feed of vulnerabilities attackers are exploiting.
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# We keep a local copy, so the whole list is downloaded in one go and every
# match happens on this machine: no CVE from the scan is ever sent anywhere.
KEV_FILE = "data/cache/kev.json"
# FIRST.org's EPSS scores for every published CVE (about 300,000), one compressed CSV.
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
EPSS_FILE = "data/cache/epss.csv.gz"
ONE_DAY = 24 * 60 * 60  # in seconds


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


def download(url, path, name):
    """Download a file, unless our copy is less than a day old.

    One function used for both KEV and EPSS: write it once, call it twice.
    """
    if os.path.exists(path) and time.time() - os.path.getmtime(path) < ONE_DAY:
        return  # recent copy already on disk, nothing to do
    print(f"Downloading {name}...")
    os.makedirs(os.path.dirname(path), exist_ok=True)  # create data/cache/
    urllib.request.urlretrieve(url, path)


def load_kev():
    """Return a dictionary of KEV entries, looked up by CVE ID."""
    with open(KEV_FILE, encoding="utf-8") as f:
        data = json.load(f)  # turns the JSON text into Python lists and dictionaries
    print(f"KEV catalogue version {data['catalogVersion']}: {data['count']} exploited CVEs")
    # Build {"CVE-2021-44228": {...details...}, ...} so we can look up any CVE instantly.
    return {entry["cveID"]: entry for entry in data["vulnerabilities"]}


def add_kev(findings, kev):
    """Add KEV columns to every finding."""
    for f in findings:
        entry = kev.get(f["CVE ID"])  # .get() returns None if the CVE isn't on the list
        f["On KEV"] = entry is not None  # True or False
        f["KEV Date Added"] = entry["dateAdded"] if entry else ""
        f["Ransomware Use"] = entry["knownRansomwareCampaignUse"] if entry else ""


def load_epss():
    """Return a dictionary of EPSS scores, looked up by CVE ID."""
    scores = {}
    # "rt" = read as text; gzip un-compresses the file as it reads it.
    with gzip.open(EPSS_FILE, "rt", encoding="utf-8") as f:
        first_line = f.readline()  # e.g. "#model_version:v2026.06.15,score_date:2026-12-15T12:00:21Z"
        score_date = first_line.split("score_date:")[1][:10]  # keep just "2026-12-15"
        for row in csv.DictReader(f):  # the rest is a normal CSV: cve,epss,percentile
            scores[row["cve"]] = float(row["epss"])
    print(f"EPSS scores dated {score_date}: {len(scores)} CVEs")
    return scores


def add_epss(findings, epss):
    """Add an EPSS column: a probability from 0.0 (unlikely) to 1.0 (almost certain)."""
    for f in findings:
        f["EPSS"] = epss.get(f["CVE ID"], 0.0)  # 0.0 if the CVE has no score yet


def summarise(findings):
    """Print a quick overview of the scan."""
    # Only still-open findings matter for prioritisation.
    active = [f for f in findings if f["Status"] == "Active"]
    hosts = {f["DNS"] for f in active}  # a set keeps each host only once

    print(f"Findings in file : {len(findings)}")
    print(f"Active findings  : {len(active)}")
    print(f"Affected hosts   : {len(hosts)}")
    high_epss = [f for f in active if f["EPSS"] >= 0.9]
    print(f"EPSS 90% or more : {len(high_epss)}")
    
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

    print("\nOn CISA KEV - attackers are exploiting these right now:")
    on_kev = [f for f in active if f["On KEV"]]
    print(f"  {len(on_kev)} of {len(active)} active findings")
    kev_prod = [f for f in on_kev if f["Environment"] == "Production"]
    print(f"  In Production: {len(kev_prod)}")
    
    for f in sorted(on_kev, key=lambda f: f["CVSS3.1 Base"], reverse=True):
        ransomware = "  RANSOMWARE" if f["Ransomware Use"] == "Known" else ""
        print(f"  {f['CVSS3.1 Base']:>4}  {f['CVE ID']:<15} {f['DNS']}  {f['Title']}{ransomware}")

    print("\nNOT on KEV, ranked by EPSS (chance of exploitation in the next 30 days):")
    not_kev = [f for f in active if not f["On KEV"]]
    for f in sorted(not_kev, key=lambda f: f["EPSS"], reverse=True):
        print(f"  EPSS {f['EPSS']:>6.1%}  CVSS {f['CVSS3.1 Base']:>4}  {f['CVE ID']:<15} {f['DNS']}  {f['Title']}")


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 prioritise.py <scan.csv>")
        sys.exit(1)
    findings = load_findings(sys.argv[1])
    download(KEV_URL, KEV_FILE, "the CISA KEV list")
    kev = load_kev()
    add_kev(findings, kev)
    download(EPSS_URL, EPSS_FILE, "EPSS scores")
    epss = load_epss()
    add_epss(findings, epss)
    summarise(findings)


# This line means "only run main() when the file is run directly".
if __name__ == "__main__":
    main()

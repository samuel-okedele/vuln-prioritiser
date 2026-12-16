# vuln-prioritiser

**Turns a vulnerability scan export into a ranked fix list, based on real-world risk rather than CVSS alone.**

Vulnerability teams often face hundreds of findings rated "critical". Sorting by CVSS or scanner severity produces long ties and puts theoretical risk ahead of real attacks. This tool combines five signals into one 0–100 risk score, a priority (P1–P4) and a fix-by date:

| Signal | Question it answers | Source |
|---|---|---|
| **CISA KEV** | Is it being exploited right now? Is it used in ransomware? | [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| **EPSS** | How likely is exploitation in the next 30 days? | [FIRST EPSS](https://www.first.org/epss/) |
| **CVSS** | How bad could it be? | The scan export |
| **Asset criticality** | How much does this server matter? | The scan export |
| **Environment** | Production or test? | The scan export |

## What it shows

On the sample data, ranking by CVSS alone would put an unexploited curl flaw (CVSS 9.8) ahead of an actively exploited sudo flaw (CVSS 7.8), and would rank a test server level with the domain controller. The risk score fixes both:

```
 #  Pri Score  Fix in  KEV   EPSS CVSS Crit  Host           Env  CVE
 1  P1    100    3 d  Yes 100.0% 10.0    5  web-prod-01    Prod CVE-2021-44228
 4  P1    100    3 d  Yes  99.4% 10.0    5  dc-01          Prod CVE-2020-1472
15  P1     85    3 d  Yes 100.0%  7.8    4  web-prod-03    Prod CVE-2021-3156    <- exploited 7.8: P1
18  P2     62   14 d  Yes 100.0% 10.0    2  dev-web-01     Test CVE-2021-44228   <- test server: P2
23  P3     40   30 d  -    99.9%  3.7    2  old-intranet   Prod CVE-2015-4000    <- low CVSS, high EPSS
25  P4     25   90 d  -    78.3%  9.8    1  dev-app-01     Test CVE-2023-38545   <- CVSS 9.8, not exploited
```

It also saves the full list to `output/fix_list_<date>.csv`, with a due date and an **Overdue** flag for each finding (the SLA clock starts at *First Detected*).

## How to run it

Needs Python 3.9 or later. No extra packages: it uses only the Python standard library.

```bash
git clone https://github.com/samuel-okedele/vuln-prioritiser.git
cd vuln-prioritiser
python3 prioritise.py data/sample_scan.csv
```

Run the tests:

```bash
python3 -m unittest -v
```

## How the score works

Points out of 100, added up per finding:

| Signal | Points |
|---|---|
| On CISA KEV | 35 |
| KEV says ransomware use is known | +10 |
| EPSS (0–1) | up to 25 |
| CVSS (0–10) | up to 15 |
| Asset criticality (1–5) | up to 10 |
| Production server | +5 |

Findings on **Test** servers keep 70% of their score. Then:

| Score | Priority | Fix within |
|---|---|---|
| 70+ | P1 | 3 days |
| 50–69 | P2 | 14 days |
| 30–49 | P3 | 30 days |
| under 30 | P4 | 90 days |

The weights and bands are constants at the top of `prioritise.py`, so they can be tuned to an organisation's own risk appetite and SLAs. They are a reasonable starting point, not an industry standard.

## Data handling

- **KEV and EPSS are downloaded in bulk** (one file each, cached in `data/cache/` for a day) and matched locally. No CVE or asset from the scan is ever sent to an outside service.
- **`.gitignore` blocks real scan data** (`data/real/`, `*.real.csv`) and generated reports (`output/`) from being committed.

## About the sample data

`data/sample_scan.csv` is **made up**. The CVE IDs and titles are real, well-known vulnerabilities, but the hosts, IPs (from the RFC 5737 documentation ranges) and dates are fictional. The CVSS values are illustrative and have not been checked against NVD. Because the sample uses famous CVEs, far more of it is on KEV and has a high EPSS than a real scan would.

The input columns follow a typical scanner CSV export: `IP, DNS, OS, Environment, Asset Criticality, Title, Severity, CVE ID, CVSS3.1 Base, First Detected, Last Detected, Status`.

## Ideas for later

- Pull findings straight from a scanner's API instead of a CSV export
- Use KEV's due dates and add internet exposure as a signal
- An HTML or chart summary for management reporting

## Author

Samuel Okedele, built as a hands-on project while learning Python.

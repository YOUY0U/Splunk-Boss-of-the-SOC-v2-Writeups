<p align="center">
  <img src="assets/boss-of-the-soc-v2-logo.png" alt="Boss of the SOC 2017 logo" width="260">
</p>

# Splunk Boss of the SOC v2 — Investigation Writeups

<p align="center">
  <a href="https://www.splunk.com/">
    <img src="https://img.shields.io/badge/SIEM-Splunk-65A637?logo=splunk&logoColor=white" alt="SIEM Splunk">
  </a>
  <a href="#">
    <img src="https://img.shields.io/badge/Dataset-BOTS%20v2-0E7490" alt="Dataset BOTS v2">
  </a>
  <a href="#">
    <img src="https://img.shields.io/badge/Completed%20series-5-2DA44E" alt="5 completed series">
  </a>
  <a href="#">
    <img src="https://img.shields.io/badge/Questions-49-0969DA" alt="49 questions">
  </a>
</p>

This repository documents my investigations of **Splunk Boss of the SOC version 2 (2017)**.

It currently covers five investigation tracks:

1. **Insider Activity** — Amber Turing's communications with a competitor, sensitive attachment transfer, personal email use, and TOR installation.
2. **Brewertalk Web Compromise** — web vulnerability scanning, SQL injection, credential recovery, XSS, CSRF token theft, and unauthorized administrator creation.
3. **macOS Ransomware** — torrent delivery, BitTorrent traffic, USB transfer, file encryption, malware enrichment, process analysis, and dynamic DNS command and control.
4. **Taedonggang Intrusion** — password-protected spearphishing, PowerShell Empire execution, DNS exfiltration, Scheduled Task persistence, and FTP exfiltration.
5. **Frothly Store Fraud** — clickstream correlation, high-value order analysis, account clustering, coupon abuse, password reuse, and suspicious login diversity.

> The Splunk interface shown in some screenshots may be configured in French, but all investigation notes and documentation are written in English.

## Contents

| Series | Focus | Questions | Writeup |
|---|---|---:|---|
| 100 | Insider activity, SMTP analysis, Base64 decoding, Sysmon, and TOR | 6 | [Read Series 100](docs/series-100-insider-activity.md) |
| 200 | Web scanning, SQL injection, password recovery, XSS, and CSRF | 9 | [Read Series 200](docs/series-200-brewertalk-compromise.md) |
| 300 | macOS ransomware, USB telemetry, malware enrichment, and C2 analysis | 12 | [Read Series 300](docs/series-300-macos-ransomware.md) |
| 400 | spearphishing, PowerShell Empire, DNS exfiltration, persistence, and FTP exfiltration | 12 | [Read Series 400](docs/series-400-taedonggang-intrusion.md) |
| 500 | Magento clickstreams, account correlation, high-value orders, coupon abuse, and fraud analytics | 10 | [Read Series 500](docs/series-500-store-fraud-analysis.md) |

Additional resources:

- [Incident summary and indicators](docs/incident-summary.md)
- [MITRE ATT&CK mapping](docs/mitre-attack-mapping.md)

## Skills Demonstrated

- Splunk Search Processing Language (SPL).
- HTTP and SMTP stream analysis.
- Windows Sysmon process investigation.
- Base64 decoding and artifact inspection.
- Web vulnerability scanner identification.
- Error-based SQL injection analysis.
- Password hash verification using a supplied dictionary.
- Cross-Site Scripting and CSRF investigation.
- Investigation pivots across users, IP addresses, domains, URIs, cookies, email attachments, and process paths.
- macOS file-event and process-table analysis.
- USB vendor identification and time correlation.
- Malware hash enrichment with VirusTotal and Hybrid Analysis.
- Ransomware timeline reconstruction and Unix timestamp conversion.
- Dynamic DNS and command-and-control infrastructure analysis.
- Spearphishing email, MIME, and attachment extraction.
- Offline artifact recovery from Base64-encoded MIME parts.
- Document metadata inspection and sandbox-based content review.
- DNS exfiltration analysis with custom Shannon entropy calculation.
- Scheduled Task persistence and registry-resident PowerShell payload decoding.
- FTP exfiltration reconstruction from throughput strings.
- Magento clickstream correlation using cookies and form keys.
- Nested HTTP and JSON field extraction with regular expressions.
- E-commerce account clustering, high-value-order analysis, and address reuse detection.
- Coupon abuse, password reuse, and suspicious login diversity analysis.
- MITRE ATT&CK mapping with clear confidence notes.

## Repository Structure

```text
Splunk-Boss-of-the-SOC-v2-Writeups/
├── README.md
├── assets/
│   ├── boss-of-the-soc-v2-logo.png
│   ├── series-100/          # Supporting screenshots for Series 100
│   ├── series-200/          # Supporting screenshots for Series 200
│   ├── series-300/          # Supporting screenshots for Series 300
│   ├── series-400/          # Supporting screenshots for Series 400
│   └── series-500/          # Supporting screenshots for Series 500
└── docs/
    ├── series-100-insider-activity.md
    ├── series-200-brewertalk-compromise.md
    ├── series-300-macos-ransomware.md
    ├── series-400-taedonggang-intrusion.md
    ├── series-500-store-fraud-analysis.md
    ├── incident-summary.md
    └── mitre-attack-mapping.md
```

## Environment

The searches assume that the BOTS v2 events are indexed under:

```spl
index=botsv2
```

Select **All time** while working through the historical dataset unless a question requires a narrower time range.

The original dataset and installation information are available from the [official Splunk BOTSv2 repository](https://github.com/splunk/botsv2).

## Disclaimer

The IP addresses, domains, usernames, passwords, cookies, and other artifacts documented here come from a historical security training environment. They are retained as investigation evidence and should not be treated as current indicators of compromise.

The BOTS v2 dataset is not redistributed in this repository.

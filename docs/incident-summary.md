# Incident Summary and Indicators

## Executive Summary

The completed BOTS v2 Series 100, 200, 300, 400, and 500 investigations cover five distinct security concerns:

- **Potential insider activity:** Amber Turing contacted a competitor, transferred a potentially sensitive document, disclosed a personal email address in encoded correspondence, and installed TOR Browser.
- **Web application compromise:** An external system scanned `www.brewertalk.com`, exploited `/member.php` with error-based SQL injection, recovered credential material, participated in an XSS/CSRF chain, and created an unauthorized administrator account.
- **macOS ransomware incident:** Mallory's system received torrent-related content, malware was transferred through USB, files were encrypted within 132 seconds of the malicious application being written to disk, and the payload communicated through dynamic DNS infrastructure.
- **Taedonggang intrusion:** Frothly received a password-protected spearphishing attachment that led to PowerShell Empire execution, DNS and FTP-based exfiltration, and persistence through Scheduled Tasks backed by a registry-resident payload.
- **Frothly store fraud:** HTTP clickstream analysis exposed high-value-order account clusters, reused addresses and passwords, machine-generated accounts, coupon testing, and highly diverse login origins.

## Series 100 — Insider Activity

### Key Entities

| Type | Value | Relevance |
|---|---|---|
| Internal user | Amber Turing | Subject of the insider-risk investigation |
| Corporate email | `aturing@froth.ly` | Amber's Frothly email address |
| Personal email | `ambersthebest@yeastiebeastie.com` | Disclosed in a decoded message |
| Competitor domain | `berkbeer.com` | Website visited by Amber |
| Competitor CEO | Martin Berk | Initial external contact |
| Competitor employee | `hbernhard@berkbeer.com` | Subsequent external contact |
| Attachment | `Saccharomyces_cerevisiae_patent.docx` | File sent to the competitor |
| Software | TOR Browser `7.0.4` | Installed by Amber |

### Assessment

The combination of competitor contact, attachment transfer, personal-channel disclosure, and privacy software installation warrants an insider-risk review. The dataset alone establishes the observed technical activity; business intent and authorization would require additional context.

## Series 200 — Brewertalk Compromise

### Key Indicators and Artifacts

| Type | Value | Relevance |
|---|---|---|
| Target domain | `www.brewertalk.com` | Compromised web application |
| Target IP | `52.42.208.228` | Public address of the web server |
| Source IP | `45.77.65.211` | Scanner and SQL injection source |
| Target path | `/member.php` | SQL injection target |
| SQL function | `updatexml` | Used for error-based data extraction |
| Frank Ester salt | `gGsxysZL` | Credential material disclosed by SQL injection |
| `btun` salt | `tlX7cQPE` | Credential material disclosed by SQL injection |
| `btun` hash | `f91904c1dd2723d5911eeba409cc0d14` | Password hash recovered from the application |
| Recovered password | `123456` | Dictionary match for `btun` |
| Cookie value | `1502408189` | Sent by Kevin's browser during XSS-related activity |
| Anti-CSRF token | `1bc3eab741900ab25c98eee86bf20feb` | Stolen and reused |
| Malicious username | `kIagerfield` | Unauthorized administrator account |
| Malicious password | `beer_lulz` | Password submitted during account creation |
| Assigned group | `usergroup=4` | Administrator group assignment |

### Attack Chain

```text
Web vulnerability scan
        ↓
Targeted requests to /member.php
        ↓
Error-based SQL injection using updatexml
        ↓
Credential salt and hash disclosure
        ↓
Password recovery with supplied dictionary
        ↓
XSS-related cookie disclosure
        ↓
Anti-CSRF token theft and reuse
        ↓
Unauthorized administrator account creation
```


## Series 300 — macOS Ransomware

### Key Indicators and Artifacts

| Type | Value | Relevance |
|---|---|---|
| Affected host | `MACLORY-AIR13` | Host containing the encrypted PowerPoint and ransomware timeline |
| Malware-analysis host | `kutekitten` | Host used for USB, file-hash, and process investigation |
| Encrypted presentation | `Frothly_marketing_campaign_Q317.pptx.crypt` | Critical PowerPoint modified by ransomware |
| Torrent attachment | `GoT.S7E2.BOTS.BOTS.BOTS.mkv.torrent` | Game of Thrones torrent delivered through SMTP |
| Episode | `S07E02 — Stormborn` | Content referenced by the torrent |
| Suspect IP | `5.39.93.112` | Address associated with BitTorrent traffic |
| Network application | `bittorrent` | Protocol classification for the suspect-IP traffic |
| Malicious application | `Office 2016 Patcher.app` | Executable written to disk before encryption |
| Encryption time | `2017-08-18 14:50:22 PDT` | Time derived from `columns.ctime` |
| Time to encryption | `132 seconds` | Delay between application creation and first encrypted file |
| USB vendor ID | `058f` | USB mass-storage vendor identifier |
| USB vendor | `Alcor Micro Corp.` | Vendor associated with ID `058f` |
| Suspicious file | `Important_HR_INFO_for_mkraeusen` | Malware artifact used for hash enrichment |
| SHA-256 | `befa9bfe488244c64db096522b4fad73fc01ea8c4cd0323f1cbdee81ba008271` | Malware identifier |
| Programming language | `Perl` | File type identified through external enrichment |
| First seen | `2017-01-17` | VirusTotal first-seen date |
| Process name | `java` | Runtime process name observed in the process table |
| C2 domain | `eidk.duckdns.org` | First dynamic DNS destination alphabetically |
| C2 domain | `eidk.hopto.org` | Second dynamic DNS destination alphabetically |

### Incident Chain

```text
Torrent attachment and BitTorrent traffic
        ↓
USB mass-storage device connected
        ↓
Office 2016 Patcher.app created
        ↓
Files encrypted with .crypt after 132 seconds
        ↓
SHA-256 enriched through malware-analysis services
        ↓
Perl payload observed as java
        ↓
Dynamic DNS C2 domains identified
```

### Assessment

The evidence links the creation of a suspicious application to rapid local file encryption. USB telemetry supports removable-media delivery, while malware enrichment identifies a Perl-based payload and dynamic DNS command-and-control destinations. The data should be treated as a historical training incident, but the investigative workflow is directly applicable to modern ransomware triage.



## Series 400 — Taedonggang Intrusion

### Key Indicators and Artifacts

| Type | Value | Relevance |
|---|---|---|
| Spearphishing attachment | `invoice.zip` | Password-protected archive sent to Frothly |
| ZIP password | `912345678` | Password included in the phishing email |
| Known C2 IP | `45.77.65.211` | Known Taedonggang-controlled infrastructure |
| Majority SSL issuer | `C = US` | Most common SSL issuer value used by the infrastructure |
| Shared destination IP | `160.153.91.7` | Common destination observed from two affected workstations |
| Associated domain | `hildegardsfarm.com` | Domain tied to the shared destination IP and DNS exfiltration |
| Unusual downloaded file | `나는_데이비드를_사랑한다.hwp` | HWP document retrieved through FTP |
| Document recovered from ZIP | `invoice.doc` | Malicious document found inside the spearphish archive |
| Metadata author | `Ryan Kovar` | Person implicated in the document metadata |
| In-document text | `CyberEastEgg` | Text discovered inside the recovered document |
| DNS exfiltration entropy | `3.6` | Truncated average Shannon entropy of exfiltrated subdomains |
| Persistence webpage | `process.php` | URI contacted by the Scheduled Task payload |
| Additional infrastructure | `104.238.159.19` | Taedonggang-controlled server found by certificate pivoting |
| Final FTP exfiltration bytes | `1394847505` | Official BOTSv2 answer for the last mostly successful exfiltration attempt |

### Incident Chain

```text
Password-protected phishing email
        ↓
ZIP attachment decoded and document recovered
        ↓
PowerShell Empire execution
        ↓
SSL-backed C2 communications
        ↓
DNS exfiltration to hildegardsfarm.com
        ↓
Scheduled Task persistence via registry payload
        ↓
Large-scale FTP exfiltration
```

### Assessment

The Series 400 evidence shows a full intrusion workflow that starts with phishing and progresses into malware execution, covert command-and-control, persistence, and multiple exfiltration methods. The combination of SMTP, DNS, registry, process, threat, and FTP evidence makes this series particularly useful for end-to-end DFIR practice.



## Series 500 - Frothly Store Fraud

### Key Indicators and Artifacts

| Type | Value | Relevance |
|---|---|---|
| First observed session key | `1wh9Q17oUbnJUqxR` | Stable `form_key` associated with `dberry398@mail.com` |
| High-value-order users | `7` | Distinct users linked to orders of at least $1,000 |
| Profile-edit user | `bkildcare@yandex.com` | Edited a profile before a $1,552 order in the same clickstream |
| Reused shipping street | `200 Franklin St` | Most common cross-account shipping address under mismatched-address conditions |
| Generated-account domain | `elude.in` | Domain used by sequential `Worthy` usernames |
| Most diverse login user | `Tom2014@msn.com` | Five distinct IP/User-Agent combinations |
| Most popular valid coupon | `WINTER2017` | Successfully applied three times |
| Most reused password | `HardwareBasedEasterEggs2017` | Shared by 19 distinct accounts |
| Common pre-checkout page | `mens-frothly-tee.html` | Most frequent August 19 checkout referrer |
| Coupon-testing User-Agent | `Windows NT 6.333` Chrome string | Associated with 99 failed, distinct coupon tests |

### Fraud Pattern

```text
Machine-generated account population
        ↓
Shared credentials and repeated address use
        ↓
Logins from diverse IP and browser identities
        ↓
High-value orders and profile changes
        ↓
Automated coupon-code testing
```

### Assessment

The Series 500 evidence is more closely aligned with e-commerce fraud analytics than with a conventional endpoint intrusion. Correlating `form_key`, usernames, order values, addresses, source IPs, User-Agents, and coupon outcomes reveals coordinated account behavior that would be difficult to identify from isolated HTTP events.

## Recommended Defensive Actions

- Patch the affected forum or web application and remove vulnerable code paths.
- Review web server and WAF logs for requests containing `updatexml`, XML error strings, and unusual encoded payloads.
- Reset exposed passwords and invalidate active sessions.
- Rotate anti-CSRF secrets where applicable.
- Remove unauthorized accounts and audit administrator-group membership.
- Investigate all activity from `45.77.65.211` within the historical lab timeline.
- Add detections for high-volume scanner behavior, SQL error leakage, suspicious `<script>` payloads, and administrative user creation.
- For the insider-risk case, preserve email and endpoint evidence and validate whether the attachment transfer was authorized.
- Isolate affected macOS systems and preserve file-event, process, USB, and network telemetry.
- Block the identified dynamic DNS domains and investigate connections to `5.39.93.112`.
- Hunt for `Office 2016 Patcher.app`, the `.crypt` extension, the recovered SHA-256 hash, and suspicious `java` process activity.
- Restrict removable-media use and alert on newly connected USB mass-storage devices followed by executable creation.
- Add ransomware detections based on rapid file creation, extension changes, and high-volume file modifications.
- Block or strictly control password-protected inbound archives and detonate suspicious attachments in a sandbox.
- Monitor for Scheduled Task creation that launches hidden PowerShell or reads registry-resident payloads.
- Hunt for DNS exfiltration patterns using long high-entropy subdomains and suspicious query volumes.
- Alert on FTP `STOR` spikes, repeated transfer failures, and unusual file movements to external destinations.
- Track certificate reuse across infrastructure to expand threat hunting beyond a single known IP.
- Correlate authentication, account changes, checkout actions, and payment requests with a stable server-side session identifier.
- Alert on one password being used across many accounts and on sequentially generated account names.
- Apply velocity controls to coupon submissions and block clients testing large numbers of invalid codes.
- Flag accounts logging in from rapidly changing IP/User-Agent combinations.
- Detect shipping-address reuse across unrelated accounts, especially when billing and shipping addresses diverge.
- Require step-up verification for profile changes followed immediately by high-value purchases.

## Historical Data Notice

These indicators belong to the BOTS v2 training dataset. They should not be automatically treated as current malicious infrastructure.

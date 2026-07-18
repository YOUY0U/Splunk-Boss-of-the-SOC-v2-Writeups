# MITRE ATT&CK Mapping

## Scope and Confidence

This mapping focuses on attacker behavior that is directly supported by the BOTS v2 evidence documented in this repository.

Some activities, particularly the Series 100 insider-risk events, do not map cleanly to a single ATT&CK technique without making assumptions about intent. Those items are therefore described cautiously.

## Series 100 — Insider Activity

| Observed Behavior | ATT&CK Technique | Confidence | Notes |
|---|---|---:|---|
| Sensitive attachment sent to an external competitor over email | **T1048.003 — Exfiltration Over Unencrypted Non-C2 Protocol** | Medium | SMTP-based transfer may represent exfiltration, but authorization and intent require business context. |
| TOR Browser installed to obscure browsing activity | **T1090.003 — Proxy: Multi-hop Proxy** | Medium | TOR provides multi-hop proxying, although installation alone does not prove malicious use. |

### Unmapped Supporting Evidence

The following observations are important to the investigation but are not independently assigned an ATT&CK technique:

- Visiting `berkbeer.com`.
- Contacting Martin Berk and Heinz Bernhard.
- Disclosing a personal email address in a Base64-encoded message.

## Series 200 — Brewertalk Web Compromise

| Observed Behavior | ATT&CK Technique | Confidence | Notes |
|---|---|---:|---|
| Automated scanning of `www.brewertalk.com` | **T1595.002 — Active Scanning: Vulnerability Scanning** | High | High-volume requests and scanner user-agent evidence support vulnerability scanning. |
| SQL injection against `/member.php` | **T1190 — Exploit Public-Facing Application** | High | The attacker abuses `updatexml` to extract database content through application errors. |
| Cookie value transmitted during XSS activity | **T1539 — Steal Web Session Cookie** | High | The investigation identifies browser cookie data sent to a malicious URL. |
| Reuse of a stolen anti-CSRF token | **T1539 — Steal Web Session Cookie** | Medium | The token is session-related authentication material, although it is an anti-CSRF token rather than a conventional session cookie. |
| Creation of an unauthorized administrator account | **T1136 — Create Account** | Medium | The attacker creates a new privileged web-application account; the parent technique is used because the account is not an operating-system local, domain, or cloud account. |


## Series 300 — macOS Ransomware

| Observed Behavior | ATT&CK Technique | Confidence | Notes |
|---|---|---:|---|
| Malware moved onto the MacBook using a USB mass-storage device | **T1091 — Replication Through Removable Media** | Medium | USB telemetry and time correlation support removable-media delivery, although the exact copy operation is not directly shown. |
| Malicious application executed before the encryption activity | **T1204.002 — User Execution: Malicious File** | Medium | Mallory ran the malware, but the dataset does not expose the full user-interaction chain. |
| Local files renamed with the `.crypt` extension | **T1486 — Data Encrypted for Impact** | High | Numerous local files are encrypted immediately after the suspicious application appears. |
| Malware appears under the process name `java` | **T1036 — Masquerading** | Medium | The enriched artifact is a Perl payload while the running process is presented as `java`. |
| Dynamic DNS domains used for C2 infrastructure | **T1568 — Dynamic Resolution** | High | Malware-analysis services identify two dynamic DNS destinations associated with the payload. |

### Ransomware File Activity

```spl
index="botsv2" host="MACLORY-AIR13"
(columns.target_path="*.crypt" OR columns.action="ATTRIBUTES_MODIFIED")
| table _time columns.action columns.target_path columns.ctime
| sort 0 _time
```

### USB Mass-Storage Activity

```spl
index="botsv2" host="kutekitten" usb
| table _time name columns.vendor_id columns.model columns.serial
| sort 0 _time
```

### Suspicious Process Activity

```spl
index="botsv2" host="kutekitten" sourcetype="ps"
| stats count values(pid) as pids by user process_name
| sort - count
```



## Series 400 — Taedonggang Intrusion

| Observed Behavior | ATT&CK Technique | Confidence | Notes |
|---|---|---:|---|
| Password-protected phishing email carrying a malicious document | **T1566.001 — Phishing: Spearphishing Attachment** | High | The SMTP evidence directly shows the malicious ZIP attachment and password in the email body. |
| Registry-stored Base64 payload later decoded and executed by Scheduled Tasks | **T1053.005 — Scheduled Task/Job: Scheduled Task** | High | Sysmon and registry evidence show persistence through Windows Scheduled Tasks. |
| Hidden PowerShell used to execute the decoded payload | **T1059.001 — Command and Scripting Interpreter: PowerShell** | High | The persistence chain explicitly launches PowerShell with encoded or hidden execution logic. |
| DNS queries containing long subdomains used for exfiltration | **T1048.003 — Exfiltration Over Unencrypted Non-C2 Protocol** | Medium | The data appears to be exfiltrated via DNS over UDP; ATT&CK has no dedicated DNS exfiltration sub-technique, so the broader exfiltration-over-alternative-protocol concept is used. |
| Repeated communications to `process.php` on a remote server | **T1071.001 — Application Layer Protocol: Web Protocols** | Medium | The registry-resident PowerShell payload communicates with a web path over HTTPS. |
| FTP `RETR` and `STOR` activity used for file movement and exfiltration | **T1048.003 — Exfiltration Over Unencrypted Non-C2 Protocol** | Medium | FTP is used as a file-transfer method and later as an exfiltration channel. |

### Spearphishing Attachment Hunt

```spl
index="botsv2" sourcetype="stream:smtp"
(attach_filename{}="*.zip" OR attach_filename{}="*.doc")
| table _time src_ip dest_ip mailfrom rcptto attach_filename{} subject
```

### Scheduled Task Persistence Hunt

```spl
index="botsv2" (schtasks.exe OR sourcetype="WinRegistry" "Software\Microsoft\Network")
| table _time host process Image CommandLine key_path data
| sort _time
```

### DNS Exfiltration Hunt

```spl
index="botsv2" sourcetype="stream:dns" "*.hildegardsfarm.com"
| eval dns_query='query{}'
| mvexpand dns_query
| stats count by dns_query dest_ip
| sort - count
```



## Series 500 - Frothly Store Fraud

### Scope Note

Several Series 500 findings describe e-commerce abuse and fraud rather than behavior that maps cleanly to Enterprise ATT&CK. The mappings below are therefore limited to the account-abuse patterns that have reasonable ATT&CK equivalents.

| Observed Behavior | ATT&CK Technique | Confidence | Notes |
|---|---|---:|---|
| Large population of sequential, machine-generated-looking store accounts | **T1136 - Create Account** | Medium | The evidence supports automated application-account creation, although the dataset does not expose the exact account-creation request for every identity. |
| Successful logins to accounts from many distinct IP and User-Agent combinations | **T1078 - Valid Accounts** | Medium | The accounts are accessed successfully with valid credentials; whether credentials were stolen, shared, or controlled by one fraudster requires additional context. |
| Repeated login identities and shared credentials across many accounts | **T1110.004 - Brute Force: Credential Stuffing** | Low | The clustering resembles credential-stuffing or account-farm activity, but the available evidence emphasizes successful logins and password reuse rather than a complete failed-attempt sequence. |

### Unmapped Fraud Evidence

The following findings remain important but are better represented in fraud-detection models than in ATT&CK:

- Reuse of `200 Franklin St` across multiple accounts.
- Profile modification before a high-value purchase.
- Automated testing of 99 invalid coupon codes.
- Product-page referral patterns immediately before checkout.
- A shared password used by 19 separate accounts.

### Suspicious Login Diversity

```spl
index="botsv2" sourcetype="stream:http" site="store.froth.ly"
uri_path="/magento2/customer/account/loginPost/"
| eval decoded_form_data=urldecode(form_data)
| rex field=decoded_form_data "login\[username\]=(?<username>[^&]+)"
| eval ip_user_agent=src_ip." | ".http_user_agent
| stats dc(ip_user_agent) as distinct_combinations count by username
| sort - distinct_combinations
```

### Coupon Abuse

```spl
index="botsv2" sourcetype="stream:http" site="store.froth.ly"
http_method="PUT" uri_path="/magento2/rest/default/V1/carts/mine/coupons/*"
| rex field=uri_path "/coupons/(?<coupon>[^/?]+)"
| rex field=dest_content "\"message\":\"(?<message>[^\"]+)\""
| where message="Coupon code is not valid"
| stats count dc(coupon) as distinct_codes by http_user_agent
| sort - count
```

## Detection Opportunities

### Vulnerability Scanning

```spl
index="botsv2" sourcetype="stream:http"
| stats count dc(uri_path) as unique_paths
  values(http_user_agent) as user_agents by src_ip site
| where count > 100 OR unique_paths > 25
| sort - count
```

### SQL Injection Indicators

```spl
index="botsv2" sourcetype="stream:http"
("updatexml" OR "XPATH syntax error" OR "extractvalue")
| table _time src_ip dest_ip site uri_path form_data dest_content
```

### XSS and Cookie Disclosure

```spl
index="botsv2" sourcetype="stream:http"
("<script>" OR "document.cookie")
| table _time src_ip dest_ip site uri_path uri_query cookie http_referer
```

### Anti-CSRF Token Reuse

```spl
index="botsv2" sourcetype="stream:http"
"my_post_key"
| table _time src_ip uri_path form_data dest_content
| sort _time
```

### Administrative Account Creation

```spl
index="botsv2" sourcetype="stream:http"
form_data="*usergroup=4*"
| table _time src_ip site uri_path form_data
```

## Analyst Note

ATT&CK mappings should represent observed adversary behavior, not merely the presence of a technology or protocol. Confidence levels are included to distinguish direct evidence from reasonable analytical interpretation.

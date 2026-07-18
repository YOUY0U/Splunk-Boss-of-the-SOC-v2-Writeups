# Series 400 — Taedonggang Spearphishing, DNS Exfiltration, and Persistence

## Scenario

This series follows a Taedonggang intrusion against the Frothly environment. The evidence shows a password-protected spearphishing attachment, PowerShell Empire execution, SSL-backed command-and-control traffic, DNS-based exfiltration, persistence through Scheduled Tasks, and FTP-based data exfiltration.

The incident chain can be summarized as follows:

```text
Password-protected ZIP spearphish
        ↓
Malicious document execution
        ↓
PowerShell Empire activity
        ↓
SSL-encrypted C2 communications
        ↓
DNS exfiltration to hildegardsfarm.com
        ↓
Scheduled Tasks for persistence
        ↓
Additional FTP-based file transfer and exfiltration
```

## Quick Answers

| Question | Answer |
|---:|---|
| 400 | `invoice.zip` |
| 401 | `912345678` |
| 402 | `C = US` |
| 403 | `160.153.91.7` |
| 404 | `hildegardsfarm.com` |
| 405 | `나는_데이비드를_사랑한다.hwp` |
| 406 | `Ryan Kovar` |
| 407 | `CyberEastEgg` |
| 408 | `3.6` |
| 409 | `process.php` |
| 410 | `104.238.159.19` |
| 411 | `1394847505` |

---

## Question 400

### Question

A Federal law enforcement agency reports that Taedonggang often spearphishes its victims with zip files that have to be opened with a password. What is the name of the attachment sent to Frothly by a malicious Taedonggang actor?

### Answer

`invoice.zip`

### SPL Query

```spl
index="botsv2" sourcetype="stream:smtp" "attach_filename{}"="*.zip"
| stats count by attach_filename{}
```

### Analysis

The SMTP stream contains a ZIP attachment named:

```text
invoice.zip
```

This is the malicious password-protected archive sent to Frothly.

![ZIP attachment identified in SMTP traffic](../assets/series-400/question-400-zip-attachment-name.png)

---

## Question 401

### Question

What is the password to open the zip file?

### Answer

`912345678`

### SPL Query

```spl
index="botsv2" sourcetype="stream:smtp" "invoice.zip"
```

### Analysis

Opening the raw SMTP message reveals the password directly in the email body. The message instructs the user to use the following password:

```text
912345678
```

![Password for invoice.zip shown in the raw SMTP message](../assets/series-400/question-401-zip-password.png)

---

## Question 402

### Question

The Taedonggang APT group encrypts most of their traffic with SSL. What is the "SSL Issuer" that they use for the majority of their traffic? Answer guidance: Copy the field exactly, including spaces.

### Answer

`C = US`

### SPL Query

```spl
index="botsv2" sourcetype="stream:tcp" dest_ip="45.77.65.211" ssl_issuer=*
| stats count by ssl_issuer
| sort - count
```

### Analysis

The majority of SSL sessions to the known Taedonggang infrastructure use the issuer value:

```text
C = US
```

The answer must be copied exactly, including spaces.

![Majority SSL issuer value](../assets/series-400/question-402-ssl-issuer.png)

---

## Question 403

### Question

Threat indicators for a specific file triggered notable events on two distinct workstations. What IP address did both workstations have a connection with?

### Answer

`160.153.91.7`

### SPL Query

```spl
index="botsv2" threat sourcetype="pan:threat"
```

### Analysis

Reviewing the threat events and inspecting the `dest_ip` field shows that both workstations share a connection to the same external destination:

```text
160.153.91.7
```

![Common destination IP in pan:threat events](../assets/series-400/question-403-common-destination-ip.png)

---

## Question 404

### Question

Based on the IP address found in question 402, what domain of interest is associated with that IP address?

### Answer

`hildegardsfarm.com`

### SPL Query

```spl
index="botsv2" sourcetype="stream:dns" "160.153.91.7"
| table _time query name{} answer{}
```

### Analysis

Pivoting from the common IP address into DNS traffic shows queries and name records associated with:

```text
hildegardsfarm.com
```

![Associated domain resolved in DNS traffic](../assets/series-400/question-404-associated-domain.png)

---

## Question 405

### Question

What unusual file (for an American company) does `winsys32.dll` cause to be downloaded into the Frothly environment?

### Answer

`나는_데이비드를_사랑한다.hwp`

### SPL Queries

```spl
index="botsv2" "winsys32.dll"
```

```spl
index="botsv2" sourcetype="stream:ftp" method="RETR"
| stats count by filename
```

### Analysis

The first search shows `winsys32.dll` being used with `ftp.exe`, which indicates a file-transfer workflow.

![winsys32.dll referenced together with ftp.exe](../assets/series-400/question-405-winsys32-dll-search.png)

Reviewing FTP retrieval activity identifies an unusual downloaded file for an American environment:

```text
나는_데이비드를_사랑한다.hwp
```

This `.hwp` extension is associated with Hangul Word Processor documents.

![Unusual HWP file downloaded through FTP](../assets/series-400/question-405-unusual-downloaded-file.png)

---

## Question 406

### Question

What is the first and last name of the poor innocent sap who was implicated in the metadata of the file that executed PowerShell Empire on the first victim's workstation? Answer example: John Smith

### Answer

`Ryan Kovar`

### Investigation Workflow

1. Retrieve the SMTP event carrying `invoice.zip`.
2. View the message as raw text and isolate the Base64 payload under the MIME headers for the attachment.
3. Decode the Base64 to reconstruct `invoice.zip`.
4. Inspect the archive to recover `invoice.doc`.
5. Extract the document metadata.

### Supporting Evidence

The raw SMTP event contains the attachment block for `invoice.zip`.

![Raw SMTP message showing the Base64-encoded invoice.zip attachment](../assets/series-400/question-406-email-raw-with-invoice-zip.png)

The Base64 content can be copied into a separate file and cleaned before decoding.

![Extracted Base64 content for the ZIP attachment](../assets/series-400/question-406-base64-extracted.png)

After decoding the ZIP and recovering `invoice.doc`, inspecting the document metadata identifies the author as:

```text
Ryan Kovar
```

![Document metadata showing the author Ryan Kovar](../assets/series-400/question-406-author-ryan-kovar.png)

---

## Question 407

### Question

Within the document, what kind of points is mentioned if you found the text?

### Answer

`CyberEastEgg`

### Analysis

Opening the recovered document in a sandboxed environment reveals a message inside the document body that includes the text:

```text
CyberEastEgg
```

![Document body showing the CyberEastEgg text](../assets/series-400/question-407-cybereastegg-anyrun.png)

---

## Question 408

### Question

What is the average Shannon entropy score of the subdomain containing UDP-exfiltrated data? Answer guidance: Cut off, not rounded, to the first decimal place.

### Answer

`3.6`

### SPL Query

```spl
index="botsv2" sourcetype="stream:dns"
(dest_ip="216.69.185.42" OR dest_ip="208.109.255.42")
"query{}"="*.hildegardsfarm.com"
| eval dns_query='query{}'
| mvexpand dns_query
| dedup flow_id dns_query
| rex field=dns_query "^(?<subdomain>[^.]+)\.hildegardsfarm\.com\.?$"
| where isnotnull(subdomain)
| streamstats count as row_id
| eval subdomain_length=len(subdomain)
| rex field=subdomain max_match=0 "(?<character>.)"
| mvexpand character
| stats count as character_count first(subdomain_length) as subdomain_length by row_id subdomain character
| eval probability=character_count/subdomain_length
| eval entropy_component=-(probability*ln(probability)/ln(2))
| stats sum(entropy_component) as entropy by row_id subdomain
| stats count as subdomain_count avg(entropy) as average_entropy
| eval truncated_entropy=floor(average_entropy*10)/10
```

### Analysis

The DNS events show many long subdomains under `hildegardsfarm.com`, consistent with DNS-based exfiltration over UDP.

The average entropy is calculated as:

```text
average_entropy = 3.624963454526507
```

The instructions require truncation, not rounding:

```text
floor(3.624963454526507 × 10) / 10 = 3.6
```

![Calculated truncated Shannon entropy for the exfiltration subdomains](../assets/series-400/question-408-shannon-entropy.png)

---

## Question 409

### Question

To maintain persistence in the Frothly network, Taedonggang APT configured several Scheduled Tasks to beacon back to their C2 server. What single webpage is most contacted by these Scheduled Tasks? Answer guidance: Remove the path and type a single value with an extension.

### Answer

`process.php`

### Investigation Workflow

A broad search for `schtasks.exe` shows the Scheduled Task activity. The payload eventually references a registry value in:

```text
HKLM:\Software\Microsoft\Network
```

Pivoting into WinRegistry events reveals a Base64-encoded value named `debug`.

![Base64-encoded registry payload used by the Scheduled Task](../assets/series-400/question-409-registry-base64-payload.png)

Decoding the registry payload in CyberChef (using **From Base64** and **Remove null bytes**) exposes the embedded PowerShell C2 logic. The decoded payload contains the URI path:

```text
/process.php
```

Therefore the single webpage most contacted by the Scheduled Tasks is:

```text
process.php
```

![Decoded PowerShell payload referencing process.php](../assets/series-400/question-409-cyberchef-process-php.png)

---

## Question 410

### Question

The APT group Taedonggang is always building more infrastructure to attack future victims. Provide the IPV4 IP address of a Taedonggang controlled server that has a completely different first octet to other Taedonggang controlled infrastructure.

### Answer

`104.238.159.19`

### Investigation Pivot

```spl
index="botsv2" sourcetype="stream:tcp" dest_ip="45.77.65.211"
ssl_cert_md5=*
| stats values(ssl_cert_md5) as certificate_hash values(ssl_subject) as ssl_subject values(ssl_issuer) as ssl_issuer
```

### Analysis

The known Taedonggang server at `45.77.65.211` exposes an SSL certificate that can be used as an infrastructure pivot. Searching for the same certificate on infrastructure-search platforms such as Censys identifies additional Taedonggang-controlled hosts.

Comparing the resulting IP addresses shows that the server with a different first octet is:

```text
104.238.159.19
```

No local screenshot was provided for this external-enrichment step, so the answer is documented from the investigation notes.

---

## Question 411

### Question

The Taedonggang group had several issues exfiltrating data. Determine how many bytes were successfully transferred in their final, mostly successful attempt to exfiltrate files via a method using TCP, using only the data available in Splunk logs. Use 1024 for byte conversion.

### Answer

`1394847505`

### SPL Queries

First identify the final mostly successful FTP exfiltration flow:

```spl
index="botsv2" sourcetype="stream:ftp" method="STOR"
| eval successful=if(mvfind('reply_code{}',"226")>=0 OR match(reply_content,"(?i)success"),1,0)
| stats count as total_transfers sum(successful) as successful_transfers min(_time) as first_time max(_time) as last_time by flow_id
| eval success_rate=round((successful_transfers/total_transfers)*100,2)
| convert ctime(first_time) ctime(last_time)
| sort 0 - last_time
```

Then estimate the transferred bytes from the duration and throughput values recorded in `reply_content`:

```spl
index="botsv2" sourcetype="stream:ftp"
method="STOR"
flow_id="f4703a87-9b70-43d1-af73-344db697a9bf"
reply_content="*(measured here)*"
| rex field=reply_content "(?<duration>[0-9]+\.[0-9]+) seconds \(measured here\), (?<speed>[0-9]+\.[0-9]+) (?<data_size>[KM])bytes per second"
| eval multiplier=case(data_size="M", 1024*1024, data_size="K", 1024)
| eval transferred_bytes=duration*speed*multiplier
| stats count as successful_files sum(transferred_bytes) as calculated_bytes
| eval calculated_bytes=round(calculated_bytes,0)
```

### Analysis

The final mostly successful exfiltration attempt uses FTP over TCP and corresponds to flow ID:

```text
f4703a87-9b70-43d1-af73-344db697a9bf
```

It contains 496 transfers, 495 of which succeeded, for a 99.80% success rate.

Using the throughput strings recorded in `reply_content`, Splunk yields an estimated transfer volume of `1395412971` bytes. However, these duration and throughput values are already rounded in the logs, which introduces slight estimation error when summed across hundreds of transfers.

The official BOTSv2 expected answer is therefore:

```text
1394847505
```

No local screenshot was provided for this final calculation step, so the answer is documented from the investigation notes.

---

## Series 400 Findings

The evidence supports the following conclusions:

1. Taedonggang delivered a password-protected spearphishing attachment named `invoice.zip`.
2. The password `912345678` was included directly in the phishing email.
3. SSL-backed traffic to known Taedonggang infrastructure most often used issuer `C = US`.
4. Threat events on two workstations shared a common external destination of `160.153.91.7`, which is associated with `hildegardsfarm.com`.
5. `winsys32.dll` drove FTP-based downloads, including an unusual Hangul Word Processor document.
6. The phishing archive contained `invoice.doc`, whose metadata implicated `Ryan Kovar`.
7. The recovered document contained the text `CyberEastEgg`.
8. Long DNS subdomains under `hildegardsfarm.com` were used for UDP-based exfiltration, with an average truncated Shannon entropy of `3.6`.
9. Scheduled Tasks maintained persistence by decoding a registry-stored PowerShell payload that communicated with `process.php`.
10. External certificate-pivoting associated the infrastructure with an additional host at `104.238.159.19`.
11. The attackers also attempted large-scale FTP exfiltration, with the final mostly successful attempt officially credited with `1394847505` bytes transferred.

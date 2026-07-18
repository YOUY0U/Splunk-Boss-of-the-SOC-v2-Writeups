# Series 300 — macOS Ransomware Investigation

## Scenario

This series investigates ransomware activity affecting Mallory Kraeusen's MacBook. The evidence combines macOS file events, SMTP attachments, Palo Alto traffic logs, USB telemetry, process listings, and external malware-analysis services.

The investigation reconstructs the following sequence:

```text
Game of Thrones torrent received
        ↓
BitTorrent traffic involving a suspect IP
        ↓
Malware transferred through USB
        ↓
Malicious application written to disk
        ↓
Local files encrypted with the .crypt extension
        ↓
Malware identified through its SHA-256 hash
        ↓
Perl-based payload masquerading as a java process
        ↓
Dynamic DNS infrastructure used for command and control
```

## Quick Answers

| Question | Answer |
|---:|---|
| 300 | `Frothly_marketing_campaign_Q317.pptx.crypt` |
| 301 | `Stormborn` |
| 302 | `S07E02` |
| 303 | `bittorrent` |
| 304 | `14:50:22` |
| 305 | `132` |
| 306 | `Alcor Micro Corp.` |
| 307 | `Perl` |
| 308 | `2017-01-17` |
| 309 | `java` |
| 310 | `eidk.duckdns.org` |
| 311 | `eidk.hopto.org` |

---

## Question 300

### Question

Mallory's critical PowerPoint presentation on her MacBook gets encrypted by ransomware on August 18. What is the name of this file after it was encrypted?

### Answer

`Frothly_marketing_campaign_Q317.pptx.crypt`

### SPL Query

```spl
index="botsv2" host="MACLORY-AIR13" (*.ppt OR *.pptx OR *.pptm)
| table _time columns.action columns.target_path
| sort 0 _time
```

### Analysis

The macOS file events show the original PowerPoint file and the ransomware-modified version. The encrypted file is identified by the added `.crypt` extension:

```text
Frothly_marketing_campaign_Q317.pptx.crypt
```

![Encrypted PowerPoint filename in Splunk](../assets/series-300/question-300-encrypted-powerpoint.png)

---

## Question 301

### Question

What episode of Game of Thrones is Mallory excited to watch? Submit the HBO title of the episode.

### Answer

`Stormborn`

### SPL Query

```spl
index="botsv2" "mallory" "got"
| table _time sourcetype attach_filename{} content_body{}
```

### Analysis

The SMTP traffic contains the attachment:

```text
GoT.S7E2.BOTS.BOTS.BOTS.mkv.torrent
```

The filename identifies Season 7, Episode 2. The official HBO title of that episode is **Stormborn**.

![Game of Thrones torrent attachment in SMTP traffic](../assets/series-300/question-301-game-of-thrones-attachment.png)

---

## Question 302

### Question

There is a Game of Thrones movie file that was encrypted as well. What season and episode is it?

### Answer

`S07E02`

### SPL Query

```spl
index="botsv2" "mallory" "got"
| table _time sourcetype attach_filename{} content_body{}
```

### Analysis

The season and episode are embedded directly in the torrent attachment name:

```text
GoT.S7E2.BOTS.BOTS.BOTS.mkv.torrent
```

The required normalized answer is:

```text
S07E02
```

![Torrent filename containing the season and episode](../assets/series-300/question-301-game-of-thrones-attachment.png)

---

## Question 303

### Question

What protocol, often used for file transfer, is actually responsible for the traffic involving the suspect IP address `5.39.93.112`?

### Answer

`bittorrent`

### SPL Query

```spl
index="botsv2" sourcetype="pan:traffic"
(src_ip="5.39.93.112" OR dest_ip="5.39.93.112")
| stats count by app
```

### Analysis

The Palo Alto traffic events classify all 63 matching events as the `bittorrent` application.

![Palo Alto traffic classified as BitTorrent](../assets/series-300/question-303-bittorrent-traffic.png)

---

## Question 304

### Question

Mallory's critical PowerPoint presentation gets encrypted on August 18. At what hour, minute, and second did this happen in PDT? Do not use Splunk's `_time`.

### Answer

`14:50:22`

### SPL Query

```spl
index="botsv2" host="MACLORY-AIR13"
columns.target_path="*Frothly_marketing_campaign_Q317.pptx.crypt"
columns.action="ATTRIBUTES_MODIFIED"
| table columns.target_path columns.ctime columns.time columns.action
```

### Analysis

The relevant event contains:

```text
columns.ctime=1503093022
```

![Unix timestamp associated with the encrypted PowerPoint](../assets/series-300/question-304-file-timestamp.png)

Converting the Unix timestamp gives:

```text
2017-08-18 21:50:22 UTC
```

![Epoch timestamp converted to UTC](../assets/series-300/question-304-epoch-conversion.png)

Pacific Daylight Time was UTC−7 on August 18, 2017:

```text
21:50:22 UTC - 7 hours = 14:50:22 PDT
```

---

## Question 305

### Question

How many seconds elapsed between the time the ransomware executable was written to disk on `MACLORY-AIR13` and the first local file encryption? Use `_time`.

### Answer

`132`

### SPL Query

```spl
index="botsv2" host="MACLORY-AIR13"
(columns.target_path="*.app" OR columns.target_path="*.crypt")
columns.action="CREATED"
| table _time columns.target_path columns.action
| sort 0 _time
```

### Analysis

The ransomware executable was written to disk at:

```text
2017-08-18 21:48:31
/Users/mallorykraeusen/Downloads/Office 2016 Patcher.app
```

The first encrypted local files were created at:

```text
2017-08-18 21:50:43
```

The elapsed time is:

```text
21:50:43 - 21:48:31 = 132 seconds
```

![Timeline from malicious application creation to file encryption](../assets/series-300/question-305-ransomware-timeline.png)

---

## Question 306

### Question

Kevin Lagerfield used a USB drive to move malware onto `kutekitten`. Provide the vendor name of the USB drive Kevin likely used.

### Answer

`Alcor Micro Corp.`

### SPL Query

```spl
index="botsv2" host="kutekitten" usb
| table _time name columns.vendor_id columns.model columns.serial
| sort 0 _time
```

### Analysis

Time-correlated USB telemetry identifies a mass-storage device with the vendor ID:

```text
058f
```

![USB mass-storage device with vendor ID 058f](../assets/series-300/question-306-usb-vendor-id.png)

An external USB ID database maps `058f` to:

```text
Alcor Micro, Corp.
```

![USB vendor lookup identifying Alcor Micro](../assets/series-300/question-306-usb-vendor-lookup.png)

---

## Question 307

### Question

What programming language is at least part of the malware from Question 306 written in?

### Answer

`Perl`

### SPL Query

```spl
index="botsv2" host="kutekitten" "Important_HR_INFO_for_mkraeusen"
| table _time columns.target_path columns.md5 columns.sha1 columns.sha256
```

### Analysis

The suspicious file has the SHA-256 hash:

```text
befa9bfe488244c64db096522b4fad73fc01ea8c4cd0323f1cbdee81ba008271
```

![SHA-256 hash of the suspicious file](../assets/series-300/question-307-malware-sha256.png)

VirusTotal identifies the file as:

```text
File type: Perl
Magic: Perl script text executable
```

![VirusTotal identifying the malware as a Perl script](../assets/series-300/question-307-virustotal-perl.png)

---

## Question 308

### Question

When was this malware first seen in the wild? Submit the answer as `YYYY-MM-DD`.

### Answer

`2017-01-17`

### Investigation Pivot

```spl
index="botsv2" host="kutekitten" "Important_HR_INFO_for_mkraeusen"
| table columns.md5 columns.sha256
```

### Analysis

This date is obtained through external enrichment of the recovered SHA-256 hash. VirusTotal's **First Seen In The Wild** field reports:

```text
2017-01-17 19:09:06 UTC
```

The required date is therefore:

```text
2017-01-17
```

![VirusTotal first-seen date for the malware](../assets/series-300/question-308-first-seen.png)

---

## Question 309

### Question

The malware appears as a specific process name in the process table while it is running. What is it?

### Answer

`java`

### SPL Query

```spl
index="botsv2" host="kutekitten" sourcetype="ps" java
| table _time user pid process_name
| sort 0 _time
```

### Analysis

The process table repeatedly records PID `10802` under the process name:

```text
java
```

![Process table showing the malware as java](../assets/series-300/question-309-java-process.png)

---

## Question 310

### Question

The malware infecting `kutekitten` uses dynamic DNS destinations to communicate with two C&C servers. What is the first FQDN alphabetically?

### Answer

`eidk.duckdns.org`

### Investigation Pivot

```spl
index="botsv2" host="kutekitten" "Important_HR_INFO_for_mkraeusen"
| table columns.sha256
```

### Analysis

The available DNS events in this environment do not directly reveal both domains, so the investigation pivots from the SHA-256 hash to a malware-analysis sandbox.

Hybrid Analysis reports the following DNS requests:

```text
eidk.duckdns.org
eidk.hopto.org
```

Alphabetically, the first domain is `eidk.duckdns.org`.

![Hybrid Analysis DNS requests made by the malware](../assets/series-300/question-310-hybrid-analysis-dns.png)

---

## Question 311

### Question

What is the second FQDN alphabetically contacted by the malware's C&C infrastructure?

### Answer

`eidk.hopto.org`

### Investigation Pivot

```spl
index="botsv2" host="kutekitten" "Important_HR_INFO_for_mkraeusen"
| table columns.sha256
```

### Analysis

VirusTotal confirms the two dynamic DNS resolutions associated with the malware:

```text
eidk.duckdns.org
eidk.hopto.org
```

The second domain alphabetically is `eidk.hopto.org`.

![VirusTotal network communication showing both C2 domains](../assets/series-300/question-311-virustotal-c2-domains.png)

---

## Series 300 Findings

The evidence supports the following sequence:

1. Mallory received a torrent referencing Game of Thrones Season 7, Episode 2.
2. Traffic involving `5.39.93.112` was classified as BitTorrent.
3. A USB mass-storage device associated with Alcor Micro was connected to `kutekitten`.
4. The malicious `Office 2016 Patcher.app` was written to disk.
5. Local files began receiving the `.crypt` extension 132 seconds later.
6. The suspicious artifact was identified by SHA-256 and classified as a Perl script.
7. The running malware appeared in the process table as `java`.
8. The malware communicated with dynamic DNS infrastructure at `eidk.duckdns.org` and `eidk.hopto.org`.

The combined evidence documents initial delivery, execution, encryption impact, process masquerading, and external command-and-control infrastructure.

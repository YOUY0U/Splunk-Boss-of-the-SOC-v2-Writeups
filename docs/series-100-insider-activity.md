# Series 100 — Insider Activity

## Scenario

In this exercise, the analyst assumes the role of Alice Bluebird, who has been asked to assist Frothly after her previous work with Wayne Enterprises.

This series investigates activity associated with **Amber Turing**, including contact with a competing beer company, transmission of a sensitive attachment, use of a personal email account, and installation of the TOR Browser.

## Quick Answers

| Question | Answer |
|---:|---|
| 100 | `berkbeer.com` |
| 101 | `Martin Berk` |
| 102 | `hbernhard@berkbeer.com` |
| 103 | `Saccharomyces_cerevisiae_patent.docx` |
| 104 | `ambersthebest@yeastiebeastie.com` |
| 105 | `7.0.4` |

---

## Question 100

### Question

Amber Turing was hoping for Frothly to be acquired by a potential competitor. She visited the competitor's website to find contact information for its executive team. What website domain did she visit?

### Answer

`berkbeer.com`

### SPL Query

```spl
index="botsv2" sourcetype="stream:http" src_ip="10.0.2.101"
| dedup site
| table site
```

### Analysis

The search isolates HTTP traffic from Amber's workstation and lists each distinct destination site. Reviewing the resulting domains identifies `berkbeer.com` as the competitor's website.

![Splunk results showing the Berk Beer domain](../assets/series-100/question-100-domain.png)

---

## Question 101

### Question

Amber found the executive contact information and sent an email. What is the CEO's first and last name?

### Answer

`Martin Berk`

### SPL Query

```spl
index="botsv2" sourcetype="stream:smtp" "mberk@berkbeer.com"
```

### Analysis

Inspect the `content_body` field in the SMTP events. One response sent to Amber contains the following signature:

```text
Martin Berk
CEO
```

This identifies the CEO as **Martin Berk**.

![SMTP message identifying Martin Berk as CEO](../assets/series-100/question-101-ceo-name.png)

---

## Question 102

### Question

After the initial contact with the CEO, Amber contacted another employee at the competitor. What is that employee's email address?

### Answer

`hbernhard@berkbeer.com`

### SPL Query

```spl
index="botsv2" sourcetype="stream:smtp" "aturing@froth.ly" bernhard
```

### Analysis

Review the recipient-related SMTP fields, including `receiver_email{}` and `receiver`. The additional Berk Beer employee contacted by Amber is **Heinz Bernhard**, using the address `hbernhard@berkbeer.com`.

![SMTP receiver email identifying Heinz Bernhard](../assets/series-100/question-102-employee-email.png)

---

## Question 103

### Question

What is the name of the file attachment that Amber sent to a contact at the competitor?

### Answer

`Saccharomyces_cerevisiae_patent.docx`

### SPL Query

```spl
index="botsv2" sourcetype="stream:smtp"
"aturing@froth.ly" "hbernhard@berkbeer.com"
```

### Analysis

Inspect fields beginning with `attach`, particularly `attach_filename{}` or `attach_filename`. The SMTP event identifies the transferred document as:

```text
Saccharomyces_cerevisiae_patent.docx
```

![SMTP attachment filename](../assets/series-100/question-103-attachment.png)

---

## Question 104

### Question

What is Amber's personal email address?

### Answer

`ambersthebest@yeastiebeastie.com`

### SPL Query

```spl
index="botsv2" sourcetype="stream:smtp"
"aturing@froth.ly" "hbernhard@berkbeer.com"
```

### Analysis

The raw message content exchanged between Amber and Heinz Bernhard includes a Base64-encoded message body.

Decode the relevant Base64 block with CyberChef or another trusted decoder. The decoded text reveals Amber's personal email address:

```text
ambersthebest@yeastiebeastie.com
```

The encoded SMTP content is first identified in Splunk:

![Base64-encoded SMTP content in Splunk](../assets/series-100/question-104-base64-in-splunk.png)

The content is then decoded with CyberChef:

![CyberChef output revealing Amber's personal email address](../assets/series-100/question-104-cyberchef-decoding.png)

---

## Question 105

### Question

What version of TOR did Amber install to obfuscate her web browsing?

### Answer

`7.0.4`

### SPL Query

```spl
index="botsv2" amber tor install
| table _time host Image CommandLine
```

### Analysis

Review the Sysmon process events and the installer path. The downloaded executable contains the version number directly in its filename:

```text
C:\Users\amber.turing\Downloads\torbrowser-install-7.0.4_en-US.exe
```

The installed TOR Browser version is therefore **7.0.4**.

![Sysmon event showing the TOR Browser installer version](../assets/series-100/question-105-tor-version.png)

---

## Series 100 Findings

The evidence supports the following sequence:

1. Amber browsed the competitor's website, `berkbeer.com`.
2. She contacted its CEO, Martin Berk.
3. She continued the conversation with Heinz Bernhard.
4. She sent a document named `Saccharomyces_cerevisiae_patent.docx`.
5. An encoded message disclosed her personal email address.
6. She installed TOR Browser version 7.0.4.

Taken together, these events indicate potential insider-risk activity and an attempt to reduce the visibility of subsequent browsing.

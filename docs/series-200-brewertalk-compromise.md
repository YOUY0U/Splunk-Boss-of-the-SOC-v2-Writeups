# Series 200 — Brewertalk Web Compromise

## Scenario

This series investigates malicious activity targeting `www.brewertalk.com`. The evidence includes a noisy vulnerability scan, error-based SQL injection against `/member.php`, recovery of forum credential material, an XSS-assisted cookie disclosure, theft of an anti-CSRF token, and creation of a deceptive administrator username.

## Quick Answers

| Question | Answer |
|---:|---|
| 200 | `52.42.208.228` |
| 201 | `45.77.65.211` |
| 202 | `/member.php` |
| 203 | `updatexml` |
| 204 | `gGsxysZL` |
| 205 | `123456` |
| 207 | `1502408189` |
| 208 | `1bc3eab741900ab25c98eee86bf20feb` |
| 209 | `kIagerfield` |

> The numbering follows the challenge set used for this investigation.

---

## Question 200

### Question

What is the public IPv4 address of the server running `www.brewertalk.com`?

### Answer

`52.42.208.228`

### SPL Query

```spl
index="botsv2" sourcetype="stream:http" site="www.brewertalk.com"
| stats count by dest_ip
| sort - count
```

### Analysis

The HTTP stream events expose the public destination address in `dest_ip`. The address consistently associated with `www.brewertalk.com` is `52.42.208.228`.

![Splunk results showing the public Brewertalk server IP](../assets/series-200/question-200-public-ip.png)

---

## Question 201

### Question

Provide the IP address of the system used to run a web vulnerability scan against `www.brewertalk.com`.

### Answer

`45.77.65.211`

### SPL Query

```spl
index="botsv2" sourcetype="stream:http" site="www.brewertalk.com"
| stats count values(http_user_agent) as user_agents by src_ip
| sort - count
```

### Analysis

The attacker generates an unusually high volume of requests. Grouping events by `src_ip` and reviewing the associated user agents identifies `45.77.65.211` as the scanning system.

![Source IP and w3af user agent identifying the scanner](../assets/series-200/question-201-scanner-ip.png)

---

## Question 202

### Question

The IP address from Question 201 was also used by a likely different tool to attack a URI path. What is the URI path?

### Answer

`/member.php`

### SPL Query

```spl
index="botsv2" sourcetype="stream:http"
src_ip="45.77.65.211" site="www.brewertalk.com"
| stats count values(form_data) as form_data by http_user_agent uri_path
| sort - count
```

### Analysis

Compare the different user agents used by `45.77.65.211`, then review their targeted URI paths. A second attack pattern repeatedly targets `/member.php`.

![Repeated attack traffic targeting member.php](../assets/series-200/question-202-uri-path.png)

---

## Question 203

### Question

What SQL function is being abused on the URI path identified in Question 202?

### Answer

`updatexml`

### SPL Query

```spl
index="botsv2" sourcetype="stream:http"
src_ip="45.77.65.211" uri_path="/member.php"
| stats values(form_data) as form_data
```

### Analysis

The values in `form_data` contain SQL injection payloads that invoke the MySQL `updatexml` function. The attacker uses XML error messages to disclose database content.

The submitted form data contains the `updatexml` function:

![updatexml visible in the SQL injection payload](../assets/series-200/question-203-updatexml.png)

The wider result set shows repeated attempts to extract database fields:

![Repeated SQL injection payloads in form_data](../assets/series-200/question-203-sqli-payloads.png)

---

## Question 204

### Question

What is Frank Ester's password salt value on `www.brewertalk.com`?

### Answer

`gGsxysZL`

### Discovery Query

```spl
index="botsv2" "45.77.65.211" *ester*
```

### Focused Query

```spl
index="botsv2" sourcetype="stream:http"
src_ip="45.77.65.211" uri_path="/member.php" dest_content=*
| reverse
| table _time dest_content
```

### Analysis

The discovery search identifies Frank Ester's email address in the SQL injection results:

```text
frankesters47@gmail.com
```

Review the server responses for `XPATH syntax error` messages and follow the extraction sequence until the `salt` field associated with Frank Ester appears. The recovered salt is:

```text
gGsxysZL
```

The SQL error response first exposes Frank Ester's email address:

![Frank Ester email address exposed through an XPath error](../assets/series-200/question-204-frank-ester-email.png)

The attacker then determines the salt length:

![SQL error showing the salt length](../assets/series-200/question-204-salt-length.png)

Finally, the complete salt is returned:

![Frank Ester password salt recovered through SQL injection](../assets/series-200/question-204-salt-value.png)

---

## Question 205

### Question

What is user `btun`'s password on `brewertalk.com`?

### Answer

`123456`

### Discovery Query

```spl
index="botsv2" sourcetype="stream:http"
src_ip="45.77.65.211" uri_path="/member.php" btun
```

### Response Review

```spl
index="botsv2" sourcetype="stream:http"
src_ip="45.77.65.211" uri_path="/member.php" dest_content=*
| reverse
| table _time dest_content
```

### Analysis

The SQL injection responses disclose the following values for `btun`:

```text
Salt: tlX7cQPE
Hash: f91904c1dd2723d5911eeba409cc0d14
```

The forum uses the following hashing construction:

```text
md5(md5(salt) + md5(password))
```

Test candidate passwords from the supplied `top_1000.csv` lookup against the recovered salt and hash. The matching password is:

```text
123456
```

The SQL injection sequence reveals the account and its credential material:

<details>
<summary>View the complete extraction sequence</summary>

![btun username recovered from an XPath error](../assets/series-200/question-205-btun-username.png)

![btun email address recovered from the database](../assets/series-200/question-205-btun-email.png)

![Extracted email length](../assets/series-200/question-205-email-length.png)

![Extracted salt length](../assets/series-200/question-205-salt-length.png)

![Recovered btun salt value](../assets/series-200/question-205-salt-value.png)

![Extracted password hash length](../assets/series-200/question-205-hash-length.png)

![First portion of the recovered password hash](../assets/series-200/question-205-hash-part-1.png)

![Final portion of the recovered password hash](../assets/series-200/question-205-hash-part-2.png)

</details>

The recovered hash resolves to the weak password `123456`:

![Password recovery result](../assets/series-200/question-205-password-result.png)

---

## Question 207

### Question

What was the value of the cookie that Kevin's browser transmitted to the malicious URL as part of an XSS attack?

### Answer

`1502408189`

### SPL Query

```spl
index="botsv2" sourcetype="stream:http" "kevin" "<script>"
```

### Analysis

Inspect the HTTP request fields, particularly `cookie` and `uri_query`. Kevin's browser transmits the following cookie value:

```text
mybb[lastvisit]=1502408189
```

The challenge requests only the numeric value:

```text
1502408189
```

![Cookie value transmitted by Kevin's browser](../assets/series-200/question-207-cookie.png)

---

## Question 208

### Question

What was the anti-CSRF token stolen from Kevin Lagerfield's computer and used to help create an unauthorized administrator on `brewertalk.com`?

### Answer

`1bc3eab741900ab25c98eee86bf20feb`

### Token Discovery

```spl
index="botsv2" sourcetype="stream:http" "<input type=\"hidden\""
| reverse
```

### Token Reuse

```spl
index="botsv2" sourcetype="stream:http"
"1bc3eab741900ab25c98eee86bf20feb"
| reverse
| table _time form_data
```

### Analysis

The HTML response contains a hidden `my_post_key` field:

```html
<input type="hidden" name="my_post_key" value="1bc3eab741900ab25c98eee86bf20feb" />
```

Subsequent HTTP form data shows that the same token was reused in a request assigning the created user to `usergroup=4`, an administrator group.

![Hidden anti-CSRF token and malicious JavaScript](../assets/series-200/question-208-csrf-token.png)

---

## Question 209

### Question

What `brewertalk.com` username was maliciously created by a spearphishing attack?

### Answer

`kIagerfield`

### SPL Query

```spl
index="botsv2" sourcetype="stream:http"
"1bc3eab741900ab25c98eee86bf20feb"
| reverse
| table _time form_data
```

### Analysis

The request that reuses the stolen anti-CSRF token contains:

```text
username=kIagerfield
password=beer_lulz
usergroup=4
```

The malicious username is `kIagerfield`.

The second character is an uppercase `I`, not a lowercase `l`. This homograph-style choice makes the account resemble `klagerfield`.

![Form data showing the malicious kIagerfield account creation](../assets/series-200/question-209-malicious-user.png)

---

## Series 200 Findings

The investigation reconstructs the following attack chain:

1. `45.77.65.211` scanned `www.brewertalk.com`.
2. The same source targeted `/member.php`.
3. Error-based SQL injection abused `updatexml`.
4. Database responses disclosed password salts and hashes.
5. A dictionary test recovered the password for `btun`.
6. XSS-related traffic exposed Kevin's cookie value.
7. Kevin's anti-CSRF token was stolen and reused.
8. The attacker created the deceptive administrator account `kIagerfield`.

The evidence shows how multiple web weaknesses can be chained from reconnaissance through account creation.

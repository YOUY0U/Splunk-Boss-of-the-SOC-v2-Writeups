# Series 500 - Frothly Store Clickstream and Fraud Analysis

## Scenario

This series investigates suspicious activity on `store.froth.ly`, the Frothly Magento storefront. The analysis correlates HTTP events across a user clickstream by using the persistent `form_key` value found in cookies and form submissions.

The questions cover session tracking, high-value orders, profile changes, address reuse across accounts, automated account creation, unusual login diversity, coupon abuse, shared passwords, checkout referrers, and fraudster User-Agent identification.

```text
HTTP login and session events
        ↓
Correlate actions with form_key
        ↓
Recover users, addresses, and order totals
        ↓
Identify account clusters and automation patterns
        ↓
Detect coupon testing and suspected e-commerce fraud
```

## Quick Answers

| Question | Answer |
|---:|---|
| 500 | `1wh9Q17oUbnJUqxR` |
| 501 | `7` |
| 502 | `bkildcare@yandex.com` |
| 503 | `200 Franklin St` |
| 504 | `elude.in` |
| 505 | `Tom2014@msn.com` |
| 506 | `WINTER2017` |
| 507 | `HardwareBasedEasterEggs2017` |
| 508 | `http://store.froth.ly/magento2/mens-frothly-tee.html` |
| 509 | `Mozilla/5.0 (Windows NT 6.333; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/59.0.3071.115 Safari/537.36` |

---

## Question 500

### Question

What session identifier was assigned to `dberry398@mail.com` on the user's first visit to the Frothly store?

### Answer

`1wh9Q17oUbnJUqxR`

### SPL Query

```spl
index="botsv2" sourcetype="stream:http" "dberry398@mail.com"
| eval decoded_cookie=urldecode(cookie)
| reverse
| table _time src_ip decoded_cookie
```

### Analysis

The earliest HTTP events for this user contain multiple cookie values. Although `PHPSESSID` changes, the Magento `form_key` remains stable across the clickstream. The first observed value is:

```text
form_key=1wh9Q17oUbnJUqxR
```

![First form_key associated with dberry398@mail.com](../assets/series-500/question-500-first-session-identifier.png)

---

## Question 501

### Question

How many unique user IDs are associated with an order whose grand total is at least $1,000?

### Answer

`7`

### SPL Query

```spl
index="botsv2" sourcetype="stream:http" site="store.froth.ly"
| rex field=cookie "form_key=(?<cookie_form_key>[^;]+)"
| rex field=form_data "form_key=(?<form_form_key>[^&]+)"
| eval form_key=coalesce(cookie_form_key,form_form_key)
| rex field=form_data "login\[username\]=(?<username>[^&]+)"
| eval username=urldecode(username)
| rex field=dest_content "(?:\"grand_total\":\"|\"title\":\"Grand Total\",\"value\":)(?<grand_total>\d+(?:\.\d+)?)"
| stats values(username) as username max(grand_total) as grand_total by form_key
| where grand_total>=1000
| mvexpand username
| stats dc(username) as unique_user_ids
```

### Analysis

The search extracts `form_key` from either the cookie or submitted form data, correlates login identities with order totals, and keeps only clickstreams whose maximum order total is at least $1,000.

The number of distinct user IDs is:

```text
7
```

![Seven unique users associated with high-value orders](../assets/series-500/question-501-unique-users-orders-over-1000.png)

---

## Question 502

### Question

Which user, identified by email address, edited their profile before placing an order over $1,000 in the same clickstream?

### Answer

`bkildcare@yandex.com`

### Investigation Workflow

First isolate Magento profile-edit requests:

```spl
index="botsv2" sourcetype="stream:http" site="store.froth.ly"
uri_path="/magento2/customer/account/editPost/"
http_method="POST"
| table _time form_data
```

Both profile-edit events contain the same session identifier:

```text
form_key=ZDd2VGcWWKcKM95o
```

![form_key found in the profile-edit requests](../assets/series-500/question-502-profile-edit-form-key.png)

Pivot on that `form_key` to reconstruct the login and profile-edit sequence:

```spl
index="botsv2" sourcetype="stream:http" site="store.froth.ly"
"ZDd2VGcWWKcKM95o"
| eval decoded_form_data=urldecode(form_data)
| search uri_path="/magento2/customer/account/loginPost/"
    OR uri_path="/magento2/customer/account/editPost/"
| table _time uri_path decoded_form_data
| sort 0 _time
```

The user initially logs in as `bkildcare@yandex.com`. A later profile update includes `bkildcare@yahoo.com`, but this is a newly submitted profile value rather than the original user ID.

![Login followed by profile editing in the same clickstream](../assets/series-500/question-502-login-profile-edit-clickstream.png)

Finally, verify the high-value order in the same clickstream:

```spl
index="botsv2" sourcetype="stream:http" site="store.froth.ly"
"ZDd2VGcWWKcKM95o"
| rex field=dest_content max_match=0 "(?i)(?:grand_total|Grand Total)[^0-9]{0,40}(?<grand_total>[0-9]+(?:\.[0-9]+)?)"
| mvexpand grand_total
| eval grand_total=tonumber(grand_total)
| where grand_total>=1000
| table _time uri_path grand_total
| sort 0 _time
```

The same clickstream contains a `$1,552` order.

![High-value order found in the profile-edit clickstream](../assets/series-500/question-502-order-over-1000-same-clickstream.png)

---

## Question 503

### Question

What street address was used most often as the shipping address across multiple accounts when the billing address did not match the shipping address?

### Answer

`200 Franklin St`

### Investigation Workflow

The analysis requires correlation across three kinds of events using `form_key`.

#### 1. Extract login identity and session key

```spl
index="botsv2" sourcetype="stream:http" form_data="*username*password*"
| rex field=form_data "form_key=(?<form_key>.*?)&login\[username\]=(?<username>.*?)&login\[password\]=(?<password>.*)&"
| dedup username
| table form_key username password
```

![User credentials and form_key extracted from login form data](../assets/series-500/question-503-extract-user-credentials-form-key.png)

#### 2. Inspect the address structure

```spl
index="botsv2" sourcetype="stream:http" site="store.froth.ly"
http_method=POST src_content=*address*
| stats values(src_content)
```

The raw payloads contain nested shipping and billing address objects.

![Raw address data in HTTP request content](../assets/series-500/question-503-inspect-address-data-format.png)

A second view of the raw events confirms the Magento JSON structure and address fields.

![Shipping and billing address fields in raw request data](../assets/series-500/question-503-shipping-billing-address-raw-data.png)

#### 3. Extract stored shipping and billing street addresses

```spl
index="botsv2" sourcetype="stream:http"
src_content="*shipping_address*" AND "*billing_address*"
| rex field=src_content "shipping_address.*?street..\[(?<shipping_address>.*?)\].*billing_address.*street..\[(?<billing_address>.*?)\]"
| rex field=cookie "form_key=(?<form_key>.*?);"
| table shipping_address billing_address form_key
```

![Stored shipping and billing streets extracted by form_key](../assets/series-500/question-503-extract-shipping-billing-addresses.png)

#### 4. Inspect payment-information requests

The final address used during checkout appears under:

```text
/magento2/rest/default/V1/carts/mine/payment-information
```

![Payment-information payloads containing final checkout addresses](../assets/series-500/question-503-inspect-payment-information-addresses.png)

Extract the final shipping street and session identifier:

```spl
index="botsv2" sourcetype="stream:http"
uri_path="/magento2/rest/default/V1/carts/mine/payment-information"
| rex field=src_content "street.:\[(?<final_shipping_address>.*?)\]"
| rex field=cookie "form_key=(?<form_key>.*?);"
| table final_shipping_address form_key
| dedup form_key
```

![Final shipping addresses extracted from checkout requests](../assets/series-500/question-503-extract-final-shipping-address.png)

#### 5. Correlate accounts and count reused addresses

```spl
index="botsv2" sourcetype="stream:http" form_data="*username*password*"
| rex field=form_data "form_key=(?<form_key>.*?)&login\[username\]=(?<username>.*?)&login\[password\]=(?<password>.*)&"
| dedup username
| table form_key username password
| join type=inner form_key
    [ search index="botsv2" sourcetype="stream:http"
      src_content="*shipping_address*" AND "*billing_address*"
    | rex field=src_content "shipping_address.*?street..\[(?<shipping_address>.*?)\].*billing_address.*street..\[(?<billing_address>.*?)\]"
    | rex field=cookie "form_key=(?<form_key>.*?);"
    | table shipping_address billing_address form_key ]
| join type=inner form_key
    [ search index="botsv2" sourcetype="stream:http"
      uri_path="/magento2/rest/default/V1/carts/mine/payment-information"
    | rex field=src_content "street.:\[(?<final_shipping_address>.*?)\]"
    | rex field=cookie "form_key=(?<form_key>.*?);"
    | table final_shipping_address form_key
    | dedup form_key ]
| where billing_address!=final_shipping_address
| stats dc(username) as account_count by shipping_address
| sort - account_count
```

The address linked to the largest number of distinct accounts is:

```text
200 Franklin St
```

![Multiple accounts correlated to 200 Franklin St](../assets/series-500/question-503-correlate-accounts-200-franklin-st.png)

---

## Question 504

### Question

What domain is used in email addresses by someone creating multiple Frothly store accounts with apparently machine-generated usernames?

### Answer

`elude.in`

### SPL Queries

Inspect the submitted login form data:

```spl
index="botsv2" sourcetype="stream:http" site="store.froth.ly"
uri="/magento2/customer/account/*"
uri_path="/magento2/customer/account/loginPost/"
| table _time form_data
```

The payloads include structured usernames such as `AB.Worthy@elude.in`.

![Magento login form data containing generated-looking accounts](../assets/series-500/question-504-loginpost-form-data.png)

Extract the local part and domain:

```spl
index="botsv2" sourcetype="stream:http" site="store.froth.ly"
uri="/magento2/customer/account/*"
uri_path="/magento2/customer/account/loginPost/"
| eval decoded_form_data=urldecode(form_data)
| rex field=decoded_form_data "login\[username\]=(?<username>[^@&]+)@(?<domain>[^&]+)"
| where isnotnull(username) AND isnotnull(domain)
| table username domain
```

![Usernames and domains extracted from login events](../assets/series-500/question-504-extracted-usernames-domains.png)

Filter the suspicious domain and sort the usernames chronologically:

```spl
index="botsv2" sourcetype="stream:http" site="store.froth.ly"
uri="/magento2/customer/account/*"
uri_path="/magento2/customer/account/loginPost/"
| eval decoded_form_data=urldecode(form_data)
| rex field=decoded_form_data "login\[username\]=(?<username>[^@&]+)@(?<domain>[^&]+)"
| where domain="elude.in"
| dedup username
| sort 0 _time
| table _time username domain
```

The accounts follow a sequential pattern such as `A.Worthy`, `B.Worthy`, `C.Worthy`, and later two-letter variants. The associated domain is:

```text
elude.in
```

![Sequential usernames associated with elude.in](../assets/series-500/question-504-elude-in-generated-usernames.png)

---

## Question 505

### Question

Which user ID experienced the most account logins from distinct IP-address and User-Agent combinations?

### Answer

`Tom2014@msn.com`

### SPL Query

```spl
index="botsv2" sourcetype="stream:http" site="store.froth.ly"
uri="/magento2/customer/account/*"
uri_path="/magento2/customer/account/loginPost/"
| eval decoded_form_data=urldecode(form_data)
| rex field=decoded_form_data "login\[username\]=(?<username>[^&]+)"
| where isnotnull(username)
| eval ip_user_agent=src_ip." | ".http_user_agent
| stats dc(ip_user_agent) as distinct_ip_user_agent_combinations
        dc(src_ip) as distinct_ip_addresses
        dc(http_user_agent) as distinct_user_agents
        count as login_events
        values(src_ip) as src_ip
        values(http_user_agent) as http_user_agent
        by username
| sort - distinct_ip_user_agent_combinations - login_events
```

### Analysis

`Tom2014@msn.com` appears with five distinct IP/User-Agent combinations, made from five source IPs and five different User-Agent strings across five login events.

![User with the most distinct IP and User-Agent login combinations](../assets/series-500/question-505-most-distinct-login-ip-user-agent-combinations.png)

---

## Question 506

### Question

What is the most popular coupon code successfully used on the site?

### Answer

`WINTER2017`

### SPL Query

```spl
index="botsv2" sourcetype="stream:http" site="store.froth.ly"
http_method="PUT"
uri_path="/magento2/rest/default/V1/carts/mine/coupons/*"
dest_content="true"
| rex field=uri_path "/coupons/(?<coupon>[^/?]+)"
| stats count by coupon
| sort - count
```

### Analysis

Filtering on `dest_content="true"` keeps accepted coupon submissions. `WINTER2017` is the most frequently accepted code, with three successful uses.

![Most frequently accepted coupon code](../assets/series-500/question-506-most-popular-successful-coupon-code.png)

---

## Question 507

### Question

Which password appears most often across different users logging into the Frothly store?

### Answer

`HardwareBasedEasterEggs2017`

### SPL Query

```spl
index="botsv2" sourcetype="stream:http" site="store.froth.ly"
uri_path="/magento2/customer/account/loginPost/"
| eval decoded_form_data=urldecode(form_data)
| rex field=decoded_form_data "login\[username\]=(?<username>[^&]+)&login\[password\]=(?<password>[^&]+)"
| where isnotnull(username) AND isnotnull(password)
| stats dc(username) as distinct_users values(username) as usernames by password
| sort - distinct_users
```

### Analysis

The password `HardwareBasedEasterEggs2017` is shared by 19 distinct user accounts, making it the most reused password in the observed login data.

![Password shared by the largest number of user accounts](../assets/series-500/question-507-most-reused-password-across-users.png)

---

## Question 508

### Question

Which HTML page was most clicked before users landed on `http://store.froth.ly/magento2/checkout/` on August 19?

### Answer

`http://store.froth.ly/magento2/mens-frothly-tee.html`

### SPL Query

```spl
index="botsv2" sourcetype="stream:http"
earliest=1503126000 latest=1503212400
uri_path="/magento2/checkout/*"
| where isnotnull(http_referrer)
| stats count as clicks by http_referrer
| sort - clicks
```

### Analysis

The time range is restricted to August 19 using the epoch boundaries supplied in the question. The `http_referrer` field records the page visited immediately before checkout.

The most common referrer appears in five events:

```text
http://store.froth.ly/magento2/mens-frothly-tee.html
```

![Most common HTTP referrer before checkout on August 19](../assets/series-500/question-508-most-common-checkout-referrer.png)

---

## Question 509

### Question

Which HTTP User-Agent is associated with a fraudster who appears to be unsuccessfully testing multiple coupon codes?

### Answer

```text
Mozilla/5.0 (Windows NT 6.333; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/59.0.3071.115 Safari/537.36
```

### SPL Query

```spl
index="botsv2" sourcetype="stream:http" site="store.froth.ly"
http_method="PUT"
uri_path="/magento2/rest/default/V1/carts/mine/coupons/*"
| rex field=uri_path "/coupons/(?<coupon>[^/?]+)"
| rex field=dest_content "\"message\":\"(?<message>[^\"]+)\""
| where message="Coupon code is not valid"
| stats count as failed_attempts
        dc(coupon) as distinct_failed_coupons
        values(coupon) as failed_coupons
        by http_user_agent
| sort - failed_attempts
```

### Analysis

One User-Agent is associated with 99 unsuccessful attempts using 99 distinct coupon codes. Its unusual `Windows NT 6.333` token does not correspond to a standard Windows version and strengthens the automated-fraud hypothesis.

![Fraudster User-Agent associated with 99 failed coupon attempts](../assets/series-500/question-509-fraudster-user-agent.png)

---

## Series 500 Findings

The Series 500 evidence demonstrates how web-session and fraud investigations can be performed directly from `stream:http` telemetry:

1. Magento `form_key` values can correlate actions across a full user clickstream.
2. Seven distinct users are associated with orders worth at least $1,000.
3. `bkildcare@yandex.com` edited a profile before submitting a $1,552 order in the same session.
4. `200 Franklin St` is reused across multiple accounts under mismatched address conditions.
5. Accounts under `elude.in` use sequential, machine-generated-looking usernames.
6. `Tom2014@msn.com` logged in from the largest variety of IP/User-Agent combinations.
7. `WINTER2017` is the most popular successfully applied coupon code.
8. `HardwareBasedEasterEggs2017` is shared by 19 distinct accounts.
9. The men's Frothly tee page is the most common referrer immediately before checkout on August 19.
10. A malformed User-Agent performed 99 failed coupon tests, strongly suggesting automated coupon abuse.

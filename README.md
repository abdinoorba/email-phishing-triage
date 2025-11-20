
---
#  **PHISHING EMAIL HEADER ANALYSIS**

### *Static Examination of Email Metadata and Delivery Paths*

---

## **1. Introduction**

Email remains one of the most common paths through which organizations receive malicious activity. Attackers often rely on social engineering, spoofed identities, and manipulated metadata to deliver phishing messages that appear trustworthy at first glance. While automated tools exist to filter such messages, many threats are still raised to security teams for manual review.

This writeup presents a structured approach to examining email headers to determine whether a message shows signs of spoofing or malicious intent. By reviewing metadata such as sender identity fields, authentication results, and the routing path an email takes across servers, it is possible to evaluate legitimacy without interacting with the email content itself.

---

## **2. Purpose of the Exercise**

The goal of this analysis is to:

* practice reviewing raw email headers,
* identify inconsistencies or anomalies that indicate possible phishing,
* understand how different components of an email relate to each other,
* and establish a clear, methodical way to document findings.

The focus is on **static analysis only** and no dynamic execution, sandboxing, or external threat intelligence lookups.

---

## **3. Background**

Email headers contain detailed information generated as a message travels from the sender to the recipient. These fields show:

* who claims to have sent the message,
* which servers handled it,
* what authentication checks were performed,
* and whether any identities or domains are misaligned.

Because phishing attempts often rely on forging sender identity, exploiting misconfigurations, or routing mail through unusual servers, header inspection can reveal patterns that may not be visible in the body of the message.

Key components examined in this report include:

### **3.1 Identity Fields**

* `From`
* `Reply-To`
* `Return-Path`

These often reveal mismatched or impersonated domains.

### **3.2 Authentication Results**

* SPF
* DKIM
* DMARC

These provide signals about whether the message originates from infrastructure authorized by the domain owner.

### **3.3 Routing (Received Path)**

Each mail server adds an entry to the `Received:` chain, allowing reconstruction of the delivery path.

### **3.4 Additional Metadata**

* Message-ID formats
* X-Mailer values
* Originating IP addresses
* Timestamp patterns

These details often distinguish legitimate senders from automated scripts or improvised mail servers.

---

## **4. Methodology**

For each email sample, the following steps are taken:

1. **Review sender identity fields**
   Compare the domains and addresses in `From`, `Reply-To`, and `Return-Path`.

2. **Check authentication information**
   Inspect SPF, DKIM, and DMARC indicators when available.

3. **Analyze the routing path**
   Review each `Received` header for unusual servers, mismatched hostnames, or unexpected geography.

4. **Inspect auxiliary fields**
   Look for unusual X-Mailer values, formatting inconsistencies, and signs of automation.

5. **Determine overall assessment**
   Based on the combination of observations above.

The findings for each message are documented in Section 5.

---

## **5. Email Sample Analyses**


---

### 5.1 Email Sample #1 – “Password Expiring: Immediate Action Required”

**Raw header and body (excerpt)**

```text
Return-Path: <no-reply@m1crosoft-security.com>
Received: from m1crosoft-security.com (185.243.112.51)
    by outlook.office365.com with ESMTPS id 34kdf992jkd3
    for <sarah.ali@westfieldlogistics.com>;
    Tue, 21 Jan 2025 08:42:51 +0000
Received-SPF: Fail (protection.outlook.com: domain m1crosoft-security.com
    does not designate 185.243.112.51 as a permitted sender)
Authentication-Results: spf=fail; dkim=none; dmarc=fail
From: "Microsoft Account" <no-reply@m1crosoft-security.com>
Reply-To: verification@m1crosoftalerts-support.com
To: Sarah Ali <sarah.ali@westfieldlogistics.com>
Subject: Password Expiring: Immediate Action Required
Message-ID: <f92k3nb239jkds@m1crosoft-security.com>
Date: Tue, 21 Jan 2025 08:42:48 +0000
MIME-Version: 1.0
Content-Type: text/html; charset=UTF-8

<html>
Your Microsoft password expires today.<br>
Click here to keep using your account:<br>
<a href="hxxps://m1crosoft-security-check[.]com/login">Verify Now</a>
</html>
```

**Assessment:**
Likely phishing (credential-harvesting).

**Key observations**

* **Lookalike domains:**
  The sender uses `m1crosoft-security.com` (with a “1” instead of “i”) and links to `m1crosoft-security-check[.]com`. Both imitate Microsoft but are not official Microsoft domains.

* **Authentication failures:**
  `spf=fail`, `dkim=none`, and `dmarc=fail` indicate the sending server at `185.243.112.51` is not authorized for this domain and the message is not cryptographically signed.

* **Identity misalignment:**
  `From` claims “Microsoft Account” at `m1crosoft-security.com`, while `Reply-To` points to `m1crosoftalerts-support.com`, a different domain. This is consistent with attempts to redirect replies to attacker-controlled mailboxes.

* **Social engineering:**
  The subject and body combine urgency (“expires today”, “Immediate Action Required”) with an account-access threat and a login-style URL path (`/login`), which is typical of credential-stealing pages.

**Conclusion**

The combination of brand impersonation, failed email authentication, mismatched reply domain, and an urgent password-reset lure strongly indicates a phishing email designed to capture the recipient’s Microsoft credentials.


---

### **5.2 Email Sample #2 – “Document Pending Signature” (Fake DocuSign Request)**

**Raw header and body (excerpt)**

```text
Return-Path: <no-reply@d0cusign-mail.com>
Received: from d0cusign-mail.com (185.72.178.44)
From: DocuSign <no-reply@d0cusign-mail.com>
To: Daniel Mensah <daniel.mensah@northernpacificholdings.com>
Subject: Document Pending Signature
Authentication-Results: spf=fail; dkim=none; dmarc=fail
Date: Tue, 21 Jan 2025 11:12:03 +0000
Content-Type: text/html

<html>
You have an urgent document waiting.<br>
<a href="hxxps://d0cusign-review-secure[.]com/document">Sign Now</a>
</html>
```

**Assessment:**
Likely phishing (Fake DocuSign request designed for credential or document theft).

**Key observations**

* **Lookalike sender domain:**
  The domain `d0cusign-mail.com` swaps the “o” for a zero. Legitimate DocuSign emails come from domains such as `docusign.net` or `docusign.com`.

* **Authentication failures:**
  SPF, DKIM, and DMARC all fail, indicating this server (`185.72.178.44`) is not authorized to send on behalf of the claimed domain and is not signing messages with recognized keys.

* **Brand impersonation:**
  The sender display name “DocuSign” and subject line about a pending document are typical of phishing attempts that imitate trusted e-signature services.

* **Suspicious link:**
  The body links to `d0cusign-review-secure[.]com/document`, another lookalike domain. The path (`/document`) suggests a fake signing or login page.

* **Urgency cue:**
  The phrase “You have an urgent document waiting” is consistent with lures designed to trigger immediate action without scrutiny.

**Conclusion**

The mismatched domain, failed authentication, lookalike brand pattern, and link to a non-DocuSign domain strongly indicate that this is a fake DocuSign request intended to harvest credentials or sensitive documents.


---

### **5.3 Email Sample #3 – “Updated Salary Structure for 2025” (HR Impersonation / Credential Stealer)**

**Raw header and body (excerpt)**

```text
Return-Path: <no-reply@hr-portal-files.com>
Received: from 194.187.249.21
From: HR Portal <no-reply@company-hr.com>
To: Melissa Carter <melissa.carter@oakridgeindustrialgroup.com>
Subject: Updated Salary Structure for 2025
Reply-To: hr-secure@hr-portal-files.com
Message-ID: <hr2025@company-hr.com>
Date: Tue, 21 Jan 2025 12:22:33 +0000
Authentication-Results: spf=fail; dkim=none; dmarc=reject
Content-Type: text/html

<html>
Your salary structure has been updated.<br>
Login to view:<br>
<a href="hxxps://company-hr-portal[.]com/login">View Document</a>
</html>
```

**Assessment:**
Likely phishing (HR impersonation; credential harvesting).

**Key observations**

* **Misaligned domains:**
  The `From` field uses `no-reply@company-hr.com`, while the `Return-Path` and `Reply-To` use `hr-portal-files.com`. These inconsistencies are common in HR-themed phishing emails attempting to mimic internal systems.

* **Authentication failures:**
  SPF fails, DKIM is missing, and DMARC explicitly rejects the message. This indicates the sending server (`194.187.249.21`) is not authorized for either domain and the message is not properly authenticated.

* **HR-themed lure:**
  The subject “Updated Salary Structure for 2025” is designed to draw immediate attention. Salary updates are sensitive topics and often exploited in targeted phishing attempts.

* **Suspicious link:**
  The body directs the user to `company-hr-portal[.]com/login`, another unrelated domain. The login-themed URL structure suggests an attempt to collect credentials from employees who believe they’re accessing an internal HR page.

* **Reply-to redirection:**
  `Reply-To: hr-secure@hr-portal-files.com` routes responses to a completely different domain, which is consistent with attempts to receive employee replies or follow-up messages.

**Conclusion**

The email displays multiple strong indicators of phishing: inconsistent domains, failed authentication checks, an HR-related lure, and a credential-collection link. These elements align with typical HR impersonation campaigns aimed at harvesting employee login credentials.

---

### **5.4 Email Sample #4 – “Are you available now?” (CEO Impersonation / BEC Fraud)**

**Raw header and body (excerpt)**

```text
Return-Path: <ceo.personal@outlook.com>
Received: from BN7NAM12FT065.mail.protection.outlook.com (40.107.220.45)
    by mail.oakridgeindustrialgroup.com (10.20.1.12)
From: "John Adams - CEO" <ceo.personal@outlook.com>
Reply-To: ceo.personal@outlook.com
To: Finance Team <finance@oakridgeindustrialgroup.com>
Subject: Are you available now?
Date: Tue, 21 Jan 2025 10:02:14 -0500
Message-ID: <CAF9182n4d3f9v2@outlook.com>
Content-Type: text/plain; charset="UTF-8"

Can you do me a quick task? I'm in a meeting and need help urgently.
```

**Assessment:**
Suspicious; consistent with Business Email Compromise (BEC) impersonation.

**Key observations**

* **Legitimate sending infrastructure:**
  The email originates from `outlook.com` and is routed through Microsoft’s standard outbound protection hosts (`mail.protection.outlook.com`). SPF, DKIM, and DMARC would likely pass in this scenario. This aligns with a known BEC pattern where attackers use real cloud email accounts rather than spoofing.

* **Use of a personal email account:**
  The CEO is supposedly messaging from `ceo.personal@outlook.com` rather than a corporate domain. This is a common red flag in impersonation attempts, especially when contacting finance or executive assistants.

* **Minimal content and urgency cues:**
  Short, vague messages asking if the recipient is available, paired with urgency (“need help urgently”), are hallmarks of the early stages of BEC workflows. Attackers often escalate to wire-transfer or gift-card requests once the target responds.

* **No inconsistencies in identity fields:**
  Unlike typical phishing, the `From`, `Reply-To`, and `Return-Path` fields match. This lack of technical anomalies is consistent with BEC, where attackers rely on **social engineering rather than domain spoofing**.

* **Lack of corporate formatting:**
  No signature, no internal footer, no professional formatting. Executives normally use company email with standard templates or signatures.

**Conclusion**

While the header passes most technical checks and uses legitimate Outlook infrastructure, the combination of a personal email address, executive impersonation, and urgency-based social engineering strongly suggests a BEC attempt. These attacks rely on human trust rather than technical deception, which is consistent with the structure of this message.

---

### **5.5 Email Sample #5 – “Invoice #8822 Attached” (Malware Delivery / Invoice Scam)**

**Raw header and body (excerpt)**

```text
Return-Path: <billing@invoice-storage.net>
Received: from invoice-storage.net (185.136.234.18)
From: Billing Department <billing@company.com>
To: Accounts Payable <accounts@ridgevalleylogistics.com>
Subject: Invoice #8822 Attached
Date: Fri, 24 Jan 2025 12:44:17 +0000
Content-Type: multipart/mixed; boundary="001a1145bc2f784a5e05f73a8d12"

--001a1145bc2f784a5e05f73a8d12
Content-Type: text/plain

Please see the attached invoice.

--abc123xyz
Content-Type: application/vnd.ms-excel; name="invoice.xls"
Content-Disposition: attachment; filename="invoice.xls"
Content-Transfer-Encoding: base64

dGVzdCBtYWx3YXJlIGZpbGUgY29udGVudAo=
```

**Assessment:**
Likely malware delivery (invoice-themed phishing with malicious attachment).

**Key observations**

* **Mismatched sender identity:**
  The `From` header claims to be the Billing Department at `company.com`, but the actual sending infrastructure (`Return-Path` and `Received` from `invoice-storage.net`) uses an unrelated domain and external IP (`185.136.234.18`). This inconsistency is common in malware-themed invoice scams.

* **Suspicious attachment type:**
  The attached file is named `invoice.xls`. Excel files delivered via email are a frequent vector for malware, often using macros or embedded scripts. The attachment has a base64-encoded payload, consistent with malware delivery formatting.

* **Missing authentication alignment:**
  Although SPF/DKIM/DMARC results are not explicitly listed here, the mismatch between claimed `From` domain and sending server strongly suggests authentication misalignment if evaluated.

* **Generic content and minimal message body:**
  The body contains a single line (“Please see the attached invoice”), which is typical for malware campaigns seeking to minimize text that could be flagged by filters.

* **Mailer/engine observation:**
  No `X-Mailer` or sending engine metadata is present. This lack of detail is often seen in emails sent from low-cost SMTP servers or VPS-based spam infrastructure.

**Conclusion**

The sender domain inconsistency, use of an attached Excel file, minimal body content, and external sending infrastructure all point toward a malware-delivery attempt disguised as an invoice notification. These characteristics match common patterns in financially targeted phishing campaigns distributing malicious attachments.


---

## **6. Observations**

Across the sample set, the emails demonstrated a range of phishing and social-engineering techniques. Several recurring patterns were identified:

### **Identity and Domain Issues**

* Misalignment between sender identity fields (`From`, `Reply-To`, `Return-Path`)
* Use of lookalike or visually deceptive domains intended to imitate trusted services
* Domain combinations that do not logically belong together (e.g., HR-themed messages sent from unrelated external domains)

### **Authentication and Infrastructure Patterns**

* Frequent SPF, DKIM, and DMARC failures in spoofed or misconfigured messages
* Messages routed through unexpected or low-reputation mail servers
* Absence of mail-engine metadata (e.g., missing `X-Mailer`), commonly seen in emails generated by simple SMTP scripts or VPS-based mailers
* In contrast, BEC-style samples originating from legitimate cloud services (e.g., Outlook.com) showed no authentication failures, relying instead on social tactics

### **Social Engineering Characteristics**

* Strong urgency cues (“Immediate Action Required”, “Are you available now?”)
* Themes involving HR updates, invoice requests, account verification, or executive messaging
* Minimal or generic message content designed to elicit quick responses without scrutiny
* Use of emotionally or operationally impactful topics (salary updates, CEO requests, financial approvals)

### **Delivery Mechanisms**

* Credential-harvesting links leading to imitation login portals
* Malicious or suspicious attachments disguised as invoices or documents
* Emails that rely entirely on social engineering (BEC) rather than technical deception, making header context critical

These patterns illustrate how phishing attempts blend technical inconsistencies, domain misuse, and social-engineering techniques to bypass defenses and target users.

---

## **7. Conclusion**

This analysis applied a structured method for reviewing email headers to identify indicators of phishing, impersonation, or malicious intent. By examining the relationships between sender identity fields, authentication results, infrastructure details, routing paths, and message themes, it is possible to draw reliable conclusions without opening or executing potentially harmful content.

The sample set included several categories of threats such as brand impersonation, HR-themed credential theft, malicious attachments, and business email compromise (BEC). Each category required attention to different aspects of the headers, demonstrating the value of combining technical inspection with contextual understanding of message behavior.

Systematic header analysis supports informed decision-making about whether a message should be treated as suspicious, escalated for further investigation, or blocked to protect users and systems.

---

## **8. Recommended Actions When Phishing Is Confirmed**

Once an email is assessed as phishing or malicious, several steps help protect users and contain potential impact.

### **8.1 User Protection**

* Advise the recipient not to open links or attachments.
* Confirm whether the user interacted with the email in any way.
* If credentials were entered, initiate a password reset and review recent account activity.

### **8.2 Containment**

* Block sender domains, URLs, and IP addresses at the email gateway or security tools.
* Add malicious indicators to web filtering or proxy blocklists.
* Remove or quarantine the email from other mailboxes if it was sent to multiple employees.

### **8.3 Investigation**

* Check whether other users received similar messages.
* Review mail logs for additional activity tied to the same domain, IP, or subject pattern.
* If attachments were opened, review host logs and run additional endpoint checks as needed.

### **8.4 Reporting and Documentation**

* Record indicators of compromise (IOCs), including:

  * Domain names
  * URLs
  * Email addresses
  * IP addresses
  * Attachment filenames or hashes (if present)
* Document the phishing technique used and any user interaction.

### **8.5 Long-Term Measures**

* Reinforce awareness with targeted reminders to staff.
* Review the organization’s SPF, DKIM, and DMARC configurations.
* Evaluate email-filtering rules and adjust thresholds if required.



---

## **Methodology for Sample Construction**

The email samples included in this report were **synthetically created** to mirror realistic phishing behaviors. Each example was designed using publicly documented patterns observed in credential-harvesting attempts, business email compromise (BEC), malware delivery via attachments, brand impersonation, and HR or finance-themed phishing campaigns. Techniques reflected in the samples include:

* use of deceptive or lookalike domains
* mismatched identity fields (`From`, `Reply-To`, `Return-Path`)
* SPF, DKIM, and DMARC failures
* credential-theft URLs modeled after imitation login portals
* Base64-encoded attachments to represent common malware-delivery methods
* simple text-based BEC messages sent through legitimate cloud mail providers

The headers were constructed manually to reproduce common structures found in phishing emails, including realistic server hops, MIME boundaries, and attachment metadata. No samples were taken from real organizations or individual mailboxes, and no personal or confidential data is included. These controlled examples are intended solely for training and demonstration in email-header analysis.

---


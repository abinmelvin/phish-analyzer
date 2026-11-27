# Phishing Email Analyzer

A Python tool that automates **phishing email triage**, the most common task in a Security Operations Center (SOC).

It takes a raw email file (`.eml`), runs the same checks a SOC analyst performs manually, and produces a **risk-scored triage report** with extracted **IOCs** and **recommended actions**.

## Why I built this
SOC analysts investigate user-reported phishing emails every day. Doing this by hand means reading raw headers, decoding links and hashing attachments for every email. I built this tool to automate that first-level analysis and to deepen my understanding of how phishing attacks work.

## Features

| Area | Checks performed |
|---|---|
| **Header analysis** | SPF / DKIM / DMARC results · From vs Reply-To vs Return-Path mismatch · display-name brand spoofing · brands sent from free webmail · originating IP from the `Received` chain |
| **URL analysis** | Link text vs real destination mismatch · look-alike domains (`paypa1` → `paypal`) · raw IP URLs · URL shorteners · `@` tricks in URLs · punycode / homograph domains · abused TLDs · unencrypted HTTP · excessive subdomains |
| **Attachment analysis** | SHA256 / MD5 hashing · dangerous file types (`.exe`, `.js`, `.hta`, `.iso`, `.lnk`...) · double extensions (`invoice.pdf.exe`) · macro-enabled Office files · archives |
| **Content analysis** | Urgency and social-engineering phrases |
| **Threat intelligence** | Optional VirusTotal lookups for URLs and file hashes |
| **Output** | Risk score (0–100), verdict, findings, IOC list, recommended actions, JSON export |

## MITRE ATT&CK mapping
- **T1566.001**: Phishing: Spearphishing Attachment
- **T1566.002**: Phishing: Spearphishing Link
- **T1036.007**: Masquerading: Double File Extension
- **T1656**: Impersonation

## Usage

No external libraries are needed. It uses only the Python 3 standard library.

```bash
# Basic analysis
python3 phish_analyzer.py samples/phishing_sample.eml

# Save a JSON report (e.g. to feed into a SIEM)
python3 phish_analyzer.py samples/phishing_sample.eml --json report.json

# With VirusTotal enrichment (free API key from virustotal.com)
export VT_API_KEY="your_api_key_here"
python3 phish_analyzer.py samples/phishing_sample.eml --vt
```

**How to get a `.eml` file:** in Gmail, open an email → ⋮ → *Download message*. In Outlook, drag the email to your desktop or use *Save as*.

## Example output

```
 RISK SCORE : 100/100
 VERDICT    : HIGH RISK - likely phishing

 [Headers]
   (+20) SPF result: fail
   (+20) DMARC result: fail
   (+15) Reply-To domain (gmail.com) differs from From domain (paypal-support.com)
   (+25) Display name/sender mentions 'paypal' but domain is paypal-support.com

 [URLs]
   (+25) Link text shows 'https://www.paypal.com/signin' but points to paypa1-secure-login.xyz
   (+25) Domain imitates 'paypal' but is not official: paypa1-secure-login.xyz
   (+15) '@' in URL hides real host: http://192.168.10.5@45.133.1.20/login.php

 [Attachments]
   (+30) Double extension (disguised file): Invoice_Nov2026.pdf.exe
```

<!-- Add a screenshot of your own terminal output here: ![report](screenshots/report.png) -->

## How the scoring works
Each finding adds points (see `WEIGHTS` in the code). The total is capped at 100:

| Score | Verdict |
|---|---|
| 60–100 | **HIGH RISK**: likely phishing |
| 30–59 | **MEDIUM RISK**: suspicious, investigate manually |
| 0–29 | **LOW RISK**: no strong indicators |

## Limitations
- Detection is heuristic (rule-based), so a well-crafted phishing email from a compromised legitimate account can score low. Analyst review is still needed.
- Look-alike detection covers a fixed list of common brands.
- The free VirusTotal API is limited to 4 requests per minute.

## Roadmap
- [ ] AbuseIPDB lookup for the sender IP
- [ ] urlscan.io screenshots of suspicious links
- [ ] Web interface (Flask / Streamlit) for uploading emails
- [ ] Send results to Wazuh / Splunk as alerts
- [ ] Analyze a whole folder of emails at once

## Disclaimer
For educational and defensive use only. The sample phishing email in `samples/` is fake and contains no real malware.

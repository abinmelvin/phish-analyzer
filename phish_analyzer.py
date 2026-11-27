#!/usr/bin/env python3
"""
Phishing Email Analyzer
-----------------------
Reads a raw email file (.eml) and performs the same checks a SOC analyst
does during phishing triage:

  1. Header analysis   - SPF / DKIM / DMARC, sender mismatches, spoofed names
  2. URL analysis      - extracts links and flags suspicious patterns
  3. Attachment checks - hashes files and flags risky file types
  4. Content analysis  - urgency / social-engineering language
  5. Threat intel      - optional VirusTotal lookups (needs a free API key)

It then calculates a risk score and prints a triage report with IOCs.

Usage:
    python phish_analyzer.py email.eml
    python phish_analyzer.py email.eml --json report.json
    python phish_analyzer.py email.eml --vt        (needs VT_API_KEY env variable)
"""

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
import time
import urllib.request
import base64
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

# --------------------------------------------------------------------------
# Detection data
# --------------------------------------------------------------------------

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc",
}

# TLDs frequently abused in phishing campaigns
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf",
    "ga", "work", "support", "rest", "fit", "live", "icu", "buzz",
}

# Brands commonly impersonated 
BRANDS = {
    "paypal": ["paypal.com"],
    "microsoft": ["microsoft.com", "outlook.com", "live.com", "office.com"],
    "office365": ["microsoft.com", "office.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.ae", "amazon.co.uk"],
    "netflix": ["netflix.com"],
    "google": ["google.com", "gmail.com"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
    "linkedin": ["linkedin.com"],
    "facebook": ["facebook.com", "meta.com"],
    "instagram": ["instagram.com"],
    "bank": [],  # generic, only flagged when sender is a free webmail
}

FREE_MAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com",
    "protonmail.com", "mail.com", "gmx.com", "yandex.com", "icloud.com",
}

# Attachment extensions that can run code or are common malware carriers
DANGEROUS_EXT = {
    "exe", "scr", "bat", "cmd", "com", "pif", "js", "jse", "vbs", "vbe",
    "wsf", "hta", "ps1", "msi", "lnk", "iso", "img", "jar", "html", "htm",
    "svg", "one",
}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xlam"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "ace"}

URGENCY_PHRASES = [
    "urgent", "immediately", "within 24 hours", "within 48 hours",
    "account suspended", "account will be suspended", "account locked",
    "verify your account", "confirm your identity", "unusual activity",
    "unauthorized", "payment failed", "update your payment", "final notice",
    "action required", "password expires", "password will expire",
    "click here", "login to", "log in to", "reset your password",
    "invoice attached", "wire transfer", "gift card", "you have won",
    "limited time", "security alert",
]

# Points added to the risk score for each finding type
WEIGHTS = {
    "spf_fail": 20, "dkim_fail": 15, "dmarc_fail": 20, "auth_missing": 5,
    "reply_to_mismatch": 15, "return_path_mismatch": 10,
    "display_name_spoof": 25, "freemail_brand": 15,
    "url_ip": 20, "url_shortener": 10, "url_suspicious_tld": 10,
    "url_punycode": 15, "url_at_symbol": 15, "url_lookalike": 25,
    "url_text_mismatch": 25, "url_no_https": 5, "url_many_subdomains": 10,
    "attach_dangerous": 30, "attach_macro": 25, "attach_double_ext": 30,
    "attach_archive": 10, "urgency": 5, "vt_malicious": 40,
}

# --------------------------------------------------------------------------

class LinkExtractor(HTMLParser):
    """Collects <a href> links together with the visible text of each link."""

    def __init__(self):
        super().__init__()
        self.links = []          # list of (href, visible_text)
        self._current = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._current = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._current is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._current is not None:
            self.links.append((self._current, "".join(self._text).strip()))
            self._current = None


def domain_of(address):
    """Return the domain part of an email address (lowercase)."""
    _, addr = parseaddr(address or "")
    return addr.split("@")[-1].lower() if "@" in addr else ""


def base_domain(host):
    """Very simple registrable-domain guess: last two labels (paypal.com)."""
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "gov", "ac"}:
        return ".".join(parts[-3:])   # handles example.co.uk
    return ".".join(parts[-2:])


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def normalize_lookalike(text):
    """Undo common character swaps used in look-alike domains (paypa1 -> paypal)."""
    swaps = {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
             "rn": "m", "vv": "w"}
    text = text.lower()
    for fake, real in swaps.items():
        text = text.replace(fake, real)
    return text


# The analyzer
# --------------------------------------------------------------------------

class PhishingAnalyzer:
    def __init__(self, path, use_vt=False):
        with open(path, "rb") as f:
            self.msg = BytesParser(policy=policy.default).parse(f)
        self.path = path
        self.use_vt = use_vt
        self.findings = []       # list of dicts: {category, type, detail, points}
        self.iocs = {"ips": set(), "domains": set(), "urls": set(), "hashes": set(),
                     "emails": set()}
        self.info = {}

    # -- record a finding ---------------------------------------------------
    def flag(self, category, ftype, detail):
        self.findings.append({
            "category": category, "type": ftype, "detail": detail,
            "points": WEIGHTS.get(ftype, 0),
        })

    # -- 1. Headers ---------------------------------------------------------
    def analyze_headers(self):
        m = self.msg
        from_hdr = str(m.get("From", ""))
        display_name, from_addr = parseaddr(from_hdr)
        from_domain = domain_of(from_hdr)
        reply_domain = domain_of(str(m.get("Reply-To", "")))
        return_domain = domain_of(str(m.get("Return-Path", "")))

        self.info.update({
            "subject": str(m.get("Subject", "")),
            "from": from_hdr,
            "reply_to": str(m.get("Reply-To", "")),
            "return_path": str(m.get("Return-Path", "")),
            "date": str(m.get("Date", "")),
            "message_id": str(m.get("Message-ID", "")),
        })
        if from_addr:
            self.iocs["emails"].add(from_addr.lower())

        # SPF / DKIM / DMARC from Authentication-Results (+ Received-SPF)
        auth = " ".join(str(h) for h in (m.get_all("Authentication-Results") or []))
        auth += " " + " ".join(str(h) for h in (m.get_all("Received-SPF") or []))
        auth = auth.lower()
        results = {}
        for mech in ("spf", "dkim", "dmarc"):
            match = re.search(mech + r"\s*=\s*(\w+)", auth)
            if not match and mech == "spf":
                match = re.search(r"^\s*(pass|fail|softfail|neutral|none)", auth)
            results[mech] = match.group(1) if match else "not found"
        self.info["authentication"] = results

        for mech, result in results.items():
            if result in ("fail", "softfail", "permerror", "temperror"):
                self.flag("Headers", f"{mech}_fail", f"{mech.upper()} result: {result}")
            elif result in ("none", "not found"):
                self.flag("Headers", "auth_missing", f"{mech.upper()} result: {result}")

        # Sender mismatches
        if reply_domain and from_domain and base_domain(reply_domain) != base_domain(from_domain):
            self.flag("Headers", "reply_to_mismatch",
                      f"Reply-To domain ({reply_domain}) differs from From domain ({from_domain})")
            self.iocs["emails"].add(parseaddr(self.info["reply_to"])[1].lower())
        if return_domain and from_domain and base_domain(return_domain) != base_domain(from_domain):
            self.flag("Headers", "return_path_mismatch",
                      f"Return-Path domain ({return_domain}) differs from From domain ({from_domain})")

        # Display name impersonation: "PayPal Support" <x@random.com>
        name_lower = display_name.lower()
        for brand, legit in BRANDS.items():
            if brand in name_lower or brand in from_addr.lower().split("@")[0]:
                if from_domain in FREE_MAIL_DOMAINS:
                    self.flag("Headers", "freemail_brand",
                              f"Claims to be '{brand}' but sent from free webmail ({from_domain})")
                elif legit and base_domain(from_domain) not in legit:
                    self.flag("Headers", "display_name_spoof",
                              f"Display name/sender mentions '{brand}' but domain is {from_domain}")
                break

        # Received chain - originating IPs (bottom header = first hop)
        hops = []
        for hdr in reversed(m.get_all("Received") or []):
            for ip in re.findall(r"\[?(\d{1,3}(?:\.\d{1,3}){3})\]?", str(hdr)):
                try:
                    if ipaddress.ip_address(ip).is_global:
                        hops.append(ip)
                        self.iocs["ips"].add(ip)
                except ValueError:
                    pass
        self.info["received_ips"] = hops
        self.info["origin_ip"] = hops[0] if hops else "unknown"

    # -- 2. Body / URLs -----------------------------------------------------
    def get_bodies(self):
        plain, html = "", ""
        for part in self.msg.walk():
            if part.is_multipart() or part.get_filename():
                continue
            ctype = part.get_content_type()
            try:
                content = part.get_content()
            except Exception:
                content = part.get_payload(decode=True).decode("utf-8", "ignore")
            if ctype == "text/plain":
                plain += content
            elif ctype == "text/html":
                html += content
        return plain, html

    def analyze_urls(self, plain, html):
        # Plain text: regex. HTML: only real <a href> targets (not visible text)
        urls = set(re.findall(r"https?://[^\s\"'<>)]+", plain))

        # Visible link text vs real destination
        parser = LinkExtractor()
        parser.feed(html)
        for href, text in parser.links:
            if href and href.startswith("http"):
                urls.add(href)
                text_dom = re.search(r"([a-z0-9-]+\.)+[a-z]{2,}", text.lower())
                href_host = (urlparse(href).hostname or "").lower()
                if text_dom and href_host and base_domain(text_dom.group(0)) != base_domain(href_host):
                    self.flag("URLs", "url_text_mismatch",
                              f"Link text shows '{text}' but points to {href_host}")

        self.info["urls"] = sorted(urls)
        for url in urls:
            self.iocs["urls"].add(url)
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
            if not host:
                continue

            official = {d for v in BRANDS.values() for d in v}
            if not is_ip(host) and base_domain(host) not in URL_SHORTENERS | official:
                self.iocs["domains"].add(host)
            tld = host.rsplit(".", 1)[-1]

            if is_ip(host):
                self.flag("URLs", "url_ip", f"URL uses a raw IP address: {url}")
                self.iocs["ips"].add(host)
            if base_domain(host) in URL_SHORTENERS:
                self.flag("URLs", "url_shortener", f"URL shortener hides destination: {url}")
            if tld in SUSPICIOUS_TLDS:
                self.flag("URLs", "url_suspicious_tld", f"Suspicious TLD .{tld}: {host}")
            if "xn--" in host:
                self.flag("URLs", "url_punycode", f"Punycode (possible homograph) domain: {host}")
            if "@" in parsed.netloc:
                self.flag("URLs", "url_at_symbol", f"'@' in URL hides real host: {url}")
            if parsed.scheme == "http":
                self.flag("URLs", "url_no_https", f"Unencrypted HTTP link: {url}")
            if host.count(".") >= 4:
                self.flag("URLs", "url_many_subdomains", f"Excessive subdomains: {host}")

            # Look-alike / brand-in-wrong-domain detection
            normalized = normalize_lookalike(host)
            for brand, legit in BRANDS.items():
                if not legit:
                    continue
                if brand in normalized and base_domain(host) not in legit:
                    self.flag("URLs", "url_lookalike",
                              f"Domain imitates '{brand}' but is not official: {host}")
                    break

    # -- 3. Attachments -----------------------------------------------------
    def analyze_attachments(self):
        attachments = []
        for part in self.msg.walk():
            name = part.get_filename()
            if not name:
                continue
            data = part.get_payload(decode=True) or b""
            sha256 = hashlib.sha256(data).hexdigest()
            md5 = hashlib.md5(data).hexdigest()
            attachments.append({"filename": name, "size": len(data),
                                "content_type": part.get_content_type(),
                                "sha256": sha256, "md5": md5})
            self.iocs["hashes"].add(sha256)

            exts = name.lower().split(".")[1:]
            last = exts[-1] if exts else ""
            if len(exts) >= 2 and last in DANGEROUS_EXT:
                self.flag("Attachments", "attach_double_ext",
                          f"Double extension (disguised file): {name}")
            elif last in DANGEROUS_EXT:
                self.flag("Attachments", "attach_dangerous", f"Dangerous file type .{last}: {name}")
            if last in MACRO_EXT:
                self.flag("Attachments", "attach_macro", f"Macro-enabled Office file: {name}")
            if last in ARCHIVE_EXT:
                self.flag("Attachments", "attach_archive", f"Archive may hide malware: {name}")
        self.info["attachments"] = attachments

    # -- 4. Content ---------------------------------------------------------
    def analyze_content(self, plain, html):
        text = (self.info.get("subject", "") + " " + plain + " " +
                re.sub(r"<[^>]+>", " ", html)).lower()
        hits = [p for p in URGENCY_PHRASES if p in text]
        self.info["urgency_phrases"] = hits
        for phrase in hits[:5]:            # cap so wording alone can't dominate
            self.flag("Content", "urgency", f"Social-engineering phrase: '{phrase}'")

    # -- 5. Threat intel -----------------------------------------
    def virustotal(self):
        key = os.environ.get("VT_API_KEY")
        if not key:
            print("[!] --vt used but VT_API_KEY is not set - skipping VirusTotal.\n")
            return
        results = {}

        def query(endpoint):
            req = urllib.request.Request(f"https://www.virustotal.com/api/v3/{endpoint}",
                                         headers={"x-apikey": key})
            try:
                with urllib.request.urlopen(req, timeout=20) as r:
                    stats = json.load(r)["data"]["attributes"]["last_analysis_stats"]
                    return stats
            except Exception as e:
                return {"error": str(e)}

        targets = [("urls/" + base64.urlsafe_b64encode(u.encode()).decode().strip("="), u)
                   for u in self.iocs["urls"]]
        targets += [("files/" + h, h) for h in self.iocs["hashes"]]
        for i, (endpoint, label) in enumerate(targets):
            if i:                       # free API = 4 requests per minute
                time.sleep(15)
            stats = query(endpoint)
            results[label] = stats
            if stats.get("malicious", 0) > 0:
                self.flag("Threat Intel", "vt_malicious",
                          f"VirusTotal: {stats['malicious']} engines flag {label}")
        self.info["virustotal"] = results

    # -- Run everything -----------------------------------------------------
    def run(self):
        self.analyze_headers()
        plain, html = self.get_bodies()
        self.analyze_urls(plain, html)
        self.analyze_attachments()
        self.analyze_content(plain, html)
        if self.use_vt:
            self.virustotal()

        score = min(sum(f["points"] for f in self.findings), 100)
        if score >= 60:
            verdict = "HIGH RISK - likely phishing"
        elif score >= 30:
            verdict = "MEDIUM RISK - suspicious, investigate"
        else:
            verdict = "LOW RISK - no strong phishing indicators"
        return score, verdict



# Report output
# --------------------------------------------------------------------------

def print_report(a, score, verdict):
    line = "=" * 70
    print(line)
    print(" PHISHING TRIAGE REPORT")
    print(line)
    print(f" File        : {a.path}")
    print(f" Subject     : {a.info['subject']}")
    print(f" From        : {a.info['from']}")
    print(f" Reply-To    : {a.info['reply_to'] or '-'}")
    print(f" Return-Path : {a.info['return_path'] or '-'}")
    print(f" Date        : {a.info['date']}")
    print(f" Origin IP   : {a.info['origin_ip']}")
    auth = a.info["authentication"]
    print(f" SPF / DKIM / DMARC : {auth['spf']} / {auth['dkim']} / {auth['dmarc']}")
    print(line)
    print(f" RISK SCORE : {score}/100")
    print(f" VERDICT    : {verdict}")
    print(line)

    if a.findings:
        print("\n FINDINGS")
        current = None
        for f in sorted(a.findings, key=lambda x: x["category"]):
            if f["category"] != current:
                current = f["category"]
                print(f"\n [{current}]")
            print(f"   (+{f['points']:>2}) {f['detail']}")
    else:
        print("\n No suspicious indicators found.")

    if a.info["attachments"]:
        print("\n ATTACHMENTS")
        for att in a.info["attachments"]:
            print(f"   - {att['filename']} ({att['size']} bytes, {att['content_type']})")
            print(f"     SHA256: {att['sha256']}")

    title = "IOCs (for blocking / SIEM search)" if score >= 30 else "OBSERVABLES (informational)"
    print(f"\n {title}")
    for kind, values in a.iocs.items():
        if values:
            print(f"   {kind.upper():<8}: " + "\n             ".join(sorted(values)))

    print("\n RECOMMENDED ACTIONS")
    if score >= 60:
        print("   - Quarantine / delete this email from all mailboxes")
        print("   - Block sender, domains and URLs at email gateway and proxy")
        print("   - Check if any user clicked the links or opened attachments")
        print("   - Reset credentials of any user who submitted data")
    elif score >= 30:
        print("   - Manually verify links/attachments in a sandbox (Any.run, urlscan.io)")
        print("   - Contact the sender through a known, separate channel")
    else:
        print("   - No action needed; close as benign if user report is resolved")
    print(line)


def main():
    ap = argparse.ArgumentParser(description="Analyze a .eml file for phishing indicators")
    ap.add_argument("eml", help="path to the .eml file")
    ap.add_argument("--json", metavar="FILE", help="also save the report as JSON")
    ap.add_argument("--vt", action="store_true", help="check URLs/hashes on VirusTotal (needs VT_API_KEY)")
    args = ap.parse_args()

    if not os.path.isfile(args.eml):
        sys.exit(f"File not found: {args.eml}")

    analyzer = PhishingAnalyzer(args.eml, use_vt=args.vt)
    score, verdict = analyzer.run()
    print_report(analyzer, score, verdict)

    if args.json:
        report = {
            "file": args.eml, "score": score, "verdict": verdict,
            "info": analyzer.info, "findings": analyzer.findings,
            "iocs": {k: sorted(v) for k, v in analyzer.iocs.items()},
        }
        with open(args.json, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\n JSON report saved to {args.json}")


if __name__ == "__main__":
    main()

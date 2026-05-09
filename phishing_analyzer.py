import os
import re
from datetime import datetime

os.chdir(os.path.dirname(os.path.abspath(__file__)))

# ── PHISHING INDICATORS WITH SCORES
URGENT_WORDS = {
    "urgent": 3, "immediate": 3, "warning": 3,
    "suspended": 4, "verify": 3, "confirm": 2,
    "act fast": 4, "limited time": 3, "will be deleted": 4,
    "permanently closed": 4, "unusual activity": 3,
    "suspicious activity": 3
}

SENSITIVE_WORDS = {
    "password": 5, "username": 4, "bank details": 5,
    "credit card": 5, "social security": 5, "credentials": 4,
    "enter your": 3, "verify your identity": 4
}

SUSPICIOUS_DOMAINS = [
    "xyz", "suspicious", "fake", "verify", "secure",
    "helpdesk", "update", "login", "paypal-secure",
    "micros0ft", "paypa1", "company-payroll"
]

TRUSTED_DOMAINS = [
    "gmail.com", "amazon.com", "microsoft.com",
    "google.com", "apple.com", "paypal.com"
]

# ── EXTRACT EMAILS FROM FILE
def parse_emails(filename):
    emails = []
    with open(filename, "r") as f:
        content = f.read()

    raw_emails = content.strip().split("\n\n")
    current_email = {}

    for block in raw_emails:
        lines = block.strip().split("\n")
        for line in lines:
            if line.startswith("EMAIL"):
                if current_email:
                    emails.append(current_email)
                current_email = {"id": line.strip()}
            elif line.startswith("From:"):
                current_email["from"] = line.replace("From:", "").strip()
            elif line.startswith("Subject:"):
                current_email["subject"] = line.replace("Subject:", "").strip()
            elif line.startswith("Body:"):
                current_email["body"] = line.replace("Body:", "").strip()
            elif line.startswith("Links:"):
                current_email["links"] = line.replace("Links:", "").strip()

    if current_email:
        emails.append(current_email)

    return emails

# ── CHECK SENDER DOMAIN
def analyze_sender(sender):
    score = 0
    flags = []

    domain = sender.split("@")[-1] if "@" in sender else ""

    for trusted in TRUSTED_DOMAINS:
        if trusted in domain:
            return 0, ["Sender domain appears legitimate"]

    for suspicious in SUSPICIOUS_DOMAINS:
        if suspicious in domain.lower():
            score += 5
            flags.append(f"Suspicious sender domain: {domain}")

    # check for character substitution like paypa1 or micros0ft
    if re.search(r'[0-9]', domain.split(".")[0]):
        score += 4
        flags.append(f"Domain contains number substitution (e.g. 0 for o): {domain}")

    return score, flags

# ── ANALYZE EMAIL BODY AND SUBJECT
def analyze_content(subject, body):
    score = 0
    flags = []
    text = (subject + " " + body).lower()

    for word, points in URGENT_WORDS.items():
        if word in text:
            score += points
            flags.append(f"Urgency language detected: '{word}'")

    for word, points in SENSITIVE_WORDS.items():
        if word in text:
            score += points
            flags.append(f"Sensitive information requested: '{word}'")

    return score, flags

# ── ANALYZE LINKS
def analyze_links(links):
    score = 0
    flags = []

    if links.lower() == "none" or not links:
        return 0, ["No links found in email"]

    for suspicious in SUSPICIOUS_DOMAINS:
        if suspicious in links.lower():
            score += 5
            flags.append(f"Suspicious URL detected: {links}")

    if "http://" in links:
        score += 3
        flags.append("Unsecured HTTP link found (not HTTPS)")

    if re.search(r'\?.*=', links):
        score += 2
        flags.append("URL contains suspicious parameters")

    return score, flags

# ── CLASSIFY BASED ON SCORE
def classify_email(score):
    if score >= 15:
        return "PHISHING", "🔴"
    elif score >= 7:
        return "SUSPICIOUS", "🟡"
    else:
        return "SAFE", "🟢"

# ── GENERATE REPORT
def generate_report(results):
    report_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    phishing = [r for r in results if r["classification"] == "PHISHING"]
    suspicious = [r for r in results if r["classification"] == "SUSPICIOUS"]
    safe = [r for r in results if r["classification"] == "SAFE"]

    report = f"""
╔══════════════════════════════════════════════════════════╗
║         PHISHING EMAIL ANALYZER — SOC REPORT             ║
╚══════════════════════════════════════════════════════════╝

Report Generated  : {report_time}
Analyst           : Khizar Malik (SOC L1)

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
EXECUTIVE SUMMARY
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Total Emails Analyzed : {len(results)}
Phishing Detected     : {len(phishing)}
Suspicious            : {len(suspicious)}
Safe                  : {len(safe)}
"""

    for r in results:
        report += f"""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
{r['icon']} {r['id']} — {r['classification']} (Score: {r['score']}/30)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
From    : {r['from']}
Subject : {r['subject']}
Links   : {r['links']}

Indicators Found:
"""
        for flag in r["flags"]:
            report += f"  ⚡ {flag}\n"

    report += f"""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
RECOMMENDED ACTIONS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  1. Quarantine all PHISHING emails immediately
  2. Block sender domains flagged as suspicious
  3. Alert affected users not to click any links
  4. Escalate to SOC L2 for further investigation
  5. Submit phishing URLs to VirusTotal for analysis
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
END OF REPORT — Phishing Email Analyzer v1.0
Analyst: Khizar Malik | Generated: {report_time}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""
    return report

# ── MAIN
def main():
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    print("Starting Phishing Email Analyzer...")
    print("Reading emails...\n")

    emails = parse_emails("sample_emails.txt")
    results = []

    for email in emails:
        score = 0
        all_flags = []

        sender_score, sender_flags = analyze_sender(email.get("from", ""))
        content_score, content_flags = analyze_content(
            email.get("subject", ""),
            email.get("body", "")
        )
        link_score, link_flags = analyze_links(email.get("links", "none"))

        score = min(sender_score + content_score + link_score, 30)
        all_flags = sender_flags + content_flags + link_flags
        classification, icon = classify_email(score)

        results.append({
            "id": email.get("id", "Unknown"),
            "from": email.get("from", "Unknown"),
            "subject": email.get("subject", "Unknown"),
            "links": email.get("links", "none"),
            "score": score,
            "classification": classification,
            "icon": icon,
            "flags": all_flags
        })

        print(f"{icon} {email.get('id')} — {classification} (Score: {score}/30)")

    report = generate_report(results)

    with open("phishing_report.txt", "w", encoding="utf-8") as f:
        f.write(report)

    print("\nFull report saved to phishing_report.txt")

main()
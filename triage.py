import argparse
import email
import json
import math
import re
import sys
from collections import Counter
from email.policy import default
from pathlib import Path
URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
DOMAIN_RE = re.compile(r"@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
def extract_domain(header_value: str) -> str:
    match = DOMAIN_RE.search(header_value or "")
    return match.group(1).lower() if match else ""
def defang_url(url: str) -> str:
    return (
        url.replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace(".", "[.]")
    )
def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())
def analyze_eml(path: Path) -> dict:
    raw_bytes = path.read_bytes()
    msg = email.message_from_bytes(raw_bytes, policy=default)
    from_hdr = msg.get("From", "")
    reply_to_hdr = msg.get("Reply-To", "")
    return_path_hdr = msg.get("Return-Path", "")
    auth_results = msg.get("Authentication-Results", "")
    received_hops = msg.get_all("Received", [])
    from_domain = extract_domain(from_hdr)
    reply_domain = extract_domain(reply_to_hdr)
    return_domain = extract_domain(return_path_hdr)
    body_parts = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() in ("text/plain", "text/html"):
                try:
                    body_parts.append(part.get_content())
                except Exception:
                    pass
    else:
        try:
            body_parts.append(msg.get_content())
        except Exception:
            pass
    body_text = "\n".join(body_parts)
    urls = sorted(set(URL_RE.findall(body_text)))
    defanged_urls = [defang_url(u) for u in urls]
    findings = []
    score = 0
    auth_lower = auth_results.lower()
    for proto, pts in [("spf=fail", 2), ("dkim=fail", 2), ("dmarc=fail", 3)]:
        if proto in auth_lower:
            score += pts
            findings.append(f"Authentication failure detected: {proto}")
    if from_domain and reply_domain and from_domain != reply_domain:
        score += 2
        findings.append(f"Reply-To mismatch: From={from_domain}, Reply-To={reply_domain}")
    if from_domain and return_domain and from_domain != return_domain:
        score += 1
        findings.append(f"Return-Path mismatch: From={from_domain}, Return-Path={return_domain}")
    high_entropy_urls = [u for u in urls if shannon_entropy(u) >= 4.5 and len(u) >= 35]
    if high_entropy_urls:
        score += 2
        findings.append(f"High-entropy/long URLs detected ({len(high_entropy_urls)})")
    if score >= 4:
        verdict = "HIGH"
        action = "Quarantine message, block sender/domains at gateway, and check if any recipients clicked."
    elif score >= 2:
        verdict = "MEDIUM"
        action = "Hold for analyst review; verify sender out-of-band before allowing clicks."
    else:
        verdict = "LOW"
        action = "Likely benign; close alert after confirming expected sender."
    return {
        "file": str(path),
        "subject": msg.get("Subject", ""),
        "from": from_hdr,
        "reply_to": reply_to_hdr,
        "return_path": return_path_hdr,
        "received_hop_count": len(received_hops),
        "auth_results": auth_results,
        "defanged_urls": defanged_urls,
        "risk_score": score,
        "verdict": verdict,
        "findings": findings,
        "recommended_action": action,
    }
def main() -> int:
    parser = argparse.ArgumentParser(description="Offline SOC email header & IOC triage")
    parser.add_argument("eml_file", help="Path to a .eml file")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    args = parser.parse_args()
    eml_path = Path(args.eml_file)
    if not eml_path.exists():
        print(f"File not found: {eml_path}", file=sys.stderr)
        return 1
    report = analyze_eml(eml_path)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    print(f"Subject:  {report['subject']}")
    print(f"From:     {report['from']}")
    print(f"Reply-To: {report['reply_to'] or '(none)'}")
    print(f"Hops:     {report['received_hop_count']}")
    print(f"Verdict:  {report['verdict']} (score={report['risk_score']})")
    if report["findings"]:
        print("Signals:")
        for item in report["findings"]:
            print(f"  - {item}")
    if report["defanged_urls"]:
        print("IOCs (defanged):")
        for u in report["defanged_urls"]:
            print(f"  - {u}")
    print(f"Action:   {report['recommended_action']}")
    return 0
if __name__ == "__main__":
    raise SystemExit(main())
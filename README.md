# phish-header-triage
Local-first Python CLI tool for offline triage of `.eml` phishing reports. Parses sender/return headers, checks SPF/DKIM/DMARC tokens and domain mismatches, extracts defanged URLs, and assigns a `LOW` / `MEDIUM` / `HIGH` verdict.
## Usage
```bash
python triage.py samples/suspicious_invoice.eml
python triage.py samples/benign_receipt.eml --json
# Python SOC Scripts 🔵

Lightweight automation scripts for common SOC Tier 1 tasks: log parsing and IOC extraction.

---

## Scripts

### 1. `log_parser.py`

Parses a CSV export of Windows Security Event Logs and generates a summary report:
- Count of events by Event ID (with friendly labels for 4624, 4625, 4672, 4688, 4768, 4104)
- Top source IPs generating failed logons (4625) — flags 5+ attempts as possible brute force
- Top targeted accounts for failed logons

**Usage:**
```bash
python log_parser.py sample_logs.csv
```

**Example output:**
```
--- Event ID Counts ---
  4624 (Successful Logon): 142
  4625 (Failed Logon): 38

--- Top Source IPs for Failed Logons (4625) ---
  203.0.113.50: 12 failed attempts ⚠️  POSSIBLE BRUTE FORCE
```

---

### 2. `ioc_extractor.py`

Extracts common IOCs from a text file (e.g., a phishing email, incident notes, or threat report):
- IPv4 addresses
- Domains
- URLs
- Email addresses
- MD5 / SHA1 / SHA256 hashes

**Usage:**
```bash
python ioc_extractor.py suspicious_email.txt
```

**Example output:**
```
--- IPv4 (2) ---
  203.0.113.50
  198.51.100.23

--- Domain (1) ---
  malicious-login-page.xyz
```

---

## Notes

These scripts are intentionally simple — built to demonstrate Python fundamentals applied to SOC workflows (log parsing, regex-based extraction, reporting). They can be extended with VirusTotal/AbuseIPDB API integration for automated reputation checks.

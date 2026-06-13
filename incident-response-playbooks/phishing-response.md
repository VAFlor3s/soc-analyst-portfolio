# Playbook: Phishing Email Response

**Trigger:** User-reported suspicious email, or email security gateway alert.

---

## 1. Detection

- **Source:** User report (via "Report Phishing" button or forwarded to security inbox), or automated detection from email gateway
- **Information to gather:**
  - Sender address and display name
  - Subject line
  - Recipients (single user or mass distribution?)
  - Attachments and/or links present

---

## 2. Triage

- [ ] **Header analysis:**
  - Check `Return-Path`, `Reply-To`, and `From` for mismatches
  - Review `Received` headers for sender's actual originating server/IP
  - Check SPF/DKIM/DMARC results (pass/fail)
- [ ] **Content analysis:**
  - Urgency/pressure language ("verify your account now", "invoice overdue")
  - Spelling/grammar inconsistencies
  - Sender domain similar but not identical to legitimate domain (typosquatting)
- [ ] **URL analysis:**
  - Hover/inspect links without clicking — check actual destination vs. displayed text
  - Submit URL to URLScan.io / VirusTotal for reputation check
- [ ] **Attachment analysis:**
  - Check file hash against VirusTotal
  - Note file type (executables, macro-enabled docs are high risk)

**Classification:**
- **False positive:** Legitimate email, marketing, or misidentified internal communication
- **True positive — credential phishing:** Link to fake login page
- **True positive — malware delivery:** Malicious attachment or link to payload

---

## 3. Containment

If classified as true positive:
- [ ] Block sender address/domain at email gateway
- [ ] Block malicious URL/domain at web proxy/firewall
- [ ] Search mailbox logs for other recipients of the same email
- [ ] If link was clicked or attachment opened — isolate affected endpoint(s)

---

## 4. Evidence Collection

- [ ] Save original email with full headers (.eml file)
- [ ] Document all extracted IOCs: sender address, IPs, URLs, file hashes
- [ ] List all affected recipients
- [ ] Screenshot of email content and any landing pages (if safely viewed in sandbox)

---

## 5. Escalation

- **Escalate to Tier 2 if:**
  - Malware delivery confirmed
  - Credentials were entered on a phishing page (requires password reset + account review)
  - Mass campaign affecting multiple users

- **Handoff should include:**
  - IOC list (sender, URLs, hashes, IPs)
  - List of affected users
  - Actions taken (blocks applied, mailbox search results)
  - Recommendation: user notification/awareness reminder if widespread

# Phishing Investigation Lab 🟡

Walkthrough of a phishing email investigation, based on the TryHackMe Phishing Analysis room — covering header analysis, URL inspection, IOC extraction, and threat classification.

---

## Investigation Workflow

### 1. Email Header Analysis

Key headers reviewed:

| Header | What to Check |
|---|---|
| `From` | Display name vs. actual email address — do they match the claimed organization? |
| `Reply-To` | Often differs from `From` in phishing — replies go to attacker's address |
| `Return-Path` | The actual mailbox that will receive bounces — should match sender domain |
| `Received` | Trace the originating mail server — check if it matches the claimed sender's infrastructure |
| `Authentication-Results` | SPF, DKIM, DMARC — a "fail" or "softfail" on these is a strong red flag |

**Example finding:** `From: IT-Support@company-helpdesk.com` but `Reply-To: support@c0mpany-helpdesk.net` — domain mismatch and use of look-alike domain (typosquatting).

---

### 2. URL Analysis

- Extracted all URLs from the email body without clicking them
- Compared **displayed text** vs. **actual href destination** (often different in phishing)
- Submitted URLs to **URLScan.io** to safely capture screenshots and analyze redirects
- Checked domain registration date (newly registered domains are higher risk)

**Example finding:** Link displayed as `www.company.com/login` actually pointed to `hxxp://company-login-verify[.]xyz/auth`

---

### 3. Attachment Analysis (if present)

- Calculated file hash (SHA256) without executing the file
- Checked hash against **VirusTotal**
- Noted file type — macro-enabled Office documents (.docm, .xlsm) and disguised executables are common vectors

---

### 4. IOC Extraction

IOCs documented from this investigation:

| Type | Value |
|---|---|
| Sender domain | company-helpdesk.com (spoofed) |
| Reply-To domain | c0mpany-helpdesk.net |
| Malicious URL | company-login-verify[.]xyz |
| Email subject | "Urgent: Verify your account within 24 hours" |

---

### 5. Threat Classification

**Verdict:** Credential phishing — email impersonates IT support to direct the victim to a fake login page designed to harvest credentials.

**Recommended actions:**
- Block sender domain and malicious URL at email gateway/proxy
- Search for other recipients of the same email across the organization
- If any user submitted credentials — force password reset and review account activity

---

## Tools Used

- Manual header inspection
- URLScan.io
- VirusTotal
- MXToolbox (SPF/DKIM/DMARC lookup)

## Notes

All analysis performed in a TryHackMe lab environment using provided sample emails — no real organizational or personal data involved.

# Playbook: Brute Force / Failed Login Attempts

**Trigger:** SIEM alert for excessive failed logon attempts (Event ID 4625) against one or more accounts from a single source.

---

## 1. Detection

- **Alert source:** SIEM correlation search (e.g., 5+ 4625 events within 5 minutes from same source IP)
- **Information to gather:**
  - Source IP / hostname
  - Target account(s)
  - Number of failed attempts and time span
  - Logon type (3 = network, 10 = RDP, etc.)

---

## 2. Triage

- [ ] Is the source IP internal or external?
- [ ] Is the target account a real user, service account, or non-existent account (typo/scan)?
- [ ] Check geolocation of source IP (if external) — does it match expected user location?
- [ ] Did any attempt succeed (look for 4624 after the 4625 burst)?
- [ ] Check for similar activity against other accounts from the same source (password spraying pattern)

**Classification:**
- **False positive:** User error, locked out account due to old cached credentials, expected automated job
- **True positive — low severity:** Failed attempts, no success, single account
- **True positive — high severity:** Successful logon after brute force, or spraying across multiple accounts

---

## 3. Containment

If classified as true positive:
- [ ] Block source IP at firewall/perimeter (if external)
- [ ] Disable or reset password for targeted account(s) if a successful logon is suspected
- [ ] If internal source, isolate the host from the network pending investigation

---

## 4. Evidence Collection

- [ ] Export relevant log entries (4625, 4624, 4648 if applicable) with timestamps
- [ ] Capture source IP, target accounts, and full timeline
- [ ] Screenshot or export SIEM alert details
- [ ] Note any related alerts (same source IP triggering other detections)

---

## 5. Escalation

- **Escalate to Tier 2 if:**
  - Successful logon occurred after failed attempts
  - Multiple accounts targeted (spraying pattern)
  - Source IP is internal (possible compromised host)

- **Handoff should include:**
  - Summary of findings
  - Timeline of events
  - IOC (source IP, account names)
  - Actions already taken (containment steps)
  - Recommended next steps

- **SLA reference:** Tier 1 triage should be completed within 15-30 minutes of alert generation for high-severity classifications.

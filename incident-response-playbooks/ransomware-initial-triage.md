# Playbook: Ransomware - Initial Triage

**Trigger:** Mass file modification/encryption alerts, EDR detection of known ransomware behavior, or user reports of inaccessible/renamed files with ransom note presence.

---

## 1. Detection

- **Information to gather:**
  - Affected host(s) and user account(s)
  - Number of files affected and file extensions changed to
  - Presence of ransom note (filename, content if safe to view)
  - EDR/antivirus alert details (process name, hash, if quarantined)

---

## 2. Triage

- [ ] Confirm this is active encryption (ongoing) vs. already completed
- [ ] Identify the process responsible (check 4688 process creation events around the alert time)
- [ ] Check if the affected host has access to network shares — has encryption spread beyond the local host?
- [ ] Check EDR for the malware family/hash — search VirusTotal for known ransomware signatures
- [ ] Identify initial access vector if visible (phishing email, RDP brute force, malicious download)

**Classification:** Given the severity, ransomware activity should generally be treated as **high severity / true positive until proven otherwise**, even during initial triage.

---

## 3. Containment — TIME CRITICAL

- [ ] **Immediately isolate the affected host from the network** (disconnect network/disable NIC, or isolate via EDR)
- [ ] Do NOT power off the machine (preserves memory for forensics) — isolate at network level instead
- [ ] Disable the compromised account(s) if credential-based spread is suspected
- [ ] Check and isolate any network shares that show signs of encryption
- [ ] Alert IT/backup team to verify backup integrity is not affected

---

## 4. Evidence Collection

- [ ] Capture EDR alert details, process tree, and file hash of the ransomware binary
- [ ] Document list of affected files/extensions and timestamps of first/last encrypted file
- [ ] Preserve the ransom note (do not delete — needed for variant identification)
- [ ] Document the suspected initial access vector and timeline

---

## 5. Escalation

- **This is an immediate escalation scenario** — notify Tier 2/IR team and SOC lead immediately upon confirmation, do not wait for full investigation.

- **Handoff should include:**
  - Affected host(s) and accounts
  - Containment actions taken (isolation status)
  - Ransomware family/variant (if identified)
  - Initial access vector (if known)
  - Status of backups
  - Scope assessment (single host vs. spreading)

> ⚠️ Ransomware incidents typically trigger organization-wide incident response procedures beyond standard Tier 1 SLAs — this playbook covers only the first response actions before full IR activation.

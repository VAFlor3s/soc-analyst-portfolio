# Playbook: Unauthorized / Anomalous Access

**Trigger:** SIEM alert for a successful logon (4624) from an unusual location, time, or device — e.g., impossible travel, off-hours admin login, new device fingerprint.

---

## 1. Detection

- **Information to gather:**
  - Account involved
  - Source IP / geolocation
  - Logon time and Logon Type
  - Device/user agent (if available from identity provider logs)
  - Compare against the user's normal access pattern (baseline)

---

## 2. Triage

- [ ] Is the geolocation plausible (e.g., VPN usage, travel, remote work)?
- [ ] Is the logon time consistent with the user's normal working hours/timezone?
- [ ] Is this a privileged account (admin, service account)? Higher priority if so
- [ ] Check for "impossible travel" — same account logging in from two distant locations within a short time window
- [ ] Check subsequent activity from this session — any 4672, 4688, or access to sensitive resources?

**Classification:**
- **False positive:** Legitimate VPN/travel, new device the user just registered
- **True positive — low severity:** Anomalous but no sensitive access performed
- **True positive — high severity:** Privileged account, impossible travel, or sensitive data accessed

---

## 3. Containment

If classified as true positive:
- [ ] Disable the affected account or force a password reset
- [ ] Revoke active sessions/tokens for the account
- [ ] If MFA wasn't enforced, flag for immediate enrollment
- [ ] Isolate any endpoint that was accessed using these credentials, if applicable

---

## 4. Evidence Collection

- [ ] Export logon history for the account (last 30 days for baseline comparison)
- [ ] Document source IPs, geolocations, timestamps, and devices involved
- [ ] Capture any subsequent actions taken during the suspicious session
- [ ] Note whether MFA was used/bypassed

---

## 5. Escalation

- **Escalate to Tier 2 if:**
  - Privileged account involved
  - Impossible travel confirmed
  - Sensitive data/systems were accessed during the session

- **Handoff should include:**
  - Account name and access timeline
  - Source IPs/locations involved
  - Containment actions already applied
  - Recommendation: full account compromise investigation if credentials may be reused elsewhere

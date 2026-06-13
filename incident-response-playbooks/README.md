# Incident Response Playbooks 🟢

A collection of SOC Tier 1 playbooks for common alert types, structured around the **Detection → Triage → Containment → Evidence → Escalation** workflow.

Each playbook is designed to guide a Tier 1 analyst through the initial response steps before handing off to Tier 2/IR teams.

---

## Playbooks Included

| Playbook | Scenario |
|---|---|
| [brute-force-response.md](./brute-force-response.md) | Multiple failed login attempts (4625) |
| [phishing-response.md](./phishing-response.md) | Suspicious/reported email |
| [unauthorized-access.md](./unauthorized-access.md) | Successful login from unusual location/time |
| [ransomware-initial-triage.md](./ransomware-initial-triage.md) | Suspected ransomware activity (mass file encryption alerts) |

---

## Framework Used

```
1. DETECTION    → What triggered the alert? (source, time, severity)
2. TRIAGE       → Is this a true positive? Initial scope assessment
3. CONTAINMENT  → Immediate actions to limit impact
4. EVIDENCE     → What to collect/preserve for investigation
5. ESCALATION   → Who to notify, what SLA applies, what to include in handoff
```

## Notes

These playbooks are based on general industry best practices (NIST SP 800-61, SANS IR framework) adapted to common SOC Tier 1 responsibilities. They are templates — real playbooks would be customized per organization's tools, escalation paths, and SLAs.

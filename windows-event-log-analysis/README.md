# Windows Security Event Log Analysis 🟡

Reference guide and analysis of critical Windows Event IDs used for threat detection in SOC environments.

---

## Event ID Reference Table

| Event ID | Name | What It Detects | Why It Matters |
|---|---|---|---|
| **4624** | Successful Logon | Establishes a baseline of normal access patterns (who logs in, when, from where, and how — Logon Type) | Used to identify anomalies: logons at unusual hours, from new locations, or unusual Logon Types |
| **4625** | Failed Logon | Failed authentication attempts | Multiple 4625 events from one source = potential brute force / password spraying |
| **4672** | Special Privileges Assigned | Account logged on with administrative/elevated rights | Unexpected 4672 for a non-admin account may indicate privilege escalation |
| **4688** | Process Creation | New process started on the system | Detects execution of suspicious binaries, LOLBins (e.g., `powershell.exe`, `certutil.exe`, `rundll32.exe`) |
| **4768** | Kerberos TGT Requested | Initial Kerberos authentication ticket request | Abnormal patterns can indicate Kerberoasting or Golden Ticket attacks |
| **4104** | PowerShell Script Block Logging | Logs the content of executed PowerShell scripts | Critical for detecting "living off the land" attacks and obfuscated malicious scripts |

---

## Case Study 1: Brute Force → Successful Logon

**Scenario:** Multiple 4625 events for "Administrator" from IP 203.0.113.50, followed by a single 4624 (Logon Type 3) from the same IP.

**Analysis steps:**
1. Confirm the volume of 4625 events (count, time window)
2. Check if the final 4624 used the same account targeted by the failed attempts
3. Check the Logon Type (Type 3 = Network, Type 10 = RDP — higher risk)
4. Pivot to 4688 events from that session to see what the attacker did next

**Verdict:** If 4624 follows a burst of 4625 attempts and the account doesn't normally log in remotely → **escalate as suspected credential compromise**.

---

## Case Study 2: Suspicious PowerShell Execution (4104)

**Scenario:** A 4688 event shows `powershell.exe` launched with encoded command-line arguments, followed by a 4104 event containing a Base64-encoded script block.

**Analysis steps:**
1. Decode the Base64 content in the 4104 event
2. Check for indicators: `IEX`, `DownloadString`, `Invoke-Expression`, `-EncodedCommand`
3. Check the parent process (what launched PowerShell — Word, Excel, browser?)
4. Extract any IPs/domains found in the decoded script as IOCs

**Verdict:** Encoded PowerShell launched from an Office application's child process is a strong indicator of malicious macro execution → **escalate as potential malware/initial access**.

---

## Case Study 3: Kerberoasting Indicator (4768)

**Scenario:** Multiple 4768 events requesting TGTs for service accounts with weak encryption types (RC4) in a short time span from a single workstation.

**Analysis steps:**
1. Filter 4768 events by encryption type (`0x17` = RC4 is a red flag for Kerberoasting)
2. Check how many distinct service account tickets were requested from the same source
3. Correlate with the requesting account — is it normal for this user to request these tickets?

**Verdict:** Burst of RC4 TGS requests for multiple service accounts from one host → **escalate as suspected Kerberoasting attempt**.

---

## Tools Used

- Windows Event Viewer
- Sample logs from TryHackMe SOC Level 1 path
- MITRE ATT&CK mapping for technique reference

## Notes

All log samples in this repo are from lab environments (TryHackMe) — no production or real organizational data is included.

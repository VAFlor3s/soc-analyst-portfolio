# SIEM Splunk Labs 🔴

Collection of SPL (Search Processing Language) correlation searches built to detect common attack patterns, based on Windows Security Event Logs.

---

## Lab 1: Brute Force Detection (Failed Logons)

**Objective:** Detect multiple failed login attempts from the same source within a short time window — a common indicator of brute force or password spraying attacks.

**Event ID used:** 4625 (An account failed to log on)

**SPL Query:**
```spl
index=wineventlog EventCode=4625
| stats count by Source_Network_Address, Account_Name
| where count >= 5
| sort -count
```

**What it detects:** Source IPs with 5 or more failed logon attempts, which may indicate brute force activity targeting one or multiple accounts.

**Screenshot:** *(add screenshot of search results here)*

---

## Lab 2: Privilege Escalation Detection

**Objective:** Detect a sequence where a successful logon (4624) is followed by a special privilege assignment (4672) — could indicate an attacker escalating privileges after initial access.

**Event IDs used:** 4624, 4672

**SPL Query:**
```spl
index=wineventlog (EventCode=4624 OR EventCode=4672)
| transaction Account_Name maxspan=2m
| where eventcount=2
| table _time, Account_Name, Source_Network_Address, EventCode
```

**What it detects:** Accounts that received elevated privileges shortly after authenticating — worth investigating if the account doesn't normally have admin rights.

**Screenshot:** *(add screenshot of search results here)*

---

## Lab 3: Lateral Movement Detection

**Objective:** Identify a single account logging into multiple distinct hosts within a short period — a classic sign of lateral movement.

**Event ID used:** 4624 (Logon Type 3 - Network)

**SPL Query:**
```spl
index=wineventlog EventCode=4624 Logon_Type=3
| stats dc(Computer) as unique_hosts, values(Computer) as hosts by Account_Name
| where unique_hosts >= 3
| sort -unique_hosts
```

**What it detects:** Accounts authenticating to 3+ different machines in a short window — investigate for compromised credentials moving through the network.

**Screenshot:** *(add screenshot of search results here)*

---

## Tools Used

- Splunk Enterprise (Free Trial) / Splunk BOTS dataset for practice data
- Windows Security Event Log sourcetype: `WinEventLog:Security`

## Notes

These searches are starting points — in a production SOC they would be tuned with allow-lists for service accounts, scheduled admin tasks, and known jump hosts to reduce false positives.

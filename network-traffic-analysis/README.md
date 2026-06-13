# Network Traffic Analysis (Wireshark) 🔵

Analysis of packet captures (.pcap) to identify common malicious network patterns. Based on labs from TryHackMe and Malware Traffic Analysis exercises.

---

## Analysis 1: Port Scan Detection

**Scenario:** A single source IP sends TCP SYN packets to many different ports on a target host in a short time window.

**What to look for in Wireshark:**
- Filter: `tcp.flags.syn==1 and tcp.flags.ack==0`
- Many SYN packets to sequential or varied ports from one source, with no corresponding SYN-ACK = scan
- Use **Statistics > Conversations** to see the volume of connections from one IP

**Indicator:** Single source IP → dozens/hundreds of destination ports on one host = reconnaissance (e.g., Nmap scan)

---

## Analysis 2: C2 (Command & Control) Traffic

**Scenario:** A host periodically sends small HTTP/HTTPS requests to the same external IP/domain at regular intervals — beaconing behavior.

**What to look for in Wireshark:**
- Filter: `http` or `tls.handshake.extensions_server_name`
- Use **Statistics > Conversations** sorted by duration — look for long-lived connections with regular small packet exchanges
- Check the destination domain/IP reputation (newly registered domains, no legitimate business purpose)
- Inspect User-Agent strings — unusual or hardcoded UAs can indicate malware

**Indicator:** Regular, periodic connections ("beaconing") to an unfamiliar external host = possible C2 channel

---

## Analysis 3: DNS Tunneling

**Scenario:** Abnormally high volume of DNS queries, or DNS queries with unusually long/encoded subdomains, to a single domain.

**What to look for in Wireshark:**
- Filter: `dns`
- Look for TXT or NULL record queries (uncommon in normal traffic)
- Long, random-looking subdomain strings (e.g., `a8f3e9c1b2d4.tunnel-domain.com`)
- High frequency of queries to the same parent domain

**Indicator:** Unusual DNS query volume/patterns to one domain with encoded-looking subdomains = possible data exfiltration via DNS tunneling

---

## Analysis 4: Suspicious HTTP Traffic

**Scenario:** Plaintext HTTP request containing suspicious file downloads or unusual POST data.

**What to look for in Wireshark:**
- Filter: `http.request`
- Use **File > Export Objects > HTTP** to extract files transferred over HTTP
- Check downloaded file extensions (.exe, .dll, .ps1 over HTTP from unfamiliar hosts = red flag)
- Inspect POST request bodies for exfiltrated data patterns

---

## Tools Used

- Wireshark
- Sample pcaps from TryHackMe / Malware Traffic Analysis

## Notes

All pcaps analyzed are from public lab/training sources — no real network traffic is included in this repository.

"""
log_parser.py

Parses Windows Security Event Log exports (CSV format) and filters
events by Event ID, providing a summary count of occurrences grouped
by account and source IP.

Usage:
    python log_parser.py sample_logs.csv

Expected CSV columns (case-insensitive):
    TimeCreated, EventID, Account_Name, Source_Network_Address

This is designed for logs exported from Windows Event Viewer or Splunk
in CSV format.
"""

import csv
import sys
from collections import Counter


# Event IDs relevant for SOC triage
EVENT_ID_LABELS = {
    "4624": "Successful Logon",
    "4625": "Failed Logon",
    "4672": "Special Privileges Assigned",
    "4688": "Process Creation",
    "4768": "Kerberos TGT Requested",
    "4104": "PowerShell Script Block",
}


def parse_logs(filepath):
    events = []

    with open(filepath, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        # Normalize column names to lowercase for flexible matching
        reader.fieldnames = [name.strip().lower() for name in reader.fieldnames]

        for row in reader:
            normalized_row = {k.strip().lower(): v for k, v in row.items()}
            events.append(normalized_row)

    return events


def summarize(events):
    event_id_counts = Counter()
    failed_logon_sources = Counter()
    failed_logon_accounts = Counter()

    for event in events:
        event_id = str(event.get("eventid", "")).strip()
        event_id_counts[event_id] += 1

        if event_id == "4625":
            source_ip = event.get("source_network_address", "unknown")
            account = event.get("account_name", "unknown")
            failed_logon_sources[source_ip] += 1
            failed_logon_accounts[account] += 1

    return event_id_counts, failed_logon_sources, failed_logon_accounts


def print_report(event_id_counts, failed_logon_sources, failed_logon_accounts):
    print("=" * 50)
    print("LOG PARSER SUMMARY REPORT")
    print("=" * 50)

    print("\n--- Event ID Counts ---")
    for event_id, count in sorted(event_id_counts.items(), key=lambda x: -x[1]):
        label = EVENT_ID_LABELS.get(event_id, "Unknown/Other")
        print(f"  {event_id} ({label}): {count}")

    if failed_logon_sources:
        print("\n--- Top Source IPs for Failed Logons (4625) ---")
        for ip, count in failed_logon_sources.most_common(5):
            flag = " ⚠️  POSSIBLE BRUTE FORCE" if count >= 5 else ""
            print(f"  {ip}: {count} failed attempts{flag}")

    if failed_logon_accounts:
        print("\n--- Top Targeted Accounts for Failed Logons (4625) ---")
        for account, count in failed_logon_accounts.most_common(5):
            print(f"  {account}: {count} failed attempts")

    print("\n" + "=" * 50)


def main():
    if len(sys.argv) != 2:
        print("Usage: python log_parser.py <logfile.csv>")
        sys.exit(1)

    filepath = sys.argv[1]

    try:
        events = parse_logs(filepath)
    except FileNotFoundError:
        print(f"Error: File '{filepath}' not found.")
        sys.exit(1)
    except Exception as e:
        print(f"Error parsing file: {e}")
        sys.exit(1)

    if not events:
        print("No events found in file.")
        sys.exit(0)

    event_id_counts, failed_logon_sources, failed_logon_accounts = summarize(events)
    print_report(event_id_counts, failed_logon_sources, failed_logon_accounts)


if __name__ == "__main__":
    main()

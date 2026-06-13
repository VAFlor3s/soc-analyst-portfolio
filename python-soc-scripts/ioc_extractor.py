"""
ioc_extractor.py

Extracts common Indicators of Compromise (IOCs) from a text file:
- IPv4 addresses
- Domain names
- URLs
- MD5 / SHA1 / SHA256 hashes
- Email addresses

Useful for quickly pulling IOCs out of phishing emails, incident
reports, or threat intel feeds for further investigation (e.g.,
checking against VirusTotal or AbuseIPDB).

Usage:
    python ioc_extractor.py input_file.txt
"""

import re
import sys


PATTERNS = {
    "IPv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "URL": re.compile(r"https?://[^\s\"'>\]]+"),
    "Email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "MD5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "SHA1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "SHA256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "Domain": re.compile(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"(?:com|net|org|info|biz|io|co|ru|cn|xyz|top|club|online|site)\b"
    ),
}


def extract_iocs(text):
    results = {}
    for ioc_type, pattern in PATTERNS.items():
        matches = sorted(set(pattern.findall(text)))
        if matches:
            results[ioc_type] = matches
    return results


def print_results(results):
    if not results:
        print("No IOCs found.")
        return

    print("=" * 50)
    print("EXTRACTED IOCs")
    print("=" * 50)

    for ioc_type, matches in results.items():
        print(f"\n--- {ioc_type} ({len(matches)}) ---")
        for match in matches:
            print(f"  {match}")

    print("\n" + "=" * 50)
    print("Next step: check these IOCs against VirusTotal, AbuseIPDB,")
    print("or your threat intel platform of choice.")


def main():
    if len(sys.argv) != 2:
        print("Usage: python ioc_extractor.py <input_file.txt>")
        sys.exit(1)

    filepath = sys.argv[1]

    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            text = f.read()
    except FileNotFoundError:
        print(f"Error: File '{filepath}' not found.")
        sys.exit(1)

    results = extract_iocs(text)
    print_results(results)


if __name__ == "__main__":
    main()

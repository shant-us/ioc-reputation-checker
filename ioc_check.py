#!/usr/bin/env python3
"""Check the reputation of IPs, domains and file hashes across several sources."""
import argparse
import csv
import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

HASH_RE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
FIELDS = ["ioc", "type", "verdict", "details"]


def refang(text):
    """Turn a defanged indicator such as 1[.]2[.]3[.]4 back into its real form."""
    text = text.strip().lower()
    for old, new in (("[.]", "."), ("(.)", "."), ("[dot]", "."), ("[:]", ":")):
        text = text.replace(old, new)
    return text


def classify(ioc):
    try:
        return "ip" if ipaddress.ip_address(ioc).is_global else "non-public ip"
    except ValueError:
        pass
    if HASH_RE.match(ioc):
        return "hash"
    return "domain" if DOMAIN_RE.match(ioc) else "unknown"


def fetch_json(url, headers=None):
    """Return parsed JSON, or None when the source has no record (HTTP 404)."""
    request = urllib.request.Request(
        url, headers={"User-Agent": "ioc-reputation-checker", "Accept": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


# Each source returns (verdict, detail). Verdict is None for context-only sources.
def virustotal(ioc, kind, key):
    path = {"ip": "ip_addresses", "domain": "domains", "hash": "files"}[kind]
    data = fetch_json(f"https://www.virustotal.com/api/v3/{path}/{ioc}", {"x-apikey": key})
    if data is None:
        return "unknown", "no record"
    stats = data["data"]["attributes"]["last_analysis_stats"]
    bad, odd = stats.get("malicious", 0), stats.get("suspicious", 0)
    verdict = "malicious" if bad >= 3 else "suspicious" if bad or odd else "no detections"
    return verdict, f"{bad} malicious, {odd} suspicious of {sum(stats.values())} engines"


def abuseipdb(ioc, kind, key):
    query = urllib.parse.urlencode({"ipAddress": ioc, "maxAgeInDays": 90})
    data = fetch_json(f"https://api.abuseipdb.com/api/v2/check?{query}", {"Key": key})
    if data is None:
        return "unknown", "no record"
    score, reports = data["data"]["abuseConfidenceScore"], data["data"]["totalReports"]
    verdict = "malicious" if score >= 75 else "suspicious" if score >= 25 else "no detections"
    return verdict, f"confidence {score}%, {reports} reports in 90 days"


def shodan(ioc, kind, key):
    data = fetch_json(f"https://internetdb.shodan.io/{ioc}")
    if data is None:
        return None, "no record"
    ports = ", ".join(map(str, data.get("ports", []))) or "none"
    return None, f"open ports: {ports}; known CVEs: {len(data.get('vulns', []))}"


def rdap(ioc, kind, key):
    data = fetch_json(f"https://rdap.org/domain/{ioc}")
    if data is None:
        return None, "no record"
    dates = {e.get("eventAction"): e.get("eventDate", "")[:10] for e in data.get("events", [])}
    return None, f"registered: {dates.get('registration') or 'not given'}"


# name, function, supported types, environment variable holding the API key
SOURCES = [
    ("VirusTotal", virustotal, {"ip", "domain", "hash"}, "VT_API_KEY"),
    ("AbuseIPDB", abuseipdb, {"ip"}, "ABUSEIPDB_API_KEY"),
    ("Shodan", shodan, {"ip"}, None),
    ("RDAP", rdap, {"domain"}, None),
]


def overall(verdicts):
    for level in ("malicious", "suspicious", "no detections"):
        if level in verdicts:
            return level
    return "unknown"


def check(raw):
    ioc = refang(raw)
    kind = classify(ioc)
    if kind in ("unknown", "non-public ip"):
        return {"ioc": ioc, "type": kind, "verdict": "skipped", "details": "not looked up"}
    verdicts, details = [], []
    for name, lookup, kinds, env in SOURCES:
        if kind not in kinds:
            continue
        key = os.environ.get(env) if env else None
        if env and not key:
            details.append(f"{name}: skipped, {env} not set")
            continue
        try:
            verdict, detail = lookup(ioc, kind, key)
        except (OSError, ValueError, KeyError) as error:
            verdict, detail = None, f"lookup failed ({error})"
        if verdict:
            verdicts.append(verdict)
        details.append(f"{name}: {detail}")
    return {"ioc": ioc, "type": kind, "verdict": overall(verdicts), "details": " | ".join(details)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("iocs", nargs="*", help="IPs, domains or MD5/SHA-1/SHA-256 hashes")
    parser.add_argument("--file", help="text file with one indicator per line")
    parser.add_argument("--output", help="also write results to this CSV")
    args = parser.parse_args()
    iocs = list(args.iocs)
    if args.file:
        with open(args.file, encoding="utf-8") as handle:
            iocs += [line for line in handle if line.strip() and not line.startswith("#")]
    if not iocs:
        parser.error("give at least one indicator, or use --file")

    results = [check(ioc) for ioc in dict.fromkeys(iocs)]
    for r in results:
        print(f"{r['ioc']} ({r['type']}): {r['verdict'].upper()}")
        for detail in r["details"].split(" | "):
            print(f"  {detail}")
    if args.output:
        with open(args.output, "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=FIELDS)
            writer.writeheader()
            writer.writerows(results)


if __name__ == "__main__":
    sys.exit(main())

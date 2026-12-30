#!/usr/bin/env python3
"""Check IP addresses on AbuseIPDB. Needs ABUSEIPDB_API_KEY."""
import argparse
import os
import sys

from ioc_check import abuseipdb, classify, refang


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ips", nargs="+", help="public IP addresses")
    args = parser.parse_args()
    key = os.environ.get("ABUSEIPDB_API_KEY")
    if not key:
        sys.exit("Error: set the ABUSEIPDB_API_KEY environment variable")

    failed = False
    for raw in args.ips:
        ip = refang(raw)
        if classify(ip) != "ip":
            print(f"{ip}: SKIPPED (not a public IP)")
            continue
        try:
            verdict, detail = abuseipdb(ip, "ip", key)
            print(f"{ip}: {verdict.upper()} ({detail})")
        except (OSError, ValueError, KeyError) as error:
            failed = True
            print(f"{ip}: LOOKUP FAILED ({error})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

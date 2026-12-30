#!/usr/bin/env python3
"""Check IPs, domains and file hashes on VirusTotal. Needs VT_API_KEY."""
import argparse
import os
import sys

from ioc_check import classify, refang, virustotal


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("iocs", nargs="+", help="IPs, domains or MD5/SHA-1/SHA-256 hashes")
    args = parser.parse_args()
    key = os.environ.get("VT_API_KEY")
    if not key:
        sys.exit("Error: set the VT_API_KEY environment variable")

    failed = False
    for raw in args.iocs:
        ioc = refang(raw)
        kind = classify(ioc)
        if kind not in ("ip", "domain", "hash"):
            print(f"{ioc}: SKIPPED ({kind})")
            continue
        try:
            verdict, detail = virustotal(ioc, kind, key)
            print(f"{ioc}: {verdict.upper()} ({detail})")
        except (OSError, ValueError, KeyError) as error:
            failed = True
            print(f"{ioc}: LOOKUP FAILED ({error})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

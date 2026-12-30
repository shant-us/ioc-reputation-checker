#!/usr/bin/env python3
"""Find lookalike versions of your domain that resolve in DNS.

Helps spot possible phishing or impersonation domains. A match is a lead to
investigate, not proof of abuse.
"""
import argparse
import socket
import sys
from concurrent.futures import ThreadPoolExecutor

from ioc_check import classify, refang

SWAPS = {"o": ["0"], "0": ["o"], "l": ["1", "i"], "i": ["1", "l"], "1": ["l", "i"],
         "e": ["3"], "a": ["4"], "s": ["5"], "m": ["rn"], "w": ["vv"]}
TLDS = ["com", "net", "org", "co", "info", "online", "xyz"]
WORDS = ["login", "secure", "support"]


def variants(domain):
    """Return lookalikes. The name is everything before the first dot."""
    name, tld = domain.split(".", 1)
    names = set()
    for i, char in enumerate(name):
        names.add(name[:i] + name[i + 1:])            # missing letter
        names.add(name[:i] + char + name[i:])         # doubled letter
        if i + 1 < len(name):
            names.add(name[:i] + name[i + 1] + char + name[i + 2:])  # swapped letters
        for swap in SWAPS.get(char, []):
            names.add(name[:i] + swap + name[i + 1:])  # similar-looking character
    names.update(f"{name}-{word}" for word in WORDS)
    domains = {f"{n}.{tld}" for n in names} | {f"{name}.{t}" for t in TLDS}
    return sorted(d for d in domains - {domain} if classify(d) == "domain")


def resolve(domain):
    try:
        return domain, sorted({info[4][0] for info in socket.getaddrinfo(domain, None)})
    except OSError:
        return domain, []


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("domain", help="your registered domain, such as example.com")
    args = parser.parse_args()
    domain = refang(args.domain)
    if classify(domain) != "domain":
        sys.exit("Error: enter a domain such as example.com")

    candidates = variants(domain)
    with ThreadPoolExecutor(max_workers=10) as pool:
        found = [(d, ips) for d, ips in pool.map(resolve, candidates) if ips]
    print(f"{len(found)} of {len(candidates)} lookalikes resolve")
    for name, ips in found:
        print(f"  {name}: {', '.join(ips)}")


if __name__ == "__main__":
    main()

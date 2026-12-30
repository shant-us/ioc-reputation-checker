# ioc-reputation-checker

Checks the reputation of IPs, domains and file hashes in one command, to speed up alert triage.

| Source | Checks | API key |
| --- | --- | --- |
| VirusTotal | IPs, domains, hashes | `VT_API_KEY` |
| AbuseIPDB | IPs | `ABUSEIPDB_API_KEY` |
| Shodan InternetDB | Open ports and known CVEs for IPs | Not needed |
| RDAP (the successor to WHOIS) | Domain registration date | Not needed |

## Usage

Needs Python 3.9 or later. There is nothing to install.

```bash
export VT_API_KEY="your-key"
export ABUSEIPDB_API_KEY="your-key"

python3 ioc_check.py "8.8.8[.]8" example.com
python3 ioc_check.py --file iocs.txt --output results.csv
```

### Other scripts

| Script | What it does | Example |
| --- | --- | --- |
| `virustotal_check.py` | Checks VirusTotal only | `python3 virustotal_check.py example.com` |
| `abuseipdb_check.py` | Checks AbuseIPDB only | `python3 abuseipdb_check.py 8.8.8.8` |
| `lookalike_domains.py` | Finds lookalikes of your domain that resolve in DNS, as leads for phishing checks | `python3 lookalike_domains.py example.com` |

Defanged indicators such as `1[.]2[.]3[.]4` are accepted. Sources without a key are skipped.

## Verdicts

The worst verdict from any source wins.

| Verdict | VirusTotal | AbuseIPDB confidence |
| --- | --- | --- |
| Malicious | 3 or more engines | 75% or higher |
| Suspicious | 1 or 2 engines, or any marked suspicious | 25–74% |
| No detections | None | Below 25% |

`UNKNOWN` means no reputation source gave an answer. "No detections" does not prove an indicator is safe. Shodan and RDAP add context but do not affect the verdict.

## Good to know

- Indicators are sent to third-party services, so do not submit sensitive ones. Private IPs are never sent.
- API keys are read from environment variables. Never commit them.
- Free API tiers have rate limits, so large lists may fail partway. Failed lookups are shown in the output.

If you see `CERTIFICATE_VERIFY_FAILED` on macOS, run the `Install Certificates.command` that comes with Python.

## Tests

```bash
python3 -m unittest discover tests
```

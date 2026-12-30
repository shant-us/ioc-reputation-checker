import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import ioc_check as c


class Classification(unittest.TestCase):
    def test_types(self):
        cases = {"8.8.8[.]8": "ip", "10.0.0.1": "non-public ip", "example[.]com": "domain",
                 "a" * 32: "hash", "A" * 64: "hash", "a" * 33: "unknown", "../etc": "unknown"}
        for raw, expected in cases.items():
            self.assertEqual(c.classify(c.refang(raw)), expected, raw)


class Verdicts(unittest.TestCase):
    def test_virustotal_thresholds(self):
        for bad, odd, expected in ((3, 0, "malicious"), (1, 0, "suspicious"),
                                   (0, 1, "suspicious"), (0, 0, "no detections")):
            stats = {"malicious": bad, "suspicious": odd, "harmless": 60}
            data = {"data": {"attributes": {"last_analysis_stats": stats}}}
            with mock.patch.object(c, "fetch_json", return_value=data):
                self.assertEqual(c.virustotal("8.8.8.8", "ip", "k")[0], expected)

    def test_abuseipdb_thresholds(self):
        for score, expected in ((75, "malicious"), (25, "suspicious"), (0, "no detections")):
            data = {"data": {"abuseConfidenceScore": score, "totalReports": 1}}
            with mock.patch.object(c, "fetch_json", return_value=data):
                self.assertEqual(c.abuseipdb("8.8.8.8", "ip", "k")[0], expected)

    def test_worst_verdict_wins(self):
        self.assertEqual(c.overall(["no detections", "malicious"]), "malicious")

    def test_failed_lookups_are_never_reported_as_clean(self):
        env = {"VT_API_KEY": "k", "ABUSEIPDB_API_KEY": "k"}
        with mock.patch.dict(os.environ, env), mock.patch.object(c, "fetch_json", side_effect=OSError("down")):
            self.assertEqual(c.check("8.8.8.8")["verdict"], "unknown")

    def test_private_ip_is_not_sent_out(self):
        with mock.patch.object(c, "fetch_json") as fetch:
            self.assertEqual(c.check("192.168.1.1")["verdict"], "skipped")
            fetch.assert_not_called()


if __name__ == "__main__":
    unittest.main()

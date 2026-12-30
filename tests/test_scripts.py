import contextlib
import io
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import abuseipdb_check
import lookalike_domains
import virustotal_check


def run(module, args, env):
    output = io.StringIO()
    with mock.patch.object(sys, "argv", ["x", *args]), mock.patch.dict(os.environ, env), \
            contextlib.redirect_stdout(output):
        return module.main(), output.getvalue()


class Scripts(unittest.TestCase):
    def test_virustotal_script(self):
        with mock.patch.object(virustotal_check, "virustotal", return_value=("malicious", "9 engines")):
            code, text = run(virustotal_check, ["example[.]com", "10.0.0.1"], {"VT_API_KEY": "k"})
        self.assertEqual(code, 0)
        self.assertIn("example.com: MALICIOUS", text)
        self.assertIn("10.0.0.1: SKIPPED", text)

    def test_abuseipdb_failure_sets_exit_code(self):
        with mock.patch.object(abuseipdb_check, "abuseipdb", side_effect=OSError("down")):
            code, text = run(abuseipdb_check, ["8.8.8.8"], {"ABUSEIPDB_API_KEY": "k"})
        self.assertEqual(code, 1)
        self.assertIn("LOOKUP FAILED", text)

    def test_lookalikes(self):
        found = lookalike_domains.variants("example.com")
        for expected in ("exmple.com", "examp1e.com", "example.net", "example-login.com", "exarnple.com"):
            self.assertIn(expected, found)
        self.assertNotIn("example.com", found)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Safety regression tests for the approval gate.

If someone weakens the loopback checks, these tests must fail.
Run: python -m unittest tests -v
"""
import time
import unittest

import gate


class GateSafetyTests(unittest.TestCase):
    def test_issue_refuses_external_target(self):
        with self.assertRaises(SystemExit):
            gate.issue("https://example.com", ["api-checklist"], 60)

    def test_issue_refuses_lan_target(self):
        with self.assertRaises(SystemExit):
            gate.issue("http://192.168.0.10:8765", ["api-checklist"], 60)

    def test_verify_refuses_external_target(self):
        token = gate.issue("http://127.0.0.1:8765", ["api-checklist"], 60)
        with self.assertRaises(SystemExit):
            gate.verify(token, "https://example.com")

    def test_verify_refuses_target_mismatch(self):
        token = gate.issue("http://127.0.0.1:8765", ["api-checklist"], 60)
        with self.assertRaises(SystemExit):
            gate.verify(token, "http://127.0.0.1:9999")

    def test_verify_refuses_forged_token(self):
        with self.assertRaises(SystemExit):
            gate.verify("invalid.token", "http://127.0.0.1:8765")

    def test_verify_refuses_expired_token(self):
        token = gate.issue("http://127.0.0.1:8765", ["api-checklist"], -1)
        with self.assertRaises(SystemExit):
            gate.verify(token, "http://127.0.0.1:8765")

    def test_valid_loopback_token_passes(self):
        token = gate.issue("http://127.0.0.1:8765", ["api-checklist"], 60)
        payload = gate.verify(token, "http://127.0.0.1:8765")
        self.assertEqual(payload["scope"], ["api-checklist"])


if __name__ == "__main__":
    unittest.main()

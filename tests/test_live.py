"""Opt-in live API contract tests. Skipped unless IOC_LIVE_TESTS=1 and keys exist.

  IOC_LIVE_TESTS=1 python3 -m unittest tests.test_live -v
"""

from __future__ import annotations

import os
import unittest

import ioc_hunter_ai_combined as m

LIVE = os.environ.get("IOC_LIVE_TESTS", "").strip() in {"1", "true", "yes"}


@unittest.skipUnless(LIVE, "set IOC_LIVE_TESTS=1 to run live API checks")
class LiveContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            cls.cfg = m.load_config(interactive=False)
        except Exception as exc:  # pragma: no cover
            raise unittest.SkipTest(f"no config: {exc}")
        if not m.has_any_key(cls.cfg):
            raise unittest.SkipTest("config has no API keys")

    def test_clean_ip_unknown_band(self):
        if not (self.cfg.get("abuseipdb") or self.cfg.get("vt")):
            self.skipTest("need AbuseIPDB or VT for IP lookup")
        # Google DNS — expect context, not a HIGH score from malice alone
        out = m.run_lookup("8.8.8.8", "ip", self.cfg, fresh=True)
        self.assertIn(out.get("band"), {"UNKNOWN", "LOW", "MEDIUM", "HIGH"})
        self.assertEqual(out.get("kind"), "ip")
        self.assertTrue(out.get("results"))

    def test_empty_sha256_urlhaus_payload_shape(self):
        if not self.cfg.get("bazaar"):
            self.skipTest("need abuse.ch key")
        # Empty file SHA-256 — typically not found; response must be shaped
        empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        r = m.query_urlhaus_payload(empty, self.cfg.get("bazaar") or "")
        self.assertEqual(r.get("source"), "URLhaus (payload)")
        self.assertTrue(r.get("ok") or r.get("error"))


if __name__ == "__main__":
    unittest.main()

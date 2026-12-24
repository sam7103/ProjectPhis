"""Small offline tests for the beginner project."""

import os
import tempfile
import unittest

from app.database import (
    clear_history,
    get_history,
    initialize_database,
    report_url,
    save_scan,
)
from app.extractor import extract_links
from app.rules import analyze_url


class ProjectTests(unittest.TestCase):
    def test_extracts_unique_links(self):
        links = extract_links(
            "Visit https://example.com/login and example.org/page."
        )
        self.assertEqual(len(links), 2)

    def test_rule_checks(self):
        result = analyze_url("http://login.example.xyz/account")
        self.assertTrue(result["valid"])
        self.assertTrue(result["signals"]["http_not_https"])
        self.assertTrue(result["signals"]["suspicious_keyword"])
        self.assertTrue(result["signals"]["suspicious_tld"])

    def test_database_stores_hash_only(self):
        handle, path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(handle)
        os.unlink(path)
        try:
            initialize_database(path)
            save_scan(
                "https://example.com/private",
                10,
                "Safe",
                ["No warning signs"],
                "no_match",
                path,
            )
            history = get_history(path)
            self.assertEqual(len(history), 1)
            stored = history[0]["url_hash"]
            self.assertNotIn("example.com", stored)
            self.assertEqual(len(stored), 64)

            report_url("https://example.com/report", path)
            clear_history(path)
            self.assertEqual(get_history(path), [])
        finally:
            if os.path.exists(path):
                os.unlink(path)


if __name__ == "__main__":
    unittest.main()

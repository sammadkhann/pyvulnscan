"""Unit and integration tests. The lab app runs on a random localhost port."""
import json
import logging
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from werkzeug.serving import make_server

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from lab.vulnerable_app import app                      # noqa: E402
from pyvulnscan.cli import main                         # noqa: E402
from pyvulnscan.crawler import is_safe_link             # noqa: E402
from pyvulnscan.http import Client                      # noqa: E402
from pyvulnscan.models import Finding, ScanResult       # noqa: E402
from pyvulnscan.network import parse_ports, scan_network  # noqa: E402
from pyvulnscan.report import to_html                   # noqa: E402
from pyvulnscan.scope import ScopeError, check_scope    # noqa: E402
from pyvulnscan.web import scan_web                     # noqa: E402


class UnitTests(unittest.TestCase):
    def test_parse_ports(self):
        self.assertEqual(parse_ports("80,22,8000-8002,80"), [22, 80, 8000, 8001, 8002])

    def test_parse_ports_rejects_bad_input(self):
        for spec in ("0", "70000", "9-1", "abc", ""):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                parse_ports(spec)

    def test_public_target_needs_authorisation(self):
        with self.assertRaises(ScopeError):
            check_scope("8.8.8.8")
        self.assertEqual(check_scope("8.8.8.8", authorized=True), "8.8.8.8")
        self.assertEqual(check_scope("127.0.0.1"), "127.0.0.1")

    def test_origin_boundary(self):
        client = Client("http://127.0.0.1:5000/")
        self.assertTrue(client.in_scope("http://127.0.0.1:5000/a"))
        for url in ("http://127.0.0.1:5001/", "https://127.0.0.1:5000/",
                    "http://example.com/", "http://127.0.0.1:99999/"):
            self.assertFalse(client.in_scope(url), url)

    def test_unsafe_links_are_skipped(self):
        self.assertFalse(is_safe_link("http://x/logout"))
        self.assertFalse(is_safe_link("http://x/item?action=delete"))
        self.assertTrue(is_safe_link("http://x/products"))

    def test_html_report_escapes_scanned_data(self):
        result = ScanResult(target="<script>alert(1)</script>")
        result.add(Finding("t", "High", "<img src=x>", "e", "r"))
        page = to_html(result)
        self.assertNotIn("<script>alert", page)
        self.assertNotIn("<img src=x>", page)

    def test_duplicate_findings_are_merged(self):
        result = ScanResult(target="x")
        for _ in range(3):
            result.add(Finding("t", "Low", "loc", "e", "r"))
        self.assertEqual(result.summary()["Low"], 1)


class LabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        logging.getLogger("werkzeug").setLevel(logging.ERROR)
        cls.requests_seen = []

        def recording_app(environ, start_response):
            cls.requests_seen.append((environ["REQUEST_METHOD"], environ["PATH_INFO"]))
            return app(environ, start_response)

        cls.server = make_server("127.0.0.1", 0, recording_app, threaded=True)
        cls.port = cls.server.server_port
        cls.url = f"http://127.0.0.1:{cls.port}/"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.result = ScanResult(target=cls.url)
        scan_web(Client(cls.url), cls.result)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def titles(self):
        return {f.title for f in self.result.findings}

    def test_planted_flaws_are_found(self):
        expected = {
            "Reflected cross-site scripting (XSS)",
            "Possible SQL injection (database error)",
            "Open redirect",
            "POST form without visible CSRF token",
            "Environment file exposed",
            "Directory listing enabled",
            "Missing security header: Content-Security-Policy",
            "Cookie 'session' lacks HttpOnly, SameSite",
            "Server technology disclosed in headers",
        }
        self.assertEqual(expected - self.titles(), set())

    def test_safe_page_is_not_flagged(self):
        self.assertFalse([f for f in self.result.findings if "/safe" in f.location])

    def test_secrets_are_not_copied_into_report(self):
        self.assertNotIn("fake-lab-value", json.dumps(self.result.to_dict()))

    def test_scanner_avoids_logout_and_post(self):
        self.assertNotIn("/logout", [path for _, path in self.requests_seen])
        self.assertNotIn("POST", [method for method, _ in self.requests_seen])

    def test_port_scan_finds_lab(self):
        result = ScanResult(target="127.0.0.1")
        scan_network("127.0.0.1", [self.port], result, timeout=0.5)
        self.assertEqual([p.port for p in result.open_ports], [self.port])
        self.assertEqual(result.open_ports[0].service, "http")

    def test_command_line_writes_reports(self):
        with tempfile.TemporaryDirectory() as folder:
            code = main([self.url, "--ports", str(self.port), "--output", folder])
            self.assertEqual(code, 0)
            data = json.loads((Path(folder) / "report.json").read_text())
            self.assertGreater(data["summary"]["High"], 0)
            self.assertTrue((Path(folder) / "report.html").exists())

    def test_command_line_refuses_public_target(self):
        self.assertEqual(main(["8.8.8.8"]), 2)


if __name__ == "__main__":
    unittest.main()

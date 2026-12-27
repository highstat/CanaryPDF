"""Browser build console tests: python3 -m unittest discover -s tests -v."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from canarypdf import __version__
from canarypdf.verifier import REPORT_TAGS
from canarypdf.webui import MAX_REQUEST_BYTES, MAX_VISIBLE_TEXT, _FILE_RE, create_app

BASE = "http://127.0.0.1:8999"


class WebConsoleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name)
        self.app = create_app(str(self.out), BASE + "/")
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def build(self, **overrides):
        payload = {
            "text": "Web canary 5F2A-91D0",
            "url": BASE,
            "profiles": ["link", "autoopen"],
        }
        payload.update(overrides)
        return self.client.post("/api/build", json=payload)

    def test_index_renders_console_and_profiles(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        for fragment in (
            "CanaryPDF",
            "v1.2.0",
            "Hidden Link-Tap",
            "Auto-Open Canary",
            "ToUnicode Split-View",
            "ActualText Override",
            "IP&gt;",
            "Порт&gt;",
            "Текст&gt;",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, html)
        self.assertNotIn("> pdf canary test bench _", html)
        self.assertNotIn("Build PDFs whose visible text, extracted text, and interactive objects disagree", html)
        self.assertNotIn('class="topbar"', html)
        self.assertNotIn("Minecraft", html)
        self.assertNotIn("TikTok", html)
        self.assertNotIn("Потоки", html)
        self.assertNotIn("Задержка", html)

    def test_index_does_not_inline_style_or_script(self):
        html = self.client.get("/").get_data(as_text=True)
        self.assertNotIn("style=", html)
        self.assertNotIn("<script>", html)

    def test_security_headers_are_present(self):
        for path in ("/", "/static/app.css", "/api/build"):
            with self.subTest(path=path):
                response = self.client.get(path)
                try:
                    self.assertEqual(
                        response.headers["X-Content-Type-Options"], "nosniff")
                    self.assertEqual(
                        response.headers["Referrer-Policy"], "no-referrer")
                    self.assertIn(
                        "default-src 'self'",
                        response.headers["Content-Security-Policy"])
                finally:
                    response.close()
        response = self.client.get("/")
        try:
            self.assertEqual(response.headers["Cache-Control"], "no-store")
        finally:
            response.close()

    def test_build_returns_results_and_downloadable_pdfs(self):
        response = self.build()
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(
            [item["profile"] for item in data["results"]],
            ["link", "autoopen"])
        self.assertEqual(data["errors"], [])
        self.assertGreaterEqual(data["duration_ms"], 0)

        for item in data["results"]:
            with self.subTest(profile=item["profile"]):
                self.assertRegex(item["file"], _FILE_RE)
                self.assertEqual(
                    item["download_url"], f"/files/{item['file']}")
                self.assertTrue(item["callback_url"].startswith(BASE))
                self.assertEqual(len(item["tags"]), len(REPORT_TAGS))
                self.assertTrue(item["extraction"])
                self.assertTrue(item["note"])
                self.assertTrue((self.out / item["file"]).is_file())

                download = self.client.get(item["download_url"])
                try:
                    self.assertEqual(download.status_code, 200)
                    self.assertEqual(download.mimetype, "application/pdf")
                    self.assertTrue(download.data.startswith(b"%PDF"))
                    self.assertTrue(
                        download.headers["Content-Disposition"].startswith(
                            "inline"))
                finally:
                    download.close()

    def test_profile_order_follows_the_console(self):
        response = self.build(
            profiles=["autoopen", "actualtext", "link"],
            text="Profile order test",
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(
            [item["profile"] for item in data["results"]],
            ["actualtext", "link", "autoopen"])

    def test_empty_url_uses_the_default(self):
        response = self.build(url="")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["base_url"], BASE)
        for item in data["results"]:
            self.assertTrue(item["callback_url"].startswith(BASE + "/"))

    def test_invalid_requests_are_rejected(self):
        cases = [
            ("empty text", {"text": ""}),
            ("whitespace text", {"text": " \n\t "}),
            ("long text", {"text": "x" * (MAX_VISIBLE_TEXT + 1)}),
            ("non-string text", {"text": ["not", "a", "string"]}),
            ("bad url", {"url": "ftp://example.test"}),
            ("url with query", {"url": "http://example.test/cb?token=1"}),
            ("missing profiles", {"profiles": None}),
            ("empty profiles", {"profiles": []}),
            ("string profiles", {"profiles": "link"}),
            ("unknown profile", {"profiles": ["link", "nope"]}),
            ("non-string profile", {"profiles": ["link", 7]}),
            ("list profile", {"profiles": ["link", ["autoopen"]]}),
            ("dict profile", {"profiles": [{"key": "link"}]}),
        ]
        for label, overrides in cases:
            with self.subTest(label=label):
                response = self.build(**overrides)
                self.assertEqual(response.status_code, 400)
                self.assertIn("error", response.get_json())
        self.assertEqual(list(self.out.glob("*.pdf")), [])

    def test_non_object_json_body_is_rejected(self):
        for body in ([], "link", 42, None):
            with self.subTest(body=body):
                response = self.client.post("/api/build", json=body)
                self.assertEqual(response.status_code, 400)
        response = self.client.post(
            "/api/build", data="not json", content_type="application/json")
        self.assertEqual(response.status_code, 400)

    def test_oversized_request_is_rejected(self):
        response = self.client.post(
            "/api/build",
            data=b'{"text": "' + b"x" * (MAX_REQUEST_BYTES + 10) + b'"}',
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 413)
        self.assertIn("error", response.get_json())

    def test_build_failure_returns_errors_without_files(self):
        with patch("canarypdf.webui.build_profile",
                   side_effect=RuntimeError("synthetic failure")):
            response = self.build(profiles=["link"])
        self.assertEqual(response.status_code, 422)
        data = response.get_json()
        self.assertFalse(data["ok"])
        self.assertEqual(data["results"], [])
        self.assertEqual(data["errors"][0]["profile"], "link")
        self.assertEqual(data["errors"][0]["error"], "synthetic failure")
        self.assertEqual(list(self.out.glob("*.pdf")), [])

    def test_only_generated_names_can_be_downloaded(self):
        (self.out / "notes.txt").write_text("not a PDF")
        (self.out / "canary_link_deadbeef.txt").write_text("wrong suffix")
        (self.out / "canary_link_deadbeef.pdf").write_bytes(b"%PDF-1.4\n")
        allowed = self.client.get("/files/canary_link_deadbeef.pdf")
        try:
            self.assertEqual(allowed.status_code, 200)
        finally:
            allowed.close()

        for path in (
            "/files/notes.txt",
            "/files/canary_link_deadbeef.txt",
            "/files/canary_link_nothex.pdf",
            "/files/canary_link_deadbeef.pdf.bak",
            "/files/canary_link_deadbeef.pdf/extra",
            "/files/..%2Fnotes.txt",
            "/files/%2e%2e%2fnotes.txt",
        ):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 404)

    def test_index_renders_blue_pdf_canary_ui(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        for fragment in (
            "CanaryPDF",
            "Hidden Link-Tap",
            "Auto-Open Canary",
            "ToUnicode Split-View",
            "ActualText Override",
            "IP&gt;",
            "Порт&gt;",
            "Текст&gt;",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, html)
        self.assertNotIn("> pdf canary test bench _", html)
        self.assertNotIn("Build PDFs whose visible text, extracted text, and interactive objects disagree", html)
        self.assertNotIn('class="topbar"', html)
        self.assertNotIn("Minecraft", html)
        self.assertNotIn("TikTok", html)
        self.assertNotIn("Потоки", html)
        self.assertNotIn("Задержка", html)

    def test_console_accepts_callback_hits_and_records_visitor(self):
        response = self.client.get("/hit/auto-open?id=deadbeef",
                                   headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"CanaryPDF", response.data)

        # Image pixel request test
        img_resp = self.client.get("/hit/link-tap?id=cafebabe&img=1")
        self.assertEqual(img_resp.status_code, 200)
        self.assertEqual(img_resp.mimetype, "image/gif")

        # Check /api/hits
        hits_resp = self.client.get("/api/hits")
        self.assertEqual(hits_resp.status_code, 200)
        data = hits_resp.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(len(data["hits"]), 2)
        self.assertEqual(data["hits"][0]["token"], "cafebabe")
        self.assertEqual(data["hits"][0]["kind"], "link-tap")
        self.assertEqual(data["hits"][1]["token"], "deadbeef")
        self.assertEqual(data["hits"][1]["kind"], "auto-open")

        # Telemetry beacon test
        telem_resp = self.client.post("/api/telemetry", json={
            "token": "deadbeef",
            "screen": "1080x2400",
            "dpr": 3.0,
            "gpu_renderer": "Adreno 730",
            "battery": {"level": "90%", "charging": True},
        })
        self.assertEqual(telem_resp.status_code, 204)
        hits_after = self.client.get("/api/hits").get_json()
        self.assertEqual(hits_after["hits"][1]["telemetry"]["gpu_renderer"], "Adreno 730")
        self.assertEqual(hits_after["hits"][1]["telemetry"]["screen"], "1080x2400")

    def test_build_with_pdf_options(self):
        payload = {
            "profile": "link",
            "ip": "127.0.0.1",
            "port": 8080,
            "text": "Access Code: 1234-TOKEN",
        }
        response = self.client.post("/api/build", json=payload)
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(len(data["results"]), 1)
        self.assertTrue(data["results"][0]["callback_url"].startswith("http://127.0.0.1:8080/hit/link-tap?id="))
        pdf_path = self.out / data["results"][0]["file"]
        self.assertTrue(pdf_path.is_file())


if __name__ == "__main__":
    unittest.main()



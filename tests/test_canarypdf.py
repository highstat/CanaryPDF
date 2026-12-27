"""Behavior tests: python3 -m unittest discover -s tests -v

Run:
    python3 -m unittest discover -s tests -v

All tests are self-contained and use temporary directories.  The ToUnicode
profile tests skip automatically when no TrueType font is available on the
host (CI environments commonly have none).
"""
from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
import urllib.request
from contextlib import contextmanager
from pathlib import Path

import pikepdf

from canarypdf import PROFILES, builder
from canarypdf.listener import CanaryHandler, CanaryServer
from canarypdf.netutil import normalize_base_url
from canarypdf.verifier import extract_views, scan_tags

BASE = "http://127.0.0.1:8999"


@contextmanager
def running_server(out_dir: str):
    server = CanaryServer(("127.0.0.1", 0), CanaryHandler, Path(out_dir), None)
    thread = threading.Thread(target=server.serve_forever,
                              kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        thread.join(2)
        server.server_close()


def wait_for(predicate, timeout: float = 3.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


class BaseUrlTests(unittest.TestCase):
    def test_scheme_and_trailing_slash_are_normalized(self):
        self.assertEqual(normalize_base_url("127.0.0.1:8000/"), "http://127.0.0.1:8000")
        self.assertEqual(normalize_base_url(" https://example.test/base/ "),
                         "https://example.test/base")

    def test_unsupported_or_ambiguous_urls_are_rejected(self):
        for value in ("ftp://example.test", "http://", "http://host:99999",
                      "http://host/cb?x=1", "http://host/cb#frag"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    normalize_base_url(value)

    def test_fire_scope_rejects_foreign_hosts_by_default(self):
        from canarypdf.simulate import _host_allowed
        self.assertTrue(_host_allowed("http://127.0.0.1:8000/hit/x", False))
        self.assertFalse(_host_allowed("http://example.com/hit/x", False))
        self.assertTrue(_host_allowed("http://example.com/hit/x", True))


class ClientIpExtractionTests(unittest.TestCase):
    def test_cloudflare_connecting_ip_is_preferred(self):
        from canarypdf.listener import extract_client_ip, extract_country
        headers = {
            "CF-Connecting-IP": "203.0.113.42",
            "X-Forwarded-For": "198.51.100.1, 10.0.0.1",
            "CF-IPCountry": "RU",
        }
        self.assertEqual(extract_client_ip(headers, "127.0.0.1"), "203.0.113.42")
        self.assertEqual(extract_country(headers), "RU")

    def test_x_forwarded_for_first_entry_used_when_no_cf(self):
        from canarypdf.listener import extract_client_ip
        headers = {"X-Forwarded-For": "198.51.100.99, 10.0.0.1"}
        self.assertEqual(extract_client_ip(headers, "127.0.0.1"), "198.51.100.99")

    def test_fallback_to_remote_addr(self):
        from canarypdf.listener import extract_client_ip
        self.assertEqual(extract_client_ip({}, "192.168.1.50"), "192.168.1.50")


class CMapRewriteTests(unittest.TestCase):
    # Minimal synthetic CMap with two bfchar mappings.
    SAMPLE = (
        "/CIDInit /ProcSet findresource begin\n"
        "12 dict begin\nbegincmap\n"
        "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n"
        "/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n"
        "1 begincodespacerange\n<00> <ff>\nendcodespacerange\n"
        "2 beginbfchar\n<01> <0041>\n<02> <0042>\nendbfchar\n"
        "endcmap\nCMapName currentdict /CMap defineresource pop\nend end\n"
    )

    def test_first_code_maps_to_whole_url(self):
        url = f"{BASE}/hit/tounicode?id=deadbeef"
        # The SAMPLE CMap maps <01> -> U+0041 (A).  Pass 'A' as anchor_char so
        # that code <01> gets the full URL assigned.
        rewritten = builder.rewrite_cmap(self.SAMPLE, url, anchor_char="A")
        url_hex = url.encode("utf-16-be").hex().upper()
        self.assertIn(f"<01> <{url_hex}>", rewritten)

    def test_remaining_codes_map_to_nothing(self):
        url = f"{BASE}/hit/tounicode?id=deadbeef"
        rewritten = builder.rewrite_cmap(self.SAMPLE, url, anchor_char="A")
        # Code <02> (B) was not the anchor, so it must contribute no text.
        self.assertIn("<02> <>", rewritten)
        self.assertNotIn("<0041>", rewritten)

    def test_rejects_cmap_without_mappings(self):
        with self.assertRaises(ValueError):
            builder.rewrite_cmap("begincmap\nendcmap\n", f"{BASE}/x", anchor_char=None)

    def test_select_token_prefers_the_access_code(self):
        self.assertEqual(
            builder.select_token("Access Code: 9481-DEMO-KEY"),
            "9481-DEMO-KEY")
        self.assertEqual(builder.select_token("plain words only"), "only")

    def test_anchor_is_inside_the_highlighted_code(self):
        anchor = builder._choose_anchor(self.SAMPLE, "Code: AB-12")
        self.assertEqual(anchor, "A")
        self.assertIn(anchor, "AB-12")

    def test_anchor_avoids_characters_used_elsewhere_on_the_page(self):
        anchor = builder._choose_anchor(
            self.SAMPLE, "Code: AB-12", other_text="A title with A in it")
        self.assertEqual(anchor, "B")

    def test_bfrange_anchor_is_resolved(self):
        sample = self.SAMPLE.replace(
            "2 beginbfchar\n<01> <0041>\n<02> <0042>\nendbfchar",
            "1 beginbfrange\n<01> <02> <0041>\nendbfrange")
        self.assertEqual(builder._find_anchor_code(sample, "B"), "2")


class BuildPackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = cls.tmp.name
        cls.results = {}
        for profile in ("tounicode", "actualtext", "link", "autoopen", "extstream"):
            try:
                cls.results[profile] = builder.build_profile(
                    profile, "Access Code: 9481-DEMO-KEY", BASE, cls.out)
            except Exception:
                cls.results[profile] = None

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_non_tounicode_profiles_built(self):
        """Profiles 2-5 never require a TTF and must always build."""
        for name in ("actualtext", "link", "autoopen", "extstream"):
            with self.subTest(profile=name):
                self.assertIsNotNone(
                    self.results[name],
                    f"profile {name!r} failed to build")

    def test_tounicode_extraction_yields_url(self):
        result = self.results["tounicode"]
        if result is None:
            self.skipTest("no TTF font available on this host")
        for engine, text in extract_views(result.path).items():
            with self.subTest(engine=engine):
                if text.startswith("<extraction unavailable"):
                    continue
                self.assertEqual(text.strip(), result.url)

    def test_tounicode_has_no_uri_or_action_tags(self):
        result = self.results["tounicode"]
        if result is None:
            self.skipTest("no TTF font available on this host")
        tags = scan_tags(result.path)
        for tag in ("/URI", "/OpenAction", "/AA", "/JS", "/Link"):
            self.assertEqual(tags[tag]["deep"], 0, f"{tag} leaked in profile 1")
            self.assertEqual(tags[tag]["structure"], 0,
                             f"{tag} object leaked in profile 1")
        self.assertGreaterEqual(tags["/ToUnicode"]["raw"], 1)

    def test_actualtext_marks_page_without_uri(self):
        result = self.results["actualtext"]
        if result is None:
            self.skipTest("build failed")
        raw = Path(result.path).read_bytes()
        self.assertIn(b"/ActualText", raw)
        self.assertNotIn(b"/URI", raw)
        self.assertNotIn(b"/OpenAction", raw)
        tags = scan_tags(result.path)
        self.assertGreaterEqual(tags["/ActualText"]["structure"], 1)
        self.assertEqual(tags["/URI"]["structure"], 0)

    def test_link_payload_invisible_in_raw_bytes(self):
        result = self.results["link"]
        if result is None:
            self.skipTest("build failed")
        raw = Path(result.path).read_bytes()
        self.assertNotIn(b"http://", raw)
        self.assertNotIn(b"/URI", raw)
        self.assertNotIn(b"/Link", raw)

    def test_link_annotation_exists_and_points_at_callback(self):
        """The page annotation must resolve all the way to the URI action."""
        result = self.results["link"]
        if result is None:
            self.skipTest("build failed")
        with pikepdf.open(result.path) as pdf:
            annots = pdf.pages[0].get("/Annots")
            self.assertIsNotNone(annots, "no /Annots on page 0")
            links = [ann for ann in annots if str(ann.get("/Subtype")) == "/Link"]
            self.assertTrue(links, "no /Link annotation found")
            action = links[0].get("/A")
            self.assertIsNotNone(action, "link annotation has no /A action")
            self.assertEqual(str(action.get("/S")), "/URI")
            self.assertEqual(str(action.get("/URI")), result.url)
        tags = scan_tags(result.path)
        self.assertEqual(tags["/URI"]["raw"], 0)
        self.assertGreaterEqual(tags["/URI"]["deep"], 1)
        self.assertGreaterEqual(tags["/URI"]["structure"], 1)

    def test_link_url_in_decompressed_stream(self):
        """After decompressing the ObjStm, decoding hex strings must yield the URL."""
        result = self.results["link"]
        if result is None:
            self.skipTest("build failed")
        # Use simulate.structural_urls which does hex-decoding of PDF hex strings.
        from canarypdf.simulate import structural_urls
        found = structural_urls(result.path)
        self.assertTrue(found, "structural_urls found no URL in link PDF")
        self.assertIn(result.url, found)

    def test_link_visible_text_keeps_winansi_characters(self):
        """Profile 3's base-14 font must extract accented text correctly."""
        result = builder.build_profile(
            "link", "Café résumé — naïve", BASE, self.out)
        text = " ".join(extract_views(result.path)["pypdf"].split())
        self.assertIn("Café résumé — naïve", text)

    def test_autoopen_carries_loud_tags(self):
        result = self.results["autoopen"]
        if result is None:
            self.skipTest("build failed")
        tags = scan_tags(result.path)
        self.assertGreaterEqual(tags["/URI"]["raw"], 2)
        self.assertGreaterEqual(tags["/OpenAction"]["raw"], 1)
        self.assertGreaterEqual(tags["/AA"]["raw"], 1)
        with pikepdf.open(result.path) as pdf:
            self.assertEqual(str(pdf.Root.OpenAction.get("/URI")), result.url)
            page = pdf.pages[0]
            self.assertEqual(str(page.AA.O.get("/URI")), result.url)
            self.assertEqual(str(page.AA.PV.get("/URI")), result.url)
            self.assertIn("/XObject", page.Resources)
            self.assertEqual(str(page.Resources.XObject.Im1.F.FS), "/URL")
            self.assertEqual(str(page.Resources.XObject.Im1.F.F), result.url)

    def test_extstream_structure_and_tags(self):
        result = self.results["extstream"]
        if result is None:
            self.skipTest("build failed")
        with pikepdf.open(result.path) as pdf:
            page = pdf.pages[0]
            self.assertIn("/XObject", page.Resources)
            self.assertIn("/Im0", page.Resources.XObject)
            self.assertEqual(str(page.Resources.XObject.Im0.F.FS), "/URL")
            self.assertEqual(str(page.Resources.XObject.Im0.F.F), result.url)
            self.assertIn(b"/Im0 Do", page.Contents.read_bytes())
        tags = scan_tags(result.path)
        self.assertEqual(tags["/OpenAction"]["structure"], 0)
        self.assertEqual(tags["/AA"]["structure"], 0)
        self.assertEqual(tags["/URI"]["structure"], 0)
        self.assertEqual(tags["/Link"]["structure"], 0)


class ListenerTests(unittest.TestCase):
    def test_hit_is_recorded_and_served(self):
        with tempfile.TemporaryDirectory() as tmp, running_server(tmp) as server:
            port = server.server_address[1]
            request = urllib.request.Request(
                f"http://127.0.0.1:{port}/hit/link-tap?id=cafe1234",
                headers={"User-Agent": "TelegramBot (like TwitterBot)"})
            with urllib.request.urlopen(request, timeout=3) as response:
                self.assertEqual(response.status, 200)
            self.assertTrue(wait_for(lambda: server.seq == 1))
            with server.lock:
                events = list(server.events)
            self.assertEqual(events[0].kind, "link-tap")
            self.assertEqual(events[0].token, "cafe1234")
            self.assertEqual(events[0].client, "Telegram bot (link preview)")

    def test_hit_ua_short_truncates(self):
        """ua_short must not exceed 60 characters."""
        with tempfile.TemporaryDirectory() as tmp, running_server(tmp) as server:
            port = server.server_address[1]
            long_ua = "A" * 200
            request = urllib.request.Request(
                f"http://127.0.0.1:{port}/hit/tounicode?id=aabbccdd",
                headers={"User-Agent": long_ua})
            with urllib.request.urlopen(request, timeout=3):
                pass
            self.assertTrue(wait_for(lambda: server.seq == 1))
            with server.lock:
                events = list(server.events)
            self.assertLessEqual(len(events[0].ua_short()), 60)

    def test_download_is_logged_with_file_and_token(self):
        with tempfile.TemporaryDirectory() as tmp, running_server(tmp) as server:
            (Path(tmp) / "canary_link_deadbeef.pdf").write_bytes(b"%PDF-1.4\n")
            port = server.server_address[1]
            request = urllib.request.Request(
                f"http://127.0.0.1:{port}/files/canary_link_deadbeef.pdf",
                headers={"User-Agent": "Mozilla/5.0 (iPhone; Mobile)"})
            with urllib.request.urlopen(request, timeout=3) as response:
                self.assertEqual(response.status, 200)
            self.assertTrue(wait_for(lambda: server.seq == 1))
            with server.lock:
                event = list(server.events)[0]
            self.assertEqual(event.kind, "download")
            self.assertEqual(event.token, "deadbeef")
            self.assertEqual(event.query["file"], "canary_link_deadbeef.pdf")
            self.assertIn("mobile", event.client)

    def test_every_profile_reaches_the_listener(self):
        """Build each profile against a live server and fire its callback."""
        with tempfile.TemporaryDirectory() as tmp, running_server(tmp) as server:
            port = server.server_address[1]
            base = f"http://127.0.0.1:{port}"
            for profile in PROFILES:
                with self.subTest(profile=profile):
                    try:
                        result = builder.build_profile(
                            profile, "E2E Code: 2222", base, tmp)
                    except RuntimeError as exc:
                        if profile == "tounicode" and "font" in str(exc):
                            continue
                        raise
                    from canarypdf.simulate import _collect_urls, fire_url
                    discovered = _collect_urls(result.path)
                    self.assertIn(result.url, discovered,
                                  f"{profile} URL not discovered")
                    ok, message, _headers = fire_url(result.url, timeout=3)
                    self.assertTrue(ok, message)
                    endpoint = PROFILES[profile]["endpoint"]
                    self.assertTrue(
                        wait_for(lambda e=endpoint: server.stats[e] >= 1),
                        f"listener did not record a {profile} hit")
            with server.lock:
                clients = {event.client for event in server.events}
            self.assertIn("CanaryPDF simulate", clients)

    def test_telemetry_beacon_enriches_hit_event(self):
        """Telemetry beacon POST to /api/telemetry updates HitEvent with hardware specs."""
        with tempfile.TemporaryDirectory() as tmp, running_server(tmp) as server:
            port = server.server_address[1]
            token = "probe9988"
            hit_req = urllib.request.Request(f"http://127.0.0.1:{port}/hit/autoopen?id={token}")
            with urllib.request.urlopen(hit_req, timeout=3) as resp:
                self.assertEqual(resp.status, 200)

            telemetry_data = json.dumps({
                "token": token,
                "screen": "1080x2400",
                "dpr": 2.625,
                "physical_screen": "2835x6300",
                "cores": 8,
                "ram_gb": 8,
                "gpu_renderer": "Mali-G78",
                "gpu_vendor": "ARM",
                "battery": {"level": "85%", "charging": False},
            }).encode("utf-8")

            beacon_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/telemetry",
                data=telemetry_data,
                headers={"Content-Type": "application/json"},
                method="POST"
            )
            with urllib.request.urlopen(beacon_req, timeout=3) as resp:
                self.assertEqual(resp.status, 204)

            self.assertTrue(wait_for(lambda: bool(server.events and server.events[0].telemetry)))
            with server.lock:
                event = server.events[0]
            self.assertEqual(event.telemetry.get("screen"), "1080x2400")
            self.assertEqual(event.telemetry.get("gpu_renderer"), "Mali-G78")
            self.assertEqual(event.telemetry.get("cores"), 8)
            self.assertEqual(event.telemetry.get("battery", {}).get("level"), "85%")


if __name__ == "__main__":
    unittest.main()

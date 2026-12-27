"""Tests for GeoIP and network intelligence resolution."""
import unittest

from canarypdf.geoip import format_location, get_local_time, is_private_ip, lookup_ip


class GeoIpTests(unittest.TestCase):
    def test_private_ip_detection(self):
        self.assertTrue(is_private_ip("127.0.0.1"))
        self.assertTrue(is_private_ip("10.0.0.1"))
        self.assertTrue(is_private_ip("192.168.1.100"))
        self.assertTrue(is_private_ip("172.16.0.5"))
        self.assertTrue(is_private_ip("::1"))
        self.assertFalse(is_private_ip("8.8.8.8"))
        self.assertFalse(is_private_ip("1.1.1.1"))

    def test_local_ip_lookup_returns_lan(self):
        res = lookup_ip("127.0.0.1")
        self.assertEqual(res["ip"], "127.0.0.1")
        self.assertEqual(res["country_code"], "LAN")
        self.assertIn("Localhost", res["isp"])
        self.assertIn("https://ipinfo.io/127.0.0.1", res["ipinfo_url"])

    def test_cloudflare_headers_fallback_for_local_ip(self):
        headers = {
            "CF-IPCountry": "DE",
            "CF-IPCity": "Frankfurt",
            "CF-IPLatitude": "50.1109",
            "CF-IPLongitude": "8.6821",
            "CF-Timezone": "Europe/Berlin",
        }
        res = lookup_ip("127.0.0.99", headers=headers)
        self.assertEqual(res["country_code"], "DE")
        self.assertEqual(res["city"], "Frankfurt")
        self.assertAlmostEqual(res["lat"], 50.1109)
        self.assertAlmostEqual(res["lon"], 8.6821)
        self.assertEqual(res["timezone"], "Europe/Berlin")

    def test_local_time_formatting(self):
        time_str = get_local_time("Europe/Moscow")
        self.assertTrue(len(time_str) > 0)
        self.assertIn("MSK", time_str)
        bad_time = get_local_time("Invalid/Timezone/String")
        self.assertEqual(bad_time, "")

    def test_format_location(self):
        loc = format_location({"city": "Berlin", "region": "Berlin", "country": "Germany"})
        self.assertEqual(loc, "Berlin, Germany")
        loc2 = format_location({"city": "Austin", "region": "Texas", "country": "United States"})
        self.assertEqual(loc2, "Austin, Texas, United States")


if __name__ == "__main__":
    unittest.main()

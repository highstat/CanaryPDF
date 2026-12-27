"""Tests for cross-platform Cloudflare Tunnel integration."""
import platform
import unittest
from unittest.mock import patch

from canarypdf.tunnel import get_cloudflared_path, get_download_info


class TunnelTests(unittest.TestCase):
    def test_get_cloudflared_path_finds_system_binary(self):
        # On systems with cloudflared installed, it should resolve to a path
        path = get_cloudflared_path()
        if path:
            self.assertTrue(path.endswith("cloudflared") or path.endswith("cloudflared.exe"))

    def test_get_download_info_darwin_arm64(self):
        with patch("platform.system", return_value="Darwin"), \
             patch("platform.machine", return_value="arm64"):
            url, is_tgz, dest_name = get_download_info()
            self.assertTrue(url.endswith("cloudflared-darwin-arm64.tgz"))
            self.assertTrue(is_tgz)
            self.assertEqual(dest_name, "cloudflared")

    def test_get_download_info_darwin_intel(self):
        with patch("platform.system", return_value="Darwin"), \
             patch("platform.machine", return_value="x86_64"):
            url, is_tgz, dest_name = get_download_info()
            self.assertTrue(url.endswith("cloudflared-darwin-amd64.tgz"))
            self.assertTrue(is_tgz)
            self.assertEqual(dest_name, "cloudflared")

    def test_get_download_info_linux_amd64(self):
        with patch("platform.system", return_value="Linux"), \
             patch("platform.machine", return_value="x86_64"):
            url, is_tgz, dest_name = get_download_info()
            self.assertTrue(url.endswith("cloudflared-linux-amd64"))
            self.assertFalse(is_tgz)
            self.assertEqual(dest_name, "cloudflared")

    def test_get_download_info_linux_arm64(self):
        with patch("platform.system", return_value="Linux"), \
             patch("platform.machine", return_value="aarch64"):
            url, is_tgz, dest_name = get_download_info()
            self.assertTrue(url.endswith("cloudflared-linux-arm64"))
            self.assertFalse(is_tgz)
            self.assertEqual(dest_name, "cloudflared")

    def test_get_download_info_windows_amd64(self):
        with patch("platform.system", return_value="Windows"), \
             patch("platform.machine", return_value="AMD64"):
            url, is_tgz, dest_name = get_download_info()
            self.assertTrue(url.endswith("cloudflared-windows-amd64.exe"))
            self.assertFalse(is_tgz)
            self.assertEqual(dest_name, "cloudflared.exe")


if __name__ == "__main__":
    unittest.main()

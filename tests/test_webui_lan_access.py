"""Offline tests for dashboard LAN / phone access (Android Chrome etc.)."""

import http.client
import os
import sys
import tempfile
import threading
import unittest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from webui.server import (  # noqa: E402
    _pick_lan_ip,
    create_server,
    dashboard_urls,
    host_header_allowed,
)


class HostHeaderAllowedTests(unittest.TestCase):
    def test_localhost_only_rejects_lan_and_public_hosts(self):
        self.assertTrue(host_header_allowed("127.0.0.1:8765", 8765, "127.0.0.1"))
        self.assertTrue(host_header_allowed("localhost:8765", 8765, "127.0.0.1"))
        self.assertTrue(host_header_allowed("[::1]:8765", 8765, "127.0.0.1"))
        self.assertFalse(host_header_allowed("192.168.1.10:8765", 8765, "127.0.0.1"))
        self.assertFalse(host_header_allowed("laptop.local:8765", 8765, "127.0.0.1"))
        self.assertFalse(host_header_allowed("evil.example.com:8765", 8765, "127.0.0.1"))

    def test_lan_wildcard_accepts_private_and_local_rejects_public(self):
        for host in ("192.168.1.10:8765", "10.0.0.5:8765", "172.16.3.4:8765",
                     "169.254.1.2:8765", "laptop.local:8765", "127.0.0.1:8765"):
            self.assertTrue(host_header_allowed(host, 8765, "0.0.0.0"), host)
        for host in ("evil.example.com:8765", "example.com:8765", "8.8.8.8:8765",
                     "192.168.1.10:9999", "192.168.1.10", "", "192.168.1.10:8765@evil.example.com"):
            self.assertFalse(host_header_allowed(host, 8765, "0.0.0.0"), host)

    def test_specific_bind_accepts_only_that_address_and_local_names(self):
        self.assertTrue(host_header_allowed("192.168.1.10:8765", 8765, "192.168.1.10"))
        self.assertTrue(host_header_allowed("laptop.local:8765", 8765, "192.168.1.10"))
        self.assertFalse(host_header_allowed("192.168.1.11:8765", 8765, "192.168.1.10"))
        self.assertFalse(host_header_allowed("evil.example.com:8765", 8765, "192.168.1.10"))

    def test_dashboard_urls_and_lan_ip_pick(self):
        local, lan = dashboard_urls("127.0.0.1", 8765)
        self.assertEqual(local, "http://127.0.0.1:8765/")
        self.assertIsNone(lan)
        local, lan = dashboard_urls("0.0.0.0", 8765, auth_token="a b", lan_ip="192.168.1.10")
        self.assertEqual(local, "http://127.0.0.1:8765/")
        self.assertEqual(lan, "http://192.168.1.10:8765/?token=a%20b")
        local, lan = dashboard_urls("192.168.1.20", 9000, lan_ip="10.0.0.1")
        self.assertEqual(lan, "http://192.168.1.20:9000/")
        self.assertEqual(_pick_lan_ip(["127.0.0.1", "8.8.8.8", "192.168.1.10"]), "192.168.1.10")
        self.assertIsNone(_pick_lan_ip(["127.0.0.1", "not-an-ip"]))


class LanServerTests(unittest.TestCase):
    def _serve(self, **kwargs):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        srv = create_server(output_dir=tmp.name, port=0, start_scheduler=False, **kwargs)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv

    def _get(self, srv, path, host, headers=None):
        port = srv.server_address[1]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", path, headers={"Host": host, **(headers or {})})
        resp = conn.getresponse()
        body = resp.read()
        hdrs = dict(resp.getheaders())
        conn.close()
        return resp.status, hdrs, body

    def test_lan_mode_auto_token_and_host_guard(self):
        srv = self._serve(host="127.0.0.1", lan=True)
        port = srv.server_address[1]
        self.assertEqual(srv.bind_host, "0.0.0.0")
        self.assertTrue(srv.lan_mode)
        self.assertTrue(srv.auth_token_generated)
        self.assertTrue(srv.auth_token)
        self.assertIn("token=", srv.lan_url or srv.public_url)

        # Private LAN Host reaches the app but still needs the token.
        status, _, _ = self._get(srv, "/api/meta", f"192.168.1.10:{port}")
        self.assertEqual(status, 401)
        status, _, _ = self._get(srv, "/api/meta", f"192.168.1.10:{port}",
                                 {"Authorization": "Bearer " + srv.auth_token})
        self.assertEqual(status, 200)
        # Public/rebinding Host is rejected even with a valid token.
        status, _, _ = self._get(srv, "/api/meta", f"evil.example.com:{port}",
                                 {"Authorization": "Bearer " + srv.auth_token})
        self.assertEqual(status, 421)
        # .local mDNS name works with the token.
        status, _, _ = self._get(srv, "/api/meta", f"laptop.local:{port}",
                                 {"Authorization": "Bearer " + srv.auth_token})
        self.assertEqual(status, 200)

    def test_token_link_exchanges_for_httponly_cookie(self):
        srv = self._serve(host="0.0.0.0", auth_token="test-token-123")
        port = srv.server_address[1]
        self.assertFalse(srv.auth_token_generated)
        status, hdrs, _ = self._get(srv, "/?token=test-token-123", f"192.168.1.10:{port}")
        self.assertEqual(status, 302)
        self.assertEqual(hdrs.get("Location"), "/")
        cookie = hdrs.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        status, _, _ = self._get(srv, "/api/meta", f"192.168.1.10:{port}",
                                 {"Cookie": cookie.split(";")[0]})
        self.assertEqual(status, 200)
        # Wrong token in the link does not set a cookie / authenticate the API.
        status, hdrs, _ = self._get(srv, "/?token=wrong", f"192.168.1.10:{port}")
        self.assertEqual(status, 200)  # static shell; API below stays locked
        self.assertNotIn("Set-Cookie", hdrs)
        status, _, _ = self._get(srv, "/api/meta", f"192.168.1.10:{port}",
                                 {"Cookie": "ws_ui_token=wrong"})
        self.assertEqual(status, 401)

    def test_localhost_only_still_rejects_lan_host_and_needs_no_token(self):
        srv = self._serve(host="127.0.0.1")
        port = srv.server_address[1]
        self.assertFalse(srv.lan_mode)
        self.assertFalse(srv.auth_token)
        status, _, _ = self._get(srv, "/api/meta", f"127.0.0.1:{port}")
        self.assertEqual(status, 200)
        status, _, _ = self._get(srv, "/api/meta", f"192.168.1.10:{port}")
        self.assertEqual(status, 421)


if __name__ == "__main__":
    unittest.main()

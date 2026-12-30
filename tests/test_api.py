"""Unit & HTTP integration tests for ServerPulse companion API."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

# Create an isolated temporary config before importing server.py
TMP_DIR = tempfile.TemporaryDirectory()
TEST_TOKEN = "test-bearer-token-1234567890"
TEST_CONFIG = Path(TMP_DIR.name) / "config.json"
TEST_CONFIG.write_text(
    json.dumps(
        {
            "bind": "127.0.0.1",
            "port": 0,
            "server_name": "TestNode",
            "token": TEST_TOKEN,
            "drives": [{"label": "DataHDD", "device": "/dev/nonexistent_test_hdd"}],
            "filesystems": ["/"],
            "backup": {"enabled": False},
            "remote_nas": {"enabled": False},
            "docker": {"enabled": False},
            "services": [
                {"name": "Docs", "url": "https://example.com", "category": "Ref"},
                {"name": "BadScheme", "url": "javascript:alert(1)", "category": "Bad"},
            ],
            "log_units": ["nas-control-api", "hd-idle"],
            "allow_power_actions": False,
        }
    ),
    encoding="utf-8",
)
os.environ["CONTROL_API_CONFIG"] = str(TEST_CONFIG)

API_DIR = str(Path(__file__).resolve().parent.parent)
if API_DIR not in sys.path:
    sys.path.insert(0, API_DIR)

import server  # noqa: E402


class ServerPulseApiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _request(
        self, path: str, method: str = "GET", token: str | None = TEST_TOKEN
    ) -> tuple[int, dict]:
        headers = {"Accept": "application/json"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        req = Request(f"http://127.0.0.1:{self.port}{path}", method=method, headers=headers)
        try:
            with urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_health_no_auth_required(self) -> None:
        code, body = self._request("/health", token=None)
        self.assertEqual(code, 200)
        self.assertTrue(body["ok"])

    def test_missing_token_returns_401(self) -> None:
        code, _ = self._request("/api/status", token=None)
        self.assertEqual(code, 401)

    def test_wrong_token_returns_403(self) -> None:
        code, _ = self._request("/api/status", token="wrong-token")
        self.assertEqual(code, 403)

    def test_status_and_capabilities(self) -> None:
        code, body = self._request("/api/status")
        self.assertEqual(code, 200)
        self.assertEqual(body["server_name"], "TestNode")
        caps = body["capabilities"]
        self.assertFalse(caps["docker"])
        self.assertFalse(caps["power"])
        self.assertTrue(caps["links"])
        self.assertTrue(caps["system_logs"])
        self.assertIn("hd-idle", caps["log_units"])

    def test_history_endpoint(self) -> None:
        self._request("/api/status")
        code, body = self._request("/api/history")
        self.assertEqual(code, 200)
        self.assertIn("samples", body)
        self.assertGreaterEqual(len(body["samples"]), 1)

    def test_links_filters_unsafe_schemes(self) -> None:
        code, body = self._request("/api/links")
        self.assertEqual(code, 200)
        urls = [item["url"] for item in body["links"]]
        self.assertEqual(urls, ["https://example.com"])

    def test_system_logs_rejects_non_allowlisted_unit(self) -> None:
        code, body = self._request("/api/system/logs?unit=sshd")
        self.assertEqual(code, 403)
        self.assertIn("allowed_units", body)

    def test_power_action_disabled_by_default(self) -> None:
        code, _ = self._request("/api/nas/power?action=reboot", method="POST")
        self.assertEqual(code, 403)

    def test_caching_avoids_repeated_builds(self) -> None:
        calls = 0

        def fake_build() -> dict:
            nonlocal calls
            calls += 1
            return {"n": calls}

        server.invalidate("cache_test")
        v1 = server.cached("cache_test", 10.0, fake_build)
        v2 = server.cached("cache_test", 10.0, fake_build)
        self.assertEqual(v1, {"n": 1})
        self.assertEqual(v2, {"n": 1})
        self.assertEqual(calls, 1)

    def test_standby_safe_drive_state_uses_only_hdparm_C(self) -> None:
        with mock.patch.object(os.path, "exists", return_value=True), mock.patch.object(
            server, "run_cmd", return_value=(0, " drive state is:  standby\n", "")
        ) as m:
            state = server.get_drive_state("/dev/sdx")
        self.assertEqual(state, "standby")
        m.assert_called_once_with(["hdparm", "-C", "/dev/sdx"], timeout=4)

    def test_pairing_uri_contains_expected_fields(self) -> None:
        uri = server.build_pairing_uri(
            primary="http://100.64.0.10:8787", fallback="http://192.168.1.10:8787"
        )
        self.assertTrue(uri.startswith("serverpulse://add?"))
        self.assertIn("name=TestNode", uri)
        self.assertIn(f"token={TEST_TOKEN}", uri)
        self.assertIn("primary=", uri)
        self.assertIn("fallback=", uri)

    def test_apps_endpoint_returns_list(self) -> None:
        code, body = self._request("/api/apps")
        self.assertEqual(code, 200)
        self.assertTrue(body["enabled"])
        self.assertFalse(body["allow_uninstall"])
        self.assertIsInstance(body["apps"], list)

    def test_apps_refuses_stop_on_critical_service(self) -> None:
        code, body = self._request("/api/apps/service/sshd.service/stop", method="POST")
        self.assertEqual(code, 403)
        self.assertIn("protected", body["error"].lower())

        code2, _ = self._request("/api/apps/service/nas-control-api.service/stop", method="POST")
        self.assertEqual(code2, 403)

    def test_apps_rejects_invalid_name_and_type(self) -> None:
        code, _ = self._request("/api/apps/service/foo;rm%20-rf/stop", method="POST")
        self.assertEqual(code, 400)

        code2, _ = self._request("/api/apps/bogus/myapp/start", method="POST")
        self.assertEqual(code2, 400)

    def test_apps_uninstall_disabled_by_default(self) -> None:
        code, body = self._request("/api/apps/apt/htop/uninstall", method="POST")
        self.assertEqual(code, 403)
        self.assertIn("disabled", body["error"].lower())

    def test_apps_start_stop_uses_list_args_without_shell(self) -> None:
        with mock.patch.object(server, "run_cmd", return_value=(0, "", "")) as m:
            code, body = self._request("/api/apps/service/nginx.service/restart", method="POST")
        self.assertEqual(code, 200)
        self.assertTrue(body["ok"])
        m.assert_called_once_with(["systemctl", "restart", "nginx.service"], timeout=20)

    def test_apps_apt_cannot_start_or_stop(self) -> None:
        code, _ = self._request("/api/apps/apt/htop/start", method="POST")
        self.assertEqual(code, 400)

    def test_apps_uninstall_when_enabled_blocks_critical_and_allows_normal(self) -> None:
        with mock.patch.dict(server.CFG, {"allow_app_uninstall": True}, clear=False):
            code_crit, _ = self._request("/api/apps/apt/openssh-server/uninstall", method="POST")
            self.assertEqual(code_crit, 403)

            with mock.patch.object(server, "run_cmd", return_value=(0, "", "")) as m:
                code_ok, body_ok = self._request("/api/apps/apt/htop/uninstall", method="POST")
            self.assertEqual(code_ok, 200)
            self.assertTrue(body_ok["ok"])
            m.assert_called_once_with(["apt-get", "remove", "-y", "htop"], timeout=90)


if __name__ == "__main__":
    unittest.main()

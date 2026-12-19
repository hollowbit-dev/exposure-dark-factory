#!/usr/bin/env python3
"""Requirement-derived Stage 2 checks for versions, APIs, transfer and dashboard."""

from __future__ import annotations

import http.client
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import uuid


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("exposure_stage_2", ROOT / "server.py")
server = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(server)

FIXTURE = {
    "teams": [{"team_id": "t1", "token": "team-token"}, {"team_id": "t2", "token": "other-token"}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": list(range(7))},
        {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": list(range(7))},
        {"deployment_id": "d3", "team_id": "t2", "criticality": 3, "windows": list(range(7))},
    ],
    "feed_token": "feed-token",
    "scanner_token": "scanner-token",
    "ops_token": "ops-token",
}


def request(port, method, path, body=None, token=None, key=None, raw=None, timeout=5):
    headers = {}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if key is not None:
        headers["Idempotency-Key"] = key
    if raw is None and body is not None:
        raw = json.dumps(body, separators=(",", ":")).encode()
    if raw is not None:
        headers["Content-Type"] = "application/json"
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    connection.request(method, path, body=raw, headers=headers)
    response = connection.getresponse()
    data = response.read()
    status = response.status
    connection.close()
    return status, data


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_healthy(port, process):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            status, _ = request(port, "GET", "/health")
            if status == 200:
                return
        except OSError:
            pass
        if process.poll() is not None:
            raise RuntimeError(f"service exited with {process.returncode}")
        time.sleep(0.03)
    raise RuntimeError("service did not become healthy")


class VersionTest(unittest.TestCase):
    def compare(self, ecosystem, left, right):
        return server.compare_versions(ecosystem, left, right)

    def test_plain_and_wren_grammar_and_order(self):
        self.assertEqual(self.compare("plain", "1.10.0", "1.9.0"), 1)
        self.assertEqual(self.compare("wren", "1.0.0+one", "1.0.0+two"), 0)
        self.assertGreater(self.compare("wren", "1.0.0", "1.0.0-rc.2"), 0)
        self.assertLess(self.compare("wren", "1.0.0-rc.2", "1.0.0-rc.10"), 0)
        self.assertLess(self.compare("wren", "1.0.0-rc", "1.0.0-rc.0"), 0)
        self.assertGreater(self.compare("wren", "1.0.0-2", "1.0.0-alpha"), 0)
        self.assertLess(self.compare("wren", "1.0.0-A", "1.0.0-a"), 0)
        for invalid in ("1.0", "01.0.0", "1.0.0-01", "1.0.0-", "1.0.0+", "1.0.0-a..b", "1.0.0_a"):
            with self.subTest(invalid=invalid), self.assertRaises(server.ValidationError):
                server.valid_version(invalid, "wren" if "-" in invalid or "+" in invalid or "_" in invalid else "plain")
        with self.assertRaises(server.ValidationError):
            server.valid_version("1.0.0+" + "a" * 61, "wren")

    def test_heron_grammar_equivalence_and_suffix_order(self):
        self.assertEqual(self.compare("heron", "2.0", "0!2.0.0"), 0)
        ordered = ["2.0.dev0", "2.0a1", "2.0b1", "2.0rc1", "2.0", "2.0.post0"]
        for older, newer in zip(ordered, ordered[1:]):
            with self.subTest(older=older, newer=newer):
                self.assertLess(self.compare("heron", older, newer), 0)
        self.assertGreater(self.compare("heron", "1!0.3", "2.0"), 0)
        self.assertGreater(self.compare("heron", "2!0.1", "1!9.9"), 0)
        self.assertLess(self.compare("heron", "2.0.0.0.1", "2.0.0.1"), 0)
        for invalid in ("2.0.0.0.0.0", "2.0alpha1", "2.0a", "2.0a01", "2.0.post1.dev2", "!2.0"):
            with self.subTest(invalid=invalid), self.assertRaises(server.ValidationError):
                server.valid_version(invalid, "heron")

    def test_crane_grammar_equivalence_and_run_order(self):
        self.assertEqual(self.compare("crane", "1.0", "1.00"), 0)
        self.assertEqual(self.compare("crane", "1a", "1a0"), 0)
        self.assertEqual(self.compare("crane", "1.2", "1.2-0"), 0)
        self.assertLess(self.compare("crane", "1.2", "1.10"), 0)
        self.assertLess(self.compare("crane", "1~", "1"), 0)
        self.assertLess(self.compare("crane", "1", "1a"), 0)
        self.assertLess(self.compare("crane", "1a", "1."), 0)
        self.assertLess(self.compare("crane", "1.", "1+"), 0)
        self.assertLess(self.compare("crane", "1.2-3", "1.2-10"), 0)
        self.assertGreater(self.compare("crane", "2:0.9~rc1-1", "1:9.9-9"), 0)
        for invalid in ("a1", "1_2", "1-", "1.1234567890", "1-1234567890", ":1"):
            with self.subTest(invalid=invalid), self.assertRaises(server.ValidationError):
                server.valid_version(invalid, "crane")


class ServiceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="exposure-stage2-check-")
        cls.database = str(Path(cls.temp.name) / "state.db")
        cls.port = free_port()
        cls.process = None
        cls.start_service()

    @classmethod
    def start_service(cls):
        env = dict(os.environ, PORT=str(cls.port), EXPOSURE_DB=cls.database)
        cls.process = subprocess.Popen(
            [sys.executable, str(ROOT / "server.py")], env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        wait_healthy(cls.port, cls.process)

    @classmethod
    def stop_service(cls, abrupt=False):
        if cls.process is None:
            return
        cls.process.send_signal(signal.SIGKILL if abrupt else signal.SIGTERM)
        cls.process.wait(timeout=10)
        cls.process = None

    @classmethod
    def tearDownClass(cls):
        cls.stop_service()
        cls.temp.cleanup()

    def setUp(self):
        status, data = self.request("POST", "/_test/reset", FIXTURE)
        self.assertEqual((status, data), (204, b""))

    @classmethod
    def request(cls, method, path, body=None, token=None, key=None, raw=None, timeout=5):
        return request(cls.port, method, path, body, token, key, raw, timeout)

    @classmethod
    def post(cls, path, body, token, key=None):
        return cls.request("POST", path, body, token, key or uuid.uuid4().hex)

    @classmethod
    def get_json(cls, path, token="ops-token"):
        status, data = cls.request("GET", path, token=token)
        return status, json.loads(data)

    @staticmethod
    def code(data):
        return json.loads(data)["error"]["code"]

    def release(self, ecosystem, package, version, day=0, expected=201):
        status, data = self.post("/releases", {
            "ecosystem": ecosystem, "package": package, "version": version, "day": day,
        }, "feed-token")
        self.assertEqual(status, expected, data)
        return status, data

    def advisory(self, advisory_id, ecosystem, package, fixed, severity=80, day=0):
        status, data = self.post("/advisories", {
            "advisory_id": advisory_id, "ecosystem": ecosystem, "package": package,
            "ranges": [{"introduced": None, "fixed": fixed}], "severity": severity,
            "likelihood": 500, "day": day,
        }, "feed-token")
        self.assertEqual(status, 201, data)

    def scan(self, deployment_id, packages, day=0):
        status, data = self.post(f"/deployments/{deployment_id}/scans", {
            "day": day, "packages": packages,
        }, "scanner-token")
        self.assertEqual(status, 200, data)
        return json.loads(data)["deployment"]

    def plan(self, slots, day=0):
        status, data = self.post("/plans", {"day": day, "slots": slots}, "ops-token")
        self.assertEqual(status, 201, data)
        return json.loads(data)["plan"]

    def test_ecosystem_identity_sorting_and_exposure_filter(self):
        for ecosystem, version in (("plain", "1.0.0"), ("wren", "1.0.0"), ("heron", "1.0"), ("crane", "1.0")):
            status, data = self.release(ecosystem, "libz", version)
            self.assertEqual(json.loads(data)["release"]["ecosystem"], ecosystem)
            self.advisory("A-" + ecosystem, ecosystem, "libz", None)
        deployment = self.scan("d1", [
            {"ecosystem": "crane", "package": "libz", "version": "1.0"},
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "heron", "package": "libz", "version": "1.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        ])
        self.assertEqual(
            [(item["ecosystem"], item["package"]) for item in deployment["packages"]],
            [("crane", "libz"), ("heron", "libz"), ("plain", "libz"), ("wren", "libz")],
        )
        status, page = self.get_json("/exposures?ecosystem=heron")
        self.assertEqual(status, 200)
        self.assertEqual(len(page["exposures"]), 1)
        exposure = page["exposures"][0]
        self.assertEqual((exposure["ecosystem"], exposure["package"]), ("heron", "libz"))
        status, data = self.get_json("/exposures?ecosystem=other")
        self.assertEqual((status, self.code(json.dumps(data).encode())), (422, "validation_failed"))
        status, data = self.post("/releases", {
            "ecosystem": "other", "package": "libz", "version": "1.0.0", "day": 0,
        }, "feed-token")
        self.assertEqual((status, self.code(data)), (422, "validation_failed"))

    def test_equivalent_release_scan_and_exposure_closure(self):
        self.release("wren", "libz", "1.0.0+released")
        status, data = self.release("wren", "libz", "1.0.0+other", expected=409)
        self.assertEqual(self.code(data), "already_released")
        self.release("wren", "libz", "2.0.0+released")
        self.advisory("A1", "wren", "libz", "2.0.0")
        deployment = self.scan("d1", [{"ecosystem": "wren", "package": "libz", "version": "1.0.0+scan"}])
        self.assertEqual(deployment["packages"][0]["version"], "1.0.0+scan")
        self.assertEqual(self.get_json("/exposures?ecosystem=wren")[1]["exposures"][0]["version"], "1.0.0+scan")
        self.scan("d1", [{"ecosystem": "wren", "package": "libz", "version": "2.0.0+scan"}])
        self.assertEqual(self.get_json("/exposures")[1]["exposures"], [])

        self.release("heron", "libh", "2.0")
        self.release("crane", "libc", "1a")
        deployment = self.scan("d2", [
            {"ecosystem": "heron", "package": "libh", "version": "2.0.0"},
            {"ecosystem": "crane", "package": "libc", "version": "1a0"},
        ])
        self.assertEqual([item["version"] for item in deployment["packages"]], ["1a0", "2.0.0"])

    def test_yanks_equivalence_replay_and_plan_exclusion(self):
        self.release("heron", "libz", "2.0")
        self.release("heron", "libz", "2.1")
        self.advisory("A1", "heron", "libz", "2.0")
        # The vulnerable release may itself be yanked later and still scanned.
        self.release("heron", "libz", "1.0")
        self.scan("d1", [{"ecosystem": "heron", "package": "libz", "version": "1.0"}])
        yank = {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 0}
        status, data = self.post("/yanks", yank, "team-token")
        self.assertEqual((status, self.code(data)), (403, "forbidden"))
        first = self.post("/yanks", yank, "feed-token", "yank-key")
        self.assertEqual(first[0], 200)
        self.assertEqual(json.loads(first[1])["yank"]["version"], "2.0")
        status, data = self.post("/yanks", yank, "feed-token")
        self.assertEqual((status, self.code(data)), (409, "already_yanked"))
        self.assertEqual(self.post("/yanks", yank, "feed-token", "yank-key"), first)
        self.stop_service(abrupt=True)
        self.start_service()
        self.assertEqual(self.post("/yanks", yank, "feed-token", "yank-key"), first)
        plan = self.plan(1)
        self.assertEqual([item["version"] for item in plan["upgrades"]], ["2.1"])
        self.scan("d1", [{"ecosystem": "heron", "package": "libz", "version": "2.0.0"}], day=1)
        unknown = {"ecosystem": "heron", "package": "libz", "version": "9.9", "day": 1}
        status, data = self.post("/yanks", unknown, "feed-token")
        self.assertEqual((status, self.code(data)), (409, "unknown_release"))

    def test_freezes_permissions_intervals_replay_and_plan(self):
        self.release("plain", "libz", "1.0.0")
        self.release("plain", "libz", "2.0.0")
        self.advisory("A1", "plain", "libz", "2.0.0")
        for deployment in ("d1", "d2", "d3"):
            self.scan(deployment, [{"package": "libz", "version": "1.0.0"}])
        freeze = {"deployment_id": "d1", "from": 0, "until": 2, "day": 0}
        first = self.post("/freezes", freeze, "team-token", "freeze-key")
        self.assertEqual(first[0], 201)
        self.assertEqual(self.post("/freezes", freeze, "team-token", "freeze-key"), first)
        status, data = self.post("/freezes", {"deployment_id": "d3", "from": 0, "until": 0, "day": 0}, "team-token")
        self.assertEqual((status, self.code(data)), (404, "not_found"))
        status, data = self.post("/freezes", {"deployment_id": "d2", "from": 0, "until": 1, "day": 1}, "ops-token")
        self.assertEqual((status, self.code(data)), (422, "validation_failed"))
        plan = self.plan(3)
        self.assertEqual({item["deployment_id"] for item in plan["upgrades"]}, {"d2", "d3"})
        status, data = self.post("/freezes", {"deployment_id": "missing", "from": 1, "until": 1, "day": 1}, "ops-token")
        self.assertEqual((status, self.code(data)), (404, "not_found"))

    def test_grouped_slots_and_plain_slots(self):
        for ecosystem, old, new in (("heron", "1.0", "2.0"), ("plain", "1.0.0", "2.0.0")):
            with self.subTest(ecosystem=ecosystem):
                self.assertEqual(self.request("POST", "/_test/reset", FIXTURE)[0], 204)
                self.release(ecosystem, "libz", old)
                self.release(ecosystem, "libz", new)
                self.advisory("A1", ecosystem, "libz", new)
                for deployment in ("d1", "d2", "d3"):
                    self.scan(deployment, [{"ecosystem": ecosystem, "package": "libz", "version": old}])
                plan = self.plan(1)
                expected = 1 if ecosystem == "plain" else 3
                self.assertEqual(len(plan["upgrades"]), expected)
                self.assertTrue(all(item["ecosystem"] == ecosystem for item in plan["upgrades"]))

    def test_full_plan_prefers_an_existing_group_and_passes_over_new_groups(self):
        self.release("heron", "libp", "1.0")
        self.release("heron", "libp", "2.0")
        self.release("heron", "libp", "2.1")
        self.release("heron", "libq", "1.0")
        self.release("heron", "libq", "2.0")
        # A1 needs 2.1, A2 can close at 2.0. Highest-weight d1/A1 consumes
        # the only new group; d2/A2 then fits by sharing that same 2.1 group.
        for advisory_id, package, fixed in (("A1", "libp", "2.1"), ("A2", "libp", "2.0"), ("A3", "libq", "2.0")):
            self.advisory(advisory_id, "heron", package, fixed, severity=90 if advisory_id == "A1" else 80)
        self.scan("d1", [{"ecosystem": "heron", "package": "libp", "version": "1.0"}])
        self.scan("d2", [
            {"ecosystem": "heron", "package": "libp", "version": "1.0"},
            {"ecosystem": "heron", "package": "libq", "version": "1.0"},
        ])
        plan = self.plan(1)
        self.assertTrue(plan["upgrades"])
        self.assertEqual(plan["upgrades"][0]["version"], "2.1")
        self.assertTrue(all(item["version"] == "2.1" for item in plan["upgrades"] if item["package"] == "libp"))
        self.assertFalse(any(item["package"] == "libq" for item in plan["upgrades"]))

    def test_stage1_import_exact_replay_and_native_round_trip(self):
        stage1 = ROOT.parent / "stage-1" / "server.py"
        legacy_port = free_port()
        legacy_db = str(Path(self.temp.name) / "legacy.db")
        process = subprocess.Popen(
            [sys.executable, str(stage1)], env=dict(os.environ, PORT=str(legacy_port), EXPOSURE_DB=legacy_db),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            wait_healthy(legacy_port, process)
            self.assertEqual(request(legacy_port, "POST", "/_test/reset", FIXTURE)[0], 204)
            body = {"package": "legacy", "version": "1.0.0", "day": 4}
            original = request(legacy_port, "POST", "/releases", body, "feed-token", "legacy-key")
            self.assertEqual(original[0], 201)
            exported = request(legacy_port, "GET", "/_test/export")
            self.assertEqual(exported[0], 200)
        finally:
            process.send_signal(signal.SIGTERM)
            process.wait(timeout=10)
        self.assertEqual(self.request("POST", "/_test/import", raw=exported[1])[0], 204)
        replay = self.post("/releases", body, "feed-token", "legacy-key")
        self.assertEqual(replay, original)
        self.assertNotIn(b"ecosystem", replay[1])
        new_release = self.release("plain", "new", "1.0.0", day=4)
        self.assertEqual(json.loads(new_release[1])["release"]["ecosystem"], "plain")
        self.assertEqual(self.post("/yanks", {"package": "legacy", "version": "1.0.0", "day": 4}, "feed-token")[0], 200)
        self.assertEqual(self.post("/freezes", {"deployment_id": "d1", "from": 4, "until": 5, "day": 4}, "ops-token")[0], 201)
        native = self.request("GET", "/_test/export")
        self.assertEqual(native[0], 200)
        self.assertEqual(json.loads(native[1])["format"], "exposure-stage-2-export")
        self.assertEqual(self.request("POST", "/_test/import", raw=native[1])[0], 204)
        self.assertEqual(self.request("GET", "/_test/export"), native)

    def test_new_mutations_stale_time_precedes_state(self):
        self.release("plain", "libz", "1.0.0", day=10)
        for path, body, token in (
            ("/yanks", {"package": "libz", "version": "9.9.9", "day": 9}, "feed-token"),
            ("/freezes", {"deployment_id": "missing", "from": 9, "until": 9, "day": 9}, "ops-token"),
        ):
            status, data = self.post(path, body, token)
            self.assertEqual((status, self.code(data)), (409, "stale_time"))

    def test_dashboard_is_self_contained_and_has_required_controls(self):
        status, data = self.request("GET", "/dashboard")
        self.assertEqual(status, 200)
        html = data.decode()
        for test_id in (
            "dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error",
            "summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open",
            "summary-risk", "exposures-ecosystem", "exposures",
        ):
            self.assertIn(f'data-testid="{test_id}"', html)
        self.assertIn('id="fleet" aria-label="Fleet data" hidden', html)
        self.assertNotRegex(html, r"(?:src|href)=[\"']https?://")
        for value in ('value=""', 'value="plain"', 'value="wren"', 'value="heron"', 'value="crane"'):
            self.assertIn(value, html)
        self.assertNotIn("innerHTML", html)


if __name__ == "__main__":
    unittest.main(verbosity=2)

#!/usr/bin/env python3
"""Focused requirement-derived checks not covered by the general HTTP verifier."""

from __future__ import annotations

import concurrent.futures
import hashlib
import hmac
import http.client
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
FIXTURE = {
    "teams": [{"team_id": "t1", "token": "team-token"}],
    "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}],
    "feed_token": "feed-token",
    "scanner_token": "scanner-token",
    "ops_token": "ops-token",
}


class ServiceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="exposure-check-")
        cls.database = str(Path(cls.temp.name) / "state.db")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            cls.port = sock.getsockname()[1]
        cls.process = None
        cls.start_service()

    @classmethod
    def start_service(cls):
        env = dict(os.environ, PORT=str(cls.port), EXPOSURE_DB=cls.database)
        cls.process = subprocess.Popen(
            [sys.executable, str(ROOT / "server.py")], env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                status, _ = cls.request("GET", "/health")
                if status == 200:
                    return
            except OSError:
                pass
            time.sleep(0.03)
        raise RuntimeError("service did not become healthy")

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
        status, _ = self.request("POST", "/_test/reset", FIXTURE)
        self.assertEqual(status, 204)

    @classmethod
    def request(cls, method, path, body=None, token=None, key=None, raw=None, timeout=5):
        headers = {}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        if key is not None:
            headers["Idempotency-Key"] = key
        if raw is None and body is not None:
            raw = json.dumps(body, separators=(",", ":")).encode()
        if raw is not None:
            headers["Content-Type"] = "application/json"
        connection = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=timeout)
        connection.request(method, path, body=raw, headers=headers)
        response = connection.getresponse()
        data = response.read()
        status = response.status
        connection.close()
        return status, data

    @classmethod
    def post(cls, path, body, token, key=None):
        return cls.request("POST", path, body, token, key or uuid.uuid4().hex)

    @classmethod
    def get_json(cls, path, token):
        status, data = cls.request("GET", path, token=token)
        return status, json.loads(data)

    @classmethod
    def error_code(cls, data):
        return json.loads(data)["error"]["code"]

    def test_auth_path_body_precedence(self):
        status, data = self.request("POST", "/releases", raw=b"{not json")
        self.assertEqual((status, self.error_code(data)), (401, "unauthenticated"))
        status, data = self.post("/deployments/missing/scans", {"day": 0, "packages": []}, "team-token")
        self.assertEqual((status, self.error_code(data)), (403, "forbidden"))
        status, data = self.request(
            "POST", "/deployments/missing/scans", raw=b"{not json", token="scanner-token", key="k"
        )
        self.assertEqual((status, self.error_code(data)), (404, "not_found"))
        status, data = self.request(
            "POST", "/deployments/d1/scans", raw=b"{not json", token="scanner-token", key="k"
        )
        self.assertEqual((status, self.error_code(data)), (422, "validation_failed"))

    def test_stale_time_precedes_state_on_every_mutation(self):
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.0.0", "day": 10}, "feed-token")[0], 201)
        self.assertEqual(self.post("/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": None, "fixed": None}],
            "severity": 80, "likelihood": 500, "day": 10,
        }, "feed-token")[0], 201)
        requests = [
            ("/releases", {"package": "libz", "version": "1.0.0", "day": 9}, "feed-token"),
            ("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [], "severity": 80,
                             "likelihood": 500, "day": 9}, "feed-token"),
            ("/advisories/A1/exploited", {"day": 9}, "feed-token"),
            ("/deployments/d1/scans", {"day": 9, "packages": [{"package": "libz", "version": "9.9.9"}]}, "scanner-token"),
            ("/deployments/d1/changes", {"day": 9, "criticality": 5}, "ops-token"),
            ("/tokens", {"team_id": "t1", "token": "new-token", "day": 9}, "ops-token"),
            ("/plans", {"day": 9, "slots": 1}, "ops-token"),
        ]
        # The advisory's deliberately invalid ranges are body validation, which
        # precedes stale_time, so use a valid duplicate for this one case.
        requests[1][1]["ranges"] = [{"introduced": None, "fixed": None}]
        for path, body, token in requests:
            with self.subTest(path=path):
                status, data = self.post(path, body, token)
                self.assertEqual(status, 409)
                self.assertEqual(self.error_code(data), "stale_time")

    def test_refusal_replay_survives_state_change_and_stale_time(self):
        scan = {"day": 11, "packages": [{"package": "libz", "version": "1.0.0"}]}
        first = self.post("/deployments/d1/scans", scan, "scanner-token", "refusal")
        self.assertEqual(first[0], 409)
        self.assertEqual(self.error_code(first[1]), "unknown_release")
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.0.0", "day": 12}, "feed-token")[0], 201)
        replay = self.post("/deployments/d1/scans", scan, "scanner-token", "refusal")
        self.assertEqual(replay, first)
        changed = dict(scan, packages=[])
        status, data = self.post("/deployments/d1/scans", changed, "scanner-token", "refusal")
        self.assertEqual((status, self.error_code(data)), (409, "idempotency_key_reuse"))
        self.assertEqual(self.get_json("/summary", "ops-token")[1]["day"], 12)

    def test_abrupt_restart_preserves_response_and_export(self):
        body = {"package": "libz", "version": "1.0.0", "day": 4}
        first = self.post("/releases", body, "feed-token", "durable-release")
        self.assertEqual(first[0], 201)
        self.stop_service(abrupt=True)
        self.start_service()
        self.assertEqual(self.post("/releases", body, "feed-token", "durable-release"), first)
        status, exported = self.request("GET", "/_test/export")
        self.assertEqual(status, 200)
        self.assertEqual(self.request("POST", "/_test/import", raw=exported)[0], 204)
        self.assertEqual(self.request("GET", "/_test/export"), (status, exported))

    def test_recomputed_integrity_does_not_make_invalid_state_acceptable(self):
        status, exported = self.request("GET", "/_test/export")
        self.assertEqual(status, 200)
        document = json.loads(exported)
        document["state"]["deployments"][0]["criticality"] = 99
        canonical = json.dumps(document["state"], sort_keys=True, separators=(",", ":")).encode()
        document["sha256"] = hmac.new(b"exposure-stage-1-export-integrity-v1", canonical, hashlib.sha256).hexdigest()
        status, data = self.request("POST", "/_test/import", body=document)
        self.assertEqual((status, self.error_code(data)), (422, "validation_failed"))
        self.assertEqual(self.request("GET", "/_test/export")[1], exported)

    def test_concurrent_distinct_commits_are_all_durable(self):
        def release(index):
            return self.post("/releases", {"package": "libz", "version": f"1.0.{index}", "day": 2},
                             "feed-token", f"release-{index}")
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            results = list(pool.map(release, range(50)))
        self.assertTrue(all(status == 201 for status, _ in results))
        self.stop_service(abrupt=True)
        self.start_service()
        for index in range(50):
            status, _ = self.post("/releases", {"package": "libz", "version": f"1.0.{index}", "day": 2},
                                  "feed-token", f"release-{index}")
            self.assertEqual(status, 201)

    def test_concurrent_health_requests_meet_deadline(self):
        def health(_index):
            return self.request("GET", "/health", timeout=1)

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            results = list(pool.map(health, range(50)))
        self.assertTrue(all(status == 200 for status, _ in results))

    def test_concurrent_same_key_requests_meet_deadline(self):
        body = {"package": "race", "version": "1.0.0", "day": 0}

        def release(_index):
            return self.request(
                "POST", "/releases", body=body, token="feed-token", key="same-key", timeout=1
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
            results = list(pool.map(release, range(20)))
        self.assertTrue(all(status == 201 for status, _ in results))
        self.assertEqual(len({data for _, data in results}), 1)
        status, data = self.post("/releases", body, "feed-token")
        self.assertEqual((status, self.error_code(data)), (409, "already_released"))


if __name__ == "__main__":
    unittest.main(verbosity=2)

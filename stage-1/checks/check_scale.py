#!/usr/bin/env python3
"""Maximum-volume smoke check for Stage 1 resource and latency requirements."""

from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]


def main():
    temp = tempfile.TemporaryDirectory(prefix="exposure-scale-")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = dict(os.environ, PORT=str(port), EXPOSURE_DB=str(Path(temp.name) / "state.db"))
    process = subprocess.Popen([sys.executable, str(ROOT / "server.py")], env=env)
    connection = None

    def request(method, path, body=None, token=None, keyed=False, raw_body=None):
        headers = {}
        if token:
            headers["Authorization"] = "Bearer " + token
        if keyed:
            headers["Idempotency-Key"] = uuid.uuid4().hex
        raw = raw_body if raw_body is not None else (
            json.dumps(body, separators=(",", ":")).encode() if body is not None else None
        )
        started = time.monotonic()
        connection.request(method, path, raw, headers)
        response = connection.getresponse()
        data = response.read()
        elapsed = time.monotonic() - started
        if response.status not in (200, 201, 204):
            raise RuntimeError(f"{method} {path}: {response.status} {data[:500]!r}")
        return data, elapsed

    try:
        deadline = time.monotonic() + 10
        while True:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
            try:
                request("GET", "/health")
                break
            except OSError:
                connection.close()
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.03)
        teams = [{"team_id": f"t{i:02d}", "token": f"team-{i}"} for i in range(20)]
        deployments = [
            {"deployment_id": f"d{i:03d}", "team_id": f"t{i % 20:02d}", "criticality": 5, "windows": [0]}
            for i in range(300)
        ]
        request("POST", "/_test/reset", {
            "teams": teams, "deployments": deployments,
            "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops",
        })
        started = time.monotonic()
        for package_index in range(100):
            for release_index in range(30):
                request("POST", "/releases", {
                    "package": f"p{package_index:03d}", "version": f"1.0.{release_index}", "day": 0,
                }, "feed", True)
        print(f"3000 releases: {time.monotonic() - started:.3f}s total")
        # Concentrating all advisories on one installed package produces the
        # largest possible open-exposure set under the documented volume caps.
        for advisory_index in range(600):
            request("POST", "/advisories", {
                "advisory_id": f"A{advisory_index:03d}",
                "package": "p000",
                "ranges": [{"introduced": None, "fixed": "1.0.1"}],
                "severity": 80, "likelihood": 500, "day": 1,
            }, "feed", True)
        print("600 advisories accepted")
        packages = [{"package": f"p{i:03d}", "version": "1.0.0"} for i in range(30)]
        started = time.monotonic()
        for index in range(300):
            request("POST", f"/deployments/d{index:03d}/scans", {"day": 2, "packages": packages}, "scanner", True)
        print(f"300 scans (180,000 exposures): {time.monotonic() - started:.3f}s total")
        for method, path, body, token, keyed, limit in [
            ("POST", "/plans", {"day": 7, "slots": 1000}, "ops", True, 1.0),
            ("GET", "/summary", None, "ops", False, 1.0),
            ("GET", "/exposures?limit=500", None, "ops", False, 1.0),
            ("GET", "/_test/export", None, None, False, 1.0),
        ]:
            data, elapsed = request(method, path, body, token, keyed)
            print(f"{method} {path}: {elapsed:.3f}s, {len(data)} bytes (target {limit:.1f}s)")
        exported, _ = request("GET", "/_test/export")
        _, elapsed = request("POST", "/_test/import", raw_body=exported)
        print(f"POST /_test/import: {elapsed:.3f}s, {len(exported)} bytes (target 10.0s)")
    finally:
        connection.close()
        process.terminate()
        process.wait(timeout=10)
        temp.cleanup()


if __name__ == "__main__":
    main()

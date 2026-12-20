#!/usr/bin/env python3
"""Independent Stage 2 contract checker for the Exposure HTTP service.

Every assertion in this file is derived from the authoritative Stage 2 and
continuing Stage 1 specifications:

  /Users/elviszygmanta/Desktop/DarkFactory/starfield-buildathon-2026/challenges/exposure/spec/stage-2.md
  /Users/elviszygmanta/Desktop/DarkFactory/starfield-buildathon-2026/challenges/exposure/spec/stage-1.md

It does not import, read or depend on product code. The Stage 1 regression
scenarios remain in this file, updated only where Stage 2 explicitly adds an
``ecosystem`` field to records that name a package.

Usage:
  python3 stage-2/tests/verify_contract.py --base-url http://127.0.0.1:8080
  python3 stage-2/tests/verify_contract.py --base-url http://127.0.0.1:8080 --only ECO,VER
  python3 stage-2/tests/verify_contract.py \
    --export-out /tmp/s2-export.json \
    --restart-cmd 'docker restart my-container'

Exit status is 0 when every executed check passes, 1 otherwise. Uncovered
checks are always printed so a reader can see what the checker did not prove.
"""

from __future__ import annotations

import argparse
import copy
import http.client
import json
import os
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid


def fixture():
    """Isolated reset document. Ids/tokens are unique and match the id grammar.

    depB's windows include residue 0 so a day exists on which both depA and
    depB are eligible for a plan (spec sections 3 and 10).
    """
    return {
        "teams": [
            {"team_id": "teamA", "token": "tok-teamA"},
            {"team_id": "teamB", "token": "tok-teamB"},
        ],
        "deployments": [
            {"deployment_id": "depA", "team_id": "teamA", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "depB", "team_id": "teamA", "criticality": 5, "windows": [0, 4]},
            {"deployment_id": "depC", "team_id": "teamB", "criticality": 1, "windows": [2, 5]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }


TOK_OPS = "tok-ops"
TOK_FEED = "tok-feed"
TOK_SCAN = "tok-scanner"
TOK_A = "tok-teamA"
TOK_B = "tok-teamB"


class Response:
    def __init__(self, status, data, headers, elapsed, spec):
        self.status = status
        self.data = data
        self.headers = headers
        self.elapsed = elapsed
        self.spec = spec

    @property
    def text(self):
        return self.data.decode("utf-8", "replace")

    def json(self):
        try:
            return json.loads(self.data)
        except Exception:
            return None


class Client:
    """Small HTTP client. BASE_URL is configurable and no product code is used."""

    def __init__(self, base_url, timeout=1.0, long_timeout=10.0):
        u = urllib.parse.urlsplit(base_url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("BASE_URL must be an http(s) URL with a host")
        self.base_url = base_url
        self.host = u.hostname
        self.port = u.port or (443 if u.scheme == "https" else 80)
        self.https = u.scheme == "https"
        self.timeout = timeout
        self.long_timeout = long_timeout

    def request(self, method, path, token=None, body=None, idem=None, raw=None,
                long=False, extra_headers=None):
        conn_cls = http.client.HTTPSConnection if self.https else http.client.HTTPConnection
        conn = conn_cls(self.host, self.port, timeout=self.long_timeout if long else self.timeout)
        headers = dict(extra_headers or {})
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        if idem is not None:
            headers["Idempotency-Key"] = str(idem)
        payload = None
        if raw is not None:
            payload = raw if isinstance(raw, bytes) else raw.encode("utf-8")
        elif body is not None:
            payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers.setdefault("Content-Type", "application/json")
        elif method in ("POST", "PUT", "PATCH"):
            payload = b""
        started = time.monotonic()
        try:
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            status = resp.status
            hdrs = dict(resp.getheaders())
        finally:
            conn.close()
        return Response(status, data, hdrs, time.monotonic() - started,
                        "%s %s" % (method, path))

    def many(self, specs):
        """Run requests concurrently; return responses in the same order."""
        out = [None] * len(specs)

        def work(i, spec):
            try:
                out[i] = self.request(**spec)
            except Exception as exc:  # surfaced by the caller's assertion
                out[i] = exc

        threads = [threading.Thread(target=work, args=(i, s)) for i, s in enumerate(specs)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return out


def fresh_key():
    return "k-" + uuid.uuid4().hex


def tamper(obj):
    """Deep-copy a JSON document and change one scalar leaf value (AMB-2)."""
    doc = copy.deepcopy(obj)

    def walk(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(v, int) and not isinstance(v, bool):
                    node[k] = v + 1
                    return True
            for v in node.values():
                if isinstance(v, (dict, list)) and walk(v):
                    return True
            for k, v in node.items():
                if isinstance(v, bool):
                    node[k] = not v
                    return True
                if isinstance(v, str):
                    node[k] = v + "-verifier-tamper"
                    return True
            return False
        if isinstance(node, list):
            for i, v in enumerate(node):
                if isinstance(v, int) and not isinstance(v, bool):
                    node[i] = v + 1
                    return True
            for v in node:
                if isinstance(v, (dict, list)) and walk(v):
                    return True
            for i, v in enumerate(node):
                if isinstance(v, bool):
                    node[i] = not v
                    return True
                if isinstance(v, str):
                    node[i] = v + "-verifier-tamper"
                    return True
            return False
        return False

    if not walk(doc):
        raise AssertionError("export document has no scalar leaf to tamper")
    return doc


class Checker:
    def __init__(self, client, only=None):
        self.client = client
        self.results = []
        self.uncovered = []
        self.only = only or []

    def want(self, cid):
        return not self.only or any(cid.startswith(p) for p in self.only)

    def get(self, path, token=None, **kw):
        return self.client.request("GET", path, token=token, **kw)

    def post(self, path, token=None, body=None, idem=None, **kw):
        return self.client.request("POST", path, token=token, body=body, idem=idem, **kw)

    def reset(self, body=None):
        return self.post("/_test/reset", token=None, body=body if body is not None else fixture(),
                         long=True)

    def check(self, cid, desc, spec, fn):
        if not self.want(cid):
            return
        try:
            fn()
        except AssertionError as exc:
            self.results.append((cid, desc, spec, False, str(exc)))
        except Exception as exc:
            self.results.append((cid, desc, spec, False, "ERROR %s: %s" % (type(exc).__name__, exc)))
        else:
            self.results.append((cid, desc, spec, True, ""))

    def note(self, cid, desc, spec, reason):
        self.uncovered.append((cid, desc, spec, reason))

    # ---- assertions -------------------------------------------------------
    def expect(self, cond, msg):
        if not cond:
            raise AssertionError(msg)

    def status(self, resp, code, label):
        self.expect(resp.status == code,
                    "%s: expected status %s, got %s (body=%r)" %
                    (label, code, resp.status, resp.text[:300]))

    def error(self, resp, code, label):
        self.status(resp, 422 if code == "validation_failed" else self._code_status(code), label)
        j = resp.json()
        self.expect(isinstance(j, dict) and "error" in j,
                    "%s: expected error envelope, got %r" % (label, resp.text[:300]))
        err = j["error"]
        self.expect(isinstance(err, dict), "%s: error is not an object" % label)
        self.expect(err.get("code") == code,
                    "%s: expected code %r, got %r" % (label, code, err.get("code")))
        self.expect(isinstance(err.get("message"), str) and err.get("message") != "",
                    "%s: message must be a non-empty string" % label)

    @staticmethod
    def _code_status(code):
        return {
            "unauthenticated": 401, "forbidden": 403, "not_found": 404,
            "stale_time": 409, "token_taken": 409, "already_released": 409,
            "already_exists": 409, "already_exploited": 409,
            "already_planned": 409, "idempotency_key_reuse": 409,
            "unknown_release": 409, "already_yanked": 409,
            "validation_failed": 422,
        }.get(code, 0)

    def exact(self, resp, expected, label, code=200):
        self.status(resp, code, label)
        self.equal(resp.json(), expected, label)

    def equal(self, got, expected, label):
        self.expect(got == expected,
                    "%s: expected %s, got %s" %
                    (label, json.dumps(expected, sort_keys=True), json.dumps(got, sort_keys=True)))

    def created(self, resp, wrapper, expected, label, code=201):
        self.status(resp, code, label)
        self.equal(resp.json(), {wrapper: expected}, label)

    def ok(self, resp, wrapper, expected, label):
        self.created(resp, wrapper, expected, label, code=200)

    def advance_day(self, c, day, pkg="steputil"):
        r = self.post("/releases", TOK_FEED,
                      {"package": pkg, "version": "0.0.%d" % day, "day": day},
                      idem=fresh_key())
        self.status(r, 201, "advance day to %d" % day)
        return r


# --- Section 2/4: infrastructure, reset, health, timing, concurrency --------
def scenario_infra(c):
    def health_no_auth():
        r = c.get("/health")
        c.status(r, 200, "GET /health without token")

    def health_bad_auth():
        r = c.get("/health", "not-a-real-token")
        c.status(r, 200, "GET /health ignores Authorization")

    def reset_ok():
        r = c.reset()
        c.status(r, 204, "POST /_test/reset")
        c.expect(r.data == b"", "reset body must be empty, got %r" % r.data[:100])
        r = c.get("/deployments/depA", TOK_OPS)
        c.exact(r, {"deployment": {"deployment_id": "depA", "team_id": "teamA",
                                   "criticality": 3, "windows": [0, 3],
                                   "packages": [], "last_scan_day": None}},
                "state after reset", 200)

    def reset_invalid():
        bad = fixture()
        bad["deployments"][0]["criticality"] = 0
        r = c.reset(bad)
        c.error(r, "validation_failed", "reset with criticality 0")
        r = c.get("/deployments/depA", TOK_OPS)
        c.expect(r.json()["deployment"]["criticality"] == 3,
                 "invalid reset changed state: %r" % r.text[:200])

    def timing():
        r = c.get("/health")
        c.status(r, 200, "timing probe")
        c.expect(r.elapsed <= 1.0,
                 "per-request timeout is 1s (spec 2); /health took %.3fs" % r.elapsed)
        r = c.reset()
        c.status(r, 204, "timing reset")
        c.expect(r.elapsed <= 10.0,
                 "reset timeout is 10s (spec 2); took %.3fs" % r.elapsed)

    def concurrency():
        specs = [{"method": "GET", "path": "/health"} for _ in range(50)]
        out = c.client.many(specs)
        bad = [x for x in out if isinstance(x, Exception)]
        c.expect(not bad, "50 concurrent GET /health raised: %r" % bad[:3])
        statuses = [x.status for x in out]
        c.expect(all(s == 200 for s in statuses),
                 "50 concurrent GET /health statuses: %r" % statuses)

    c.check("INF01", "GET /health is public and returns 200", "4", health_no_auth)
    c.check("INF02", "health ignores an unknown token", "4,5", health_bad_auth)
    c.check("INF03", "valid reset returns 204 and installs the fixture", "4", reset_ok)
    c.check("INF04", "invalid reset is 422 and changes nothing", "4", reset_invalid)
    c.check("INF05", "requests meet 1s / 10s timeouts", "2", timing)
    c.check("INF06", "50 concurrent health requests all succeed", "2", concurrency)
    c.note("INF07", "start-to-first-healthy within 60s", "2",
           "Requires container start; coordinator owns harness runs. Not observable from BASE_URL alone.")
    c.note("INF08", "2 vCPU / 3 GiB limits", "2",
           "Resource caps are enforced by the runner, not observable over HTTP.")


# --- Section 5: authentication, permissions and check order -----------------
def scenario_auth(c):
    def missing_and_unknown():
        r = c.get("/deployments/depA")
        c.error(r, "unauthenticated", "no Authorization header")
        r = c.get("/deployments/depA", "bogus-token")
        c.error(r, "unauthenticated", "unknown token")

    def role_permissions():
        for tok, label in ((TOK_FEED, "feed"), (TOK_SCAN, "scanner"), (TOK_A, "teamA")):
            r = c.get("/summary", tok)
            c.error(r, "forbidden", "%s on /summary" % label)
        for tok in (TOK_FEED, TOK_SCAN):
            r = c.get("/deployments/depA", tok)
            c.error(r, "forbidden", "non-owner read deployment")
        r = c.post("/releases", TOK_OPS, {"package": "x", "version": "1.0.0", "day": 0},
                   idem=fresh_key())
        c.error(r, "forbidden", "ops may not publish releases")

    def team_scope():
        r = c.get("/deployments/depA", TOK_A)
        c.status(r, 200, "team reads own deployment")
        r = c.get("/deployments/depA", TOK_B)
        c.error(r, "not_found", "team reads another team's deployment")
        r = c.get("/deployments/depC", TOK_A)
        c.error(r, "not_found", "team reads another team's deployment (reverse)")
        r = c.get("/deployments/depC", TOK_B)
        c.status(r, 200, "team reads its own deployment")
        r = c.get("/deployments/depC", TOK_OPS)
        c.status(r, 200, "ops reads any deployment")

    def precedence():
        r = c.get("/deployments/no_such")
        c.error(r, "unauthenticated", "auth before path ids")
        r = c.get("/deployments/no_such", TOK_FEED)
        c.error(r, "forbidden", "permission before path ids")
        r = c.get("/deployments/no_such", TOK_OPS)
        c.error(r, "not_found", "unknown path id")
        r = c.post("/deployments/no_such/scans", TOK_SCAN, {}, idem=fresh_key())
        c.error(r, "not_found", "path ids before body")
        r = c.post("/releases", TOK_FEED, {}, idem=fresh_key())
        c.error(r, "validation_failed", "body validation")
        r = c.post("/releases", TOK_FEED, {}, idem=fresh_key())
        c.error(r, "validation_failed", "body before idempotency key reuse")

    def exposures_visibility():
        r = c.get("/exposures", TOK_A)
        c.status(r, 200, "team may list its exposures")
        j = r.json()
        c.expect(isinstance(j, dict) and "exposures" in j and "has_more" in j,
                 "exposures envelope wrong: %r" % r.text[:200])
        c.expect(j["exposures"] == [], "fresh service should have no exposures")
        r = c.get("/exposures", TOK_FEED)
        c.error(r, "forbidden", "feed may not list exposures")

    c.reset()
    c.check("AUTH01", "missing / unknown token is 401", "5", missing_and_unknown)
    c.check("AUTH02", "role permissions are enforced", "5", role_permissions)
    c.check("AUTH03", "a team sees only its own deployments as 404", "5", team_scope)
    c.check("AUTH04", "check order: token, permission, path, body", "4", precedence)
    c.check("AUTH05", "exposure visibility by caller", "5,9", exposures_visibility)


# --- Section 3/4/6/7: validation and feed endpoints -------------------------
def scenario_validation(c):
    def versions():
        good = ["0.0.0", "1.10.0", "999999999.999999999.999999999"]
        for v in good:
            r = c.post("/releases", TOK_FEED,
                       {"package": "verpkg", "version": v, "day": 0}, idem=fresh_key())
            c.created(r, "release", {"ecosystem": "plain", "package": "verpkg",
                                     "requires": [], "version": v, "day": 0},
                      "valid version %s" % v)
        bad = ["01.2.3", "1.2", "1.2.3.4", "1.2.x", "-1.2.3", "1000000000.0.0",
               "1.2.3 ", " 1.2.3", "1..3", "1.2.-3", "1.2.3+1", ""]
        for v in bad:
            r = c.post("/releases", TOK_FEED,
                       {"package": "verbad", "version": v, "day": 0}, idem=fresh_key())
            c.error(r, "validation_failed", "invalid version %r" % v)

    def package_names():
        for p in ["a", "lib-z9", "z" * 64]:
            r = c.post("/releases", TOK_FEED,
                       {"package": p, "version": "1.0.0", "day": 0}, idem=fresh_key())
            c.created(r, "release", {"ecosystem": "plain", "package": p,
                                     "requires": [], "version": "1.0.0", "day": 0},
                      "valid package %s" % p[:12])
        for p in ["", "A", "-a", "a_b", "a.b", "z" * 65]:
            r = c.post("/releases", TOK_FEED,
                       {"package": p, "version": "1.0.0", "day": 0}, idem=fresh_key())
            c.error(r, "validation_failed", "invalid package %r" % p[:12])

    def body_shapes():
        cases = [
            ({"package": "shape", "version": "1.0.0", "day": 0, "extra": 1}, "unknown field"),
            ({"package": "shape", "day": 0}, "missing version"),
            ({"package": 7, "version": "1.0.0", "day": 0}, "wrong type"),
            ({"package": "shape", "version": "1.0.0", "day": -1}, "negative day"),
            ({"package": "shape", "version": "1.0.0", "day": "0"}, "string day"),
        ]
        for body, label in cases:
            r = c.post("/releases", TOK_FEED, body, idem=fresh_key())
            c.error(r, "validation_failed", "release %s" % label)
        r = c.post("/releases", TOK_FEED, raw=b'{"package":', idem=fresh_key())
        c.error(r, "validation_failed", "malformed JSON")

    def advisory_ids_and_ranges():
        def advisory(aid, ranges):
            return {"advisory_id": aid, "package": "advisorypkg", "ranges": ranges,
                    "severity": 50, "likelihood": 500, "day": 0}

        for aid in ["A_1.b:c-d", "X1"]:
            r = c.post("/advisories", TOK_FEED, advisory(aid, [{"introduced": None, "fixed": None}]),
                       idem=fresh_key())
            c.status(r, 201, "valid advisory id %s" % aid)
        for aid in ["a/b", "a b", "", "x" * 65]:
            r = c.post("/advisories", TOK_FEED, advisory(aid, [{"introduced": None, "fixed": None}]),
                       idem=fresh_key())
            c.error(r, "validation_failed", "invalid advisory id %r" % aid[:12])

        inv = [
            ("r0", [], "no ranges"),
            ("r11", [{"introduced": None, "fixed": None}] * 11, "eleven ranges"),
            ("req", [{"introduced": "2.0.0", "fixed": "1.0.0"}], "introduced after fixed"),
            ("reeq", [{"introduced": "1.0.0", "fixed": "1.0.0"}], "introduced equals fixed"),
            ("rextra", [{"introduced": None, "fixed": None, "oops": 1}], "extra field in range"),
            ("rbadver", [{"introduced": "01.0.0", "fixed": None}], "invalid version in range"),
        ]
        for aid, ranges, label in inv:
            r = c.post("/advisories", TOK_FEED, advisory(aid, ranges), idem=fresh_key())
            c.error(r, "validation_failed", "advisory %s" % label)
        for aid, ranges, label in [
            ("rnull", [{"introduced": None, "fixed": None}], "both null"),
            ("rintro", [{"introduced": "1.0.0", "fixed": None}], "introduced only"),
            ("rfix", [{"introduced": None, "fixed": "2.0.0"}], "fixed only"),
        ]:
            r = c.post("/advisories", TOK_FEED, advisory(aid, ranges), idem=fresh_key())
            c.status(r, 201, "advisory range %s accepted" % label)

    def numeric_bounds():
        base = {"advisory_id": "bounds", "package": "p", "ranges": [{"introduced": None, "fixed": None}],
                "severity": 50, "likelihood": 500, "day": 0}
        for field, bad in [("severity", -1), ("severity", 101), ("severity", 1.5),
                           ("likelihood", -1), ("likelihood", 1001), ("likelihood", "5")]:
            body = dict(base)
            body[field] = bad
            body["advisory_id"] = "bounds-" + field + str(bad).replace(".", "_")
            r = c.post("/advisories", TOK_FEED, body, idem=fresh_key())
            c.error(r, "validation_failed", "advisory %s=%r" % (field, bad))

    c.reset()
    c.check("VAL01", "version grammar", "3", versions)
    c.check("VAL02", "package name grammar", "3", package_names)
    c.check("VAL03", "body shape and malformed JSON are 422", "4", body_shapes)
    c.check("VAL04", "advisory id and range rules", "3,7", advisory_ids_and_ranges)
    c.check("VAL05", "severity and likelihood bounds", "7", numeric_bounds)


def scenario_feed(c):
    def releases():
        r = c.post("/releases", TOK_FEED,
                   {"package": "libz", "version": "1.0.0", "day": 0}, idem=fresh_key())
        c.created(r, "release", {"ecosystem": "plain", "package": "libz",
                                "requires": [], "version": "1.0.0", "day": 0}, "first release")
        r = c.post("/releases", TOK_FEED,
                   {"package": "libz", "version": "1.0.0", "day": 0}, idem=fresh_key())
        c.error(r, "already_released", "duplicate release")

    def package_exists():
        r = c.post("/deployments/depA/scans", TOK_SCAN,
                   {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
                   idem=fresh_key())
        c.status(r, 200, "scan with released package")

    def advisories():
        adv = {"advisory_id": "A1", "package": "libz",
               "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
               "severity": 75, "likelihood": 120, "day": 3}
        expected = {"advisory_id": "A1", "ecosystem": "plain", "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    "severity": 75, "likelihood": 120,
                    "published_day": 3, "exploited_day": None,
                    "amended_day": None, "withdrawn_day": None}
        r = c.post("/advisories", TOK_FEED, adv, idem=fresh_key())
        c.created(r, "advisory", expected, "first advisory")
        r = c.post("/advisories", TOK_FEED, adv, idem=fresh_key())
        c.error(r, "already_exists", "duplicate advisory")
        r = c.post("/advisories", TOK_FEED,
                   {"advisory_id": "NO_REL", "package": "unreleasedpkg",
                    "ranges": [{"introduced": None, "fixed": None}],
                    "severity": 10, "likelihood": 0, "day": 3}, idem=fresh_key())
        c.status(r, 201, "advisory package need not have a release")
        r = c.get("/advisories/A1", TOK_OPS)
        c.ok(r, "advisory", expected, "ops reads advisory")
        r = c.get("/advisories/none", TOK_OPS)
        c.error(r, "not_found", "unknown advisory")

    def exploited():
        r = c.post("/advisories/A1/exploited", TOK_FEED, {"day": 9}, idem=fresh_key())
        c.status(r, 200, "flag exploited")
        c.expect(r.json()["advisory"]["exploited_day"] == 9,
                 "exploited_day wrong: %r" % r.text[:200])
        r = c.post("/advisories/A1/exploited", TOK_FEED, {"day": 9}, idem=fresh_key())
        c.error(r, "already_exploited", "repeated exploit")
        r = c.post("/advisories/none/exploited", TOK_FEED, {"day": 9}, idem=fresh_key())
        c.error(r, "not_found", "exploit unknown advisory")

    c.reset()
    c.check("FEED01", "release 201 / duplicate 409", "6", releases)
    c.check("FEED02", "a released package can be scanned", "6,8", package_exists)
    c.check("FEED03", "advisory 201 / duplicate 409 / read", "7", advisories)
    c.check("FEED04", "exploit 200 / repeated 409 / unknown 404", "7", exploited)


def scenario_deployments(c):
    def before_scan():
        r = c.get("/deployments/depA", TOK_A)
        c.exact(r, {"deployment": {"deployment_id": "depA", "team_id": "teamA",
                                   "criticality": 3, "windows": [0, 3],
                                   "packages": [], "last_scan_day": None}},
                "deployment before first scan", 200)

    def scan():
        r = c.post("/releases", TOK_FEED, {"package": "zed", "version": "2.0.0", "day": 0},
                   idem=fresh_key())
        c.status(r, 201, "publish zed")
        r = c.post("/deployments/depA/scans", TOK_SCAN,
                   {"day": 1, "packages": [{"package": "zed", "version": "2.0.0"},
                                           {"package": "libz", "version": "1.0.0"}]},
                   idem=fresh_key())
        c.status(r, 200, "scan depA")
        r = c.get("/deployments/depA", TOK_A)
        c.exact(r, {"deployment": {"deployment_id": "depA", "team_id": "teamA",
                                   "criticality": 3, "windows": [0, 3],
                                   "packages": [{"ecosystem": "plain", "package": "libz",
                                                 "version": "1.0.0"},
                                                {"ecosystem": "plain", "package": "zed",
                                                 "version": "2.0.0"}],
                                   "last_scan_day": 1}},
                "packages sorted by package name", 200)

    def scan_errors():
        r = c.post("/deployments/depA/scans", TOK_SCAN,
                   {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"},
                                           {"package": "libz", "version": "1.0.0"}]},
                   idem=fresh_key())
        c.error(r, "validation_failed", "duplicate package in scan")
        r = c.post("/deployments/depA/scans", TOK_SCAN,
                   {"day": 2, "packages": [{"package": "libz", "version": "9.9.9"}]},
                   idem=fresh_key())
        c.error(r, "unknown_release", "unreleased scan version")
        r = c.post("/deployments/no_such/scans", TOK_SCAN, {}, idem=fresh_key())
        c.error(r, "not_found", "scan unknown deployment")
        r = c.post("/deployments/depA/scans", TOK_A,
                   {"day": 2, "packages": []}, idem=fresh_key())
        c.error(r, "forbidden", "team may not scan")
        r = c.post("/deployments/depA/scans", TOK_SCAN,
                   {"day": 2, "packages": []}, idem=fresh_key())
        c.status(r, 200, "empty scan replaces everything")
        r = c.get("/deployments/depA", TOK_A)
        c.expect(r.json()["deployment"]["packages"] == [], "empty scan left packages")
        r = c.post("/deployments/depA/scans", TOK_SCAN,
                   {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]},
                   idem=fresh_key())
        c.status(r, 200, "restore scan")

    def changes():
        r = c.post("/deployments/depA/changes", TOK_OPS,
                   {"day": 4, "criticality": 5, "windows": [1, 4]}, idem=fresh_key())
        c.status(r, 200, "change deployment")
        j = r.json()["deployment"]
        c.expect(j["criticality"] == 5 and j["windows"] == [1, 4], "change not applied: %r" % j)
        c.expect(j["packages"] == [{"ecosystem": "plain", "package": "libz",
                                    "version": "1.0.0"}] and
                 j["last_scan_day"] == 3, "change altered scan state: %r" % j)
        bad = [
            ({}, "no fields"),
            ({"criticality": 0}, "criticality too low"),
            ({"criticality": 6}, "criticality too high"),
            ({"windows": []}, "empty windows"),
            ({"windows": [1, 1]}, "duplicate windows"),
            ({"windows": [7]}, "window out of range"),
            ({"criticality": 5, "extra": 1}, "unknown field"),
        ]
        for body, label in bad:
            body = dict(body)
            body["day"] = 5
            r = c.post("/deployments/depA/changes", TOK_OPS, body, idem=fresh_key())
            c.error(r, "validation_failed", "change %s" % label)
        r = c.get("/deployments/depA", TOK_OPS)
        c.expect(r.json()["deployment"]["criticality"] == 5, "invalid change mutated state")

    c.reset()
    r = c.post("/releases", TOK_FEED, {"package": "libz", "version": "1.0.0", "day": 0},
               idem=fresh_key())
    c.status(r, 201, "publish libz for deployment tests")
    c.check("DEP01", "deployment before first scan", "8", before_scan)
    c.check("DEP02", "scan replaces packages and sorts by name", "8", scan)
    c.check("DEP03", "scan validation errors", "4,8", scan_errors)
    c.check("DEP04", "change validation and application", "8", changes)


# --- Section 1/9: exposure lifecycle, ordering, pagination -----------------
def scenario_exposures(c):
    def advisory(aid, ranges, sev, day):
        r = c.post("/advisories", TOK_FEED,
                   {"advisory_id": aid, "package": "libz", "ranges": ranges,
                    "severity": sev, "likelihood": 500, "day": day}, idem=fresh_key())
        c.status(r, 201, "publish advisory " + aid)

    def scan(dep, day, version):
        r = c.post("/deployments/%s/scans" % dep, TOK_SCAN,
                   {"day": day, "packages": [{"package": "libz", "version": version}]},
                   idem=fresh_key())
        c.status(r, 200, "scan %s at day %d" % (dep, day))

    def listing(token="tok-ops", query=""):
        r = c.get("/exposures" + query, token)
        c.status(r, 200, "list exposures " + query)
        j = r.json()
        c.expect(isinstance(j, dict) and isinstance(j.get("exposures"), list) and
                 isinstance(j.get("has_more"), bool),
                 "bad exposures envelope: %r" % r.text[:200])
        return j

    def by_key(j):
        return [(e["deployment_id"], e["advisory_id"]) for e in j["exposures"]]

    c.reset()
    for v, day in [("1.0.0", 0), ("1.2.0", 1), ("0.9.0", 2), ("2.0.0", 3)]:
        r = c.post("/releases", TOK_FEED, {"package": "libz", "version": v, "day": day},
                   idem=fresh_key())
        c.status(r, 201, "release " + v)
    advisory("A1", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 75, 4)
    advisory("A2", [{"introduced": None, "fixed": "2.0.0"}], 95, 5)
    advisory("A3", [{"introduced": "1.0.0", "fixed": None}], 50, 6)

    def open_on_scan_and_fix_by():
        scan("depA", 7, "1.0.0")
        scan("depB", 7, "0.9.0")
        j = listing()
        c.equal(by_key(j), [("depA", "A1"), ("depA", "A2"), ("depA", "A3"),
                            ("depB", "A2")], "exposures open on scan, ordered")
        want = {("depA", "A1"): (7, 37), ("depA", "A2"): (7, 14),
                ("depA", "A3"): (7, 97), ("depB", "A2"): (7, 14)}
        for e in j["exposures"]:
            k = (e["deployment_id"], e["advisory_id"])
            c.expect((e["opened_day"], e["fix_by"]) == want[k],
                     "%s opened/fix_by: got %s/%s, want %s" %
                     (k, e["opened_day"], e["fix_by"], want[k]))
            c.expect(e["version"] == ("1.0.0" if k[0] == "depA" else "0.9.0"),
                     "%s version wrong: %r" % (k, e["version"]))
            c.expect(e["exploited"] is False and e["overdue"] is False,
                     "%s flags wrong: %r" % (k, e))
        c.expect(j["has_more"] is False, "has_more should be false for 4 exposures")

    def open_on_publication():
        advisory("A4", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 80, 8)
        j = listing()
        c.equal(by_key(j), [("depA", "A1"), ("depA", "A2"), ("depA", "A3"),
                            ("depA", "A4"), ("depB", "A2")], "new advisory opens exposure")
        a4 = [e for e in j["exposures"] if e["advisory_id"] == "A4"][0]
        c.expect((a4["opened_day"], a4["fix_by"]) == (8, 38),
                 "publication-opened exposure wrong: %r" % a4)

    def boundaries_and_reopen():
        scan("depA", 9, "1.2.0")
        j = listing()
        c.equal(by_key(j), [("depA", "A2"), ("depA", "A3"), ("depB", "A2")],
                "fixed boundary is exclusive")
        scan("depA", 10, "2.0.0")
        j = listing()
        c.equal(by_key(j), [("depA", "A3"), ("depB", "A2")], "null fixed range stays open")
        scan("depA", 11, "1.0.0")
        j = listing()
        c.equal(by_key(j), [("depA", "A1"), ("depA", "A2"), ("depA", "A3"),
                            ("depA", "A4"), ("depB", "A2")], "reopened exposures")
        got = {(e["advisory_id"], e["opened_day"], e["fix_by"]) for e in j["exposures"]
               if e["deployment_id"] == "depA"}
        c.expect(("A1", 11, 41) in got and ("A2", 11, 18) in got and
                 ("A4", 11, 41) in got, "reopen must create new opened_day/fix_by: %r" % got)
        c.expect(("A3", 7, 97) in got, "continuous exposure changed its opened_day: %r" % got)

    def severity_bounds_and_immutable_fix_by():
        r = c.post("/advisories/A1/exploited", TOK_FEED, {"day": 12}, idem=fresh_key())
        c.status(r, 200, "exploit A1")
        advisory("A5", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 10, 13)
        j = listing()
        a5 = [e for e in j["exposures"] if e["advisory_id"] == "A5"][0]
        c.expect(a5["fix_by"] == 13 + 180, "severity below 40 must use +180: %r" % a5)
        before = {e["advisory_id"]: e["fix_by"] for e in j["exposures"]
                  if e["deployment_id"] == "depA"}
        r = c.post("/deployments/depA/changes", TOK_OPS, {"day": 14, "criticality": 1},
                   idem=fresh_key())
        c.status(r, 200, "change criticality")
        j = listing()
        after = {e["advisory_id"]: e["fix_by"] for e in j["exposures"]
                 if e["deployment_id"] == "depA"}
        c.equal(after, before, "change must not move fix_by")

    def overdue_and_flags():
        c.advance_day(c, 42)
        j = listing()
        c.equal(by_key(j), [("depA", "A1"), ("depA", "A2"), ("depA", "A3"),
                            ("depA", "A4"), ("depA", "A5"), ("depB", "A2")],
                "final exposure set")
        overdue = {k for k, e in zip(by_key(j), j["exposures"]) if e["overdue"]}
        c.equal(sorted(overdue), sorted([("depA", "A1"), ("depA", "A2"),
                                         ("depA", "A4"), ("depB", "A2")]),
                "overdue set at day 42")
        exploited = {k for k, e in zip(by_key(j), j["exposures"]) if e["exploited"]}
        c.equal(sorted(exploited), sorted([("depA", "A1")]), "only A1 is exploited")

    def pagination_and_filters():
        j = listing(query="?limit=2")
        c.equal(by_key(j), [("depA", "A1"), ("depA", "A2")], "first page")
        c.expect(j["has_more"] is True, "has_more true on first page")
        j = listing(query="?limit=2&after=depA/A2")
        c.equal(by_key(j), [("depA", "A3"), ("depA", "A4")], "second page")
        c.expect(j["has_more"] is True, "has_more true on second page")
        j = listing(query="?limit=2&after=depA/A4")
        c.equal(by_key(j), [("depA", "A5"), ("depB", "A2")], "last page")
        c.expect(j["has_more"] is False, "has_more false on last page")
        j = listing(query="?deployment_id=depA")
        c.equal(by_key(j), [("depA", "A1"), ("depA", "A2"), ("depA", "A3"),
                            ("depA", "A4"), ("depA", "A5")], "deployment filter")
        for tok, q, label in [(TOK_A, "?deployment_id=depC", "other team's deployment"),
                              (TOK_OPS, "?deployment_id=no_such", "unknown deployment")]:
            r = c.get("/exposures" + q, tok)
            c.error(r, "not_found", label)
        for q in ["?limit=0", "?limit=501", "?after=depA", "?after=depA/A1/x"]:
            r = c.get("/exposures" + q, TOK_OPS)
            c.error(r, "validation_failed", "bad query " + q)
        # AMB-3: a well-formed cursor need not name an existing exposure.
        j = listing(query="?after=depA/A0")
        c.equal(by_key(j), [("depA", "A1"), ("depA", "A2"), ("depA", "A3"),
                            ("depA", "A4"), ("depA", "A5"), ("depB", "A2")],
                "nonexistent cursor returns exposures strictly after that pair")
        j = listing(query="?after=depZ/A999")
        c.equal(j["exposures"], [], "cursor past the end returns an empty page")
        c.expect(j["has_more"] is False, "has_more false for a cursor past the end")
        j = listing(TOK_A, "?after=depC/A1")
        c.equal(j["exposures"], [], "foreign-team cursor pair is not a 404")
        j = listing(TOK_A)
        c.equal(by_key(j), [("depA", "A1"), ("depA", "A2"), ("depA", "A3"),
                            ("depA", "A4"), ("depA", "A5"), ("depB", "A2")],
                "team sees only its own deployments")
        j = listing(TOK_B)
        c.equal(j["exposures"], [], "team with no exposures")

    c.check("EXP01", "exposures open on scan and fix_by by severity", "1,9", open_on_scan_and_fix_by)
    c.check("EXP02", "exposure opens on advisory publication", "9", open_on_publication)
    c.check("EXP03", "range boundaries and reopen create a new exposure", "3,9", boundaries_and_reopen)
    c.check("EXP04", "severity +180 bound and immutable fix_by", "8,9", severity_bounds_and_immutable_fix_by)
    c.check("EXP05", "overdue and exploited flags", "9", overdue_and_flags)
    c.check("EXP06", "ordering, pagination and filters", "9", pagination_and_filters)


# --- Section 1/10: plans ----------------------------------------------------
def scenario_plans(c):
    def plan(day, slots, key=None):
        return c.post("/plans", TOK_OPS, {"day": day, "slots": slots},
                      idem=key or fresh_key())

    def legality(resp, day, slots):
        c.status(resp, 201, "plan for day %d" % day)
        j = resp.json()
        c.expect(set(j.keys()) == {"plan"}, "plan envelope wrong: %r" % j)
        p = j["plan"]
        c.expect(p["day"] == day and p["slots"] == slots,
                 "plan day/slots wrong: %r" % p)
        ups = p["upgrades"]
        c.expect(isinstance(ups, list) and len(ups) <= slots,
                 "too many upgrades: %r" % ups)
        pairs = [(u["deployment_id"], u["package"]) for u in ups]
        c.expect(len(pairs) == len(set(pairs)), "more than one upgrade per deployment/package")
        for u in ups:
            c.expect(u["deployment_id"] in ("depA", "depB") and u["package"] == "libz",
                     "upgrade outside eligibility: %r" % u)
            c.expect(u["version"] in ("1.2.0", "2.0.0"),
                     "upgrade version not a newer released version: %r" % u)
        return ups

    def full_slot(resp, slots, day):
        ups = resp.json()["plan"]["upgrades"]
        if len(ups) >= slots:
            return
        planned = {(u["deployment_id"], u["package"]) for u in ups}
        exposures = c.get("/exposures", TOK_OPS).json()["exposures"]
        for dep in ("depA", "depB"):
            if (dep, "libz") in planned:
                continue
            closers = [e for e in exposures if e["deployment_id"] == dep and
                       e["advisory_id"] in ("A1", "A2")]
            c.expect(not closers,
                     "day %d plan has spare slots but %s/libz could close an exposure" % (day, dep))

    c.reset()
    for v, day in [("1.0.0", 0), ("1.2.0", 1), ("2.0.0", 2)]:
        r = c.post("/releases", TOK_FEED, {"package": "libz", "version": v, "day": day},
                   idem=fresh_key())
        c.status(r, 201, "release " + v)
    for aid, ranges, sev in [("A1", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 80),
                             ("A2", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 60),
                             ("A3", [{"introduced": None, "fixed": None}], 30)]:
        r = c.post("/advisories", TOK_FEED,
                   {"advisory_id": aid, "package": "libz", "ranges": ranges,
                    "severity": sev, "likelihood": 500, "day": 3}, idem=fresh_key())
        c.status(r, 201, "publish " + aid)
    for dep in ("depA", "depB"):
        r = c.post("/deployments/%s/scans" % dep, TOK_SCAN,
                   {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                   idem=fresh_key())
        c.status(r, 200, "scan " + dep)
    before = c.get("/deployments/depA", TOK_OPS).json()

    def plan_days_and_rules():
        r = plan(7, 12)
        ups = legality(r, 7, 12)
        c.equal(sorted(u["deployment_id"] for u in ups), ["depA", "depB"],
                "day 7 plan covers both eligible deployments")
        full_slot(r, 12, 7)
        r = plan(8, 12)
        c.equal(r.json()["plan"]["upgrades"], [], "day 8 matches no window")
        r = plan(11, 12)
        c.equal([u["deployment_id"] for u in r.json()["plan"]["upgrades"]], ["depB"],
                "day 11 matches only depB")
        r = plan(14, 1)
        c.equal(len(r.json()["plan"]["upgrades"]), 1, "slots cap")
        r = plan(21, 0)
        c.equal(r.json()["plan"]["upgrades"], [], "zero slots")
        r = plan(28, 3)
        ups = legality(r, 28, 3)
        c.equal(sorted(u["deployment_id"] for u in ups), ["depA", "depB"],
                "full-slot rule keeps both closable pairs")
        full_slot(r, 3, 28)

    def one_per_day():
        # Day 28 already has an accepted plan. A fresh key at the highest
        # accepted day reaches the one-plan-per-day state check; an older day
        # would be refused as stale_time first (§4 precedence).
        r = plan(28, 12)
        c.error(r, "already_planned", "second plan for day 28")

    def validation_and_stale():
        for body, label in [({"day": 29, "slots": -1}, "negative slots"),
                            ({"day": 29, "slots": 1001}, "slots too high"),
                            ({"day": 29}, "missing slots"),
                            ({"day": 29, "slots": 1, "x": 1}, "unknown field")]:
            r = c.post("/plans", TOK_OPS, body, idem=fresh_key())
            c.error(r, "validation_failed", "plan " + label)
        r = c.post("/plans", TOK_OPS, {"day": 29, "slots": 1})
        c.error(r, "validation_failed", "plan without idempotency key")
        r = plan(27, 1)
        c.error(r, "stale_time", "plan for a stale day")

    def no_state_change():
        after = c.get("/deployments/depA", TOK_OPS).json()
        c.equal(after, before, "planning changed what a deployment runs")

    def full_plan_exact_slots():
        # AMB-4: when enough closers exist a full plan has exactly `slots`
        # upgrades, each closing an exposure; no non-closing upgrades are added.
        fx = fixture()
        fx["deployments"] = [
            {"deployment_id": "full%02d" % i, "team_id": "teamA",
             "criticality": 3, "windows": [0]} for i in range(4)
        ]
        c.status(c.reset(fx), 204, "reset with four eligible deployments")
        for v, day in [("1.0.0", 0), ("1.2.0", 1)]:
            r = c.post("/releases", TOK_FEED, {"package": "libz", "version": v, "day": day},
                       idem=fresh_key())
            c.status(r, 201, "release " + v)
        r = c.post("/advisories", TOK_FEED,
                   {"advisory_id": "A1", "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    "severity": 80, "likelihood": 500, "day": 2}, idem=fresh_key())
        c.status(r, 201, "publish A1")
        for i in range(4):
            r = c.post("/deployments/full%02d/scans" % i, TOK_SCAN,
                       {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]},
                       idem=fresh_key())
            c.status(r, 200, "scan full%02d" % i)
        r = plan(7, 2)
        c.status(r, 201, "full plan with slots=2")
        ups = r.json()["plan"]["upgrades"]
        c.equal(len(ups), 2, "full plan must have exactly slots upgrades")
        for u in ups:
            c.expect(u["package"] == "libz" and u["version"] == "1.2.0",
                     "full-plan upgrade must close A1: %r" % u)
        r = plan(14, 4)
        c.status(r, 201, "full plan with slots=4")
        ups = r.json()["plan"]["upgrades"]
        c.equal(len(ups), 4, "full plan must have exactly slots upgrades")
        c.equal(sorted(u["deployment_id"] for u in ups),
                ["full00", "full01", "full02", "full03"],
                "all four closable deployments are upgraded")

    c.check("PLN01", "plan legality and window rule", "1,10", plan_days_and_rules)
    c.check("PLN02", "one plan per day", "10", one_per_day)
    c.check("PLN03", "plan validation and stale_time", "4,10,12", validation_and_stale)
    c.check("PLN04", "plan changes nothing", "1,10", no_state_change)
    c.check("PLN05", "full plan has exactly slots closing upgrades", "1,10", full_plan_exact_slots)


# --- Section 11: risk summary -----------------------------------------------
def scenario_summary(c):
    c.reset()
    r = c.post("/releases", TOK_FEED, {"package": "libz", "version": "1.0.0", "day": 0},
               idem=fresh_key())
    c.status(r, 201, "release libz")
    for aid, sev, day in [("A1", 90, 1), ("A2", 40, 2), ("A3", 50, 3)]:
        r = c.post("/advisories", TOK_FEED,
                   {"advisory_id": aid, "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": sev, "likelihood": 500, "day": day}, idem=fresh_key())
        c.status(r, 201, "publish " + aid)
    for dep in ("depA", "depC"):
        r = c.post("/deployments/%s/scans" % dep, TOK_SCAN,
                   {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                   idem=fresh_key())
        c.status(r, 200, "scan " + dep)
    r = c.post("/advisories/A1/exploited", TOK_FEED, {"day": 5}, idem=fresh_key())
    c.status(r, 200, "exploit A1")
    r = c.post("/releases", TOK_FEED, {"package": "libz", "version": "2.0.0", "day": 12},
               idem=fresh_key())
    c.status(r, 201, "advance to day 12")

    def weights():
        r = c.get("/summary", TOK_OPS)
        c.exact(r, {"day": 12, "open_exposures": 6, "overdue": 2,
                    "exploited_open": 2, "risk": 18360}, "summary at day 12", 200)

    def changed_criticality():
        r = c.post("/deployments/depA/changes", TOK_OPS, {"day": 13, "criticality": 5},
                   idem=fresh_key())
        c.status(r, 200, "change depA criticality")
        r = c.get("/summary", TOK_OPS)
        c.exact(r, {"day": 13, "open_exposures": 6, "overdue": 2,
                    "exploited_open": 2, "risk": 27540}, "summary after change", 200)
        exps = c.get("/exposures", TOK_OPS).json()["exposures"]
        a1 = [e for e in exps if e["deployment_id"] == "depA" and e["advisory_id"] == "A1"][0]
        c.expect(a1["fix_by"] == 11, "change moved fix_by: %r" % a1)

    c.check("SUM01", "summary risk/overdue/exploited weights", "11", weights)
    c.check("SUM02", "summary uses criticality at the summary day", "8,11", changed_criticality)
    c.note("SUM03", "quarter loss", "11",
           "No API exposes a quarter's loss; it cannot be verified over HTTP in Stage 1.")


# --- Section 5/12: token rotation and caller-scoped idempotency ------------
def token_body(caller, form, new_token, day, team_id="teamA"):
    """Body and echoed response for one of the four /tokens selectors (§5 decision)."""
    if form == "team_id":
        selector = {"team_id": team_id}
    elif form == "role":
        selector = {"role": caller}
    elif form == "flag":
        selector = {caller: True}
    else:
        raise ValueError("unknown token selector form: %s" % form)
    body = dict(selector)
    body["token"] = new_token
    body["day"] = day
    return body, {"token": dict(selector, day=day)}


def rotate_exact(c, caller, form, new_token, day, team_id="teamA"):
    """Send one documented /tokens form and assert its echoed response."""
    body, expected = token_body(caller, form, new_token, day, team_id)
    r = c.post("/tokens", TOK_OPS, body, idem=fresh_key())
    c.status(r, 200, "rotate %s with %s form" % (caller, form))
    c.equal(r.json(), expected, "token response for %s/%s" % (caller, form))
    return r


def probe_caller(c, caller, token, day):
    if caller == "scanner":
        return c.post("/deployments/depA/scans", token,
                      {"day": day, "packages": []}, idem=fresh_key())
    if caller == "feed":
        return c.post("/releases", token,
                      {"package": "probe" + str(day), "version": "1.0.0", "day": day},
                      idem=fresh_key())
    return c.get("/deployments/depA", token)


def scenario_tokens(c):
    def team_rotation():
        c.reset()
        rotate_exact(c, "team", "team_id", "tok-teamA-new", 2)
        r = c.get("/deployments/depA", TOK_A)
        c.error(r, "unauthenticated", "old team token after rotation")
        r = c.get("/deployments/depA", "tok-teamA-new")
        c.status(r, 200, "new team token works")

    def token_history():
        c.reset()
        rotate_exact(c, "team", "team_id", "tok-teamA-new", 2)
        r = c.post("/tokens", TOK_OPS,
                   {"team_id": "teamA", "token": "tok-teamA", "day": 3}, idem=fresh_key())
        c.error(r, "token_taken", "reuse of a token held before rotation")
        r = c.post("/tokens", TOK_OPS,
                   {"team_id": "teamA", "token": "tok-teamA-new", "day": 3}, idem=fresh_key())
        c.error(r, "token_taken", "reuse of a currently held token")

    def feed_scanner_forms():
        for caller in ("feed", "scanner"):
            for form in ("role", "flag"):
                c.reset()
                new_token = "tok-%s-%s" % (caller, form)
                rotate_exact(c, caller, form, new_token, 2)
                old = TOK_FEED if caller == "feed" else TOK_SCAN
                r = probe_caller(c, caller, old, 3)
                c.error(r, "unauthenticated", "old %s token after %s rotation" % (caller, form))
                r = probe_caller(c, caller, new_token, 3)
                c.status(r, 201 if caller == "feed" else 200,
                         "new %s token works (%s form)" % (caller, form))

    def token_body_errors():
        c.reset()
        base = {"token": "brand-new-token", "day": 1}
        cases = [
            (dict(base, role="ops"), "role other than feed/scanner"),
            (dict(base, role="team"), "role team is not a selector value"),
            (dict(base, feed=False), "feed false"),
            (dict(base, scanner=False), "scanner false"),
            (dict(base, feed="token-string"), "feed non-boolean"),
            (dict(base, team_id="teamA", role="feed"), "two selectors"),
            (dict(base, feed=True, scanner=True), "two flags"),
            (dict(base), "missing selector"),
            (dict(base, team_id="teamA", extra=True), "extra field"),
            ({"team_id": "teamA", "token": "brand-new-token"}, "missing day"),
            ({"team_id": "teamA", "day": 1}, "missing token"),
            (dict(base, team_id="teamA", day=-1), "negative day"),
        ]
        for body, label in cases:
            r = c.post("/tokens", TOK_OPS, body, idem=fresh_key())
            c.error(r, "validation_failed", "token body: " + label)
        r = c.post("/tokens", TOK_OPS,
                   {"team_id": "no_such", "token": "brand-new-token-2", "day": 1},
                   idem=fresh_key())
        c.error(r, "not_found", "unknown team")

    c.reset()
    c.check("TOK01", "team token rotation invalidates the old token", "5", team_rotation)
    c.check("TOK02", "a held or previously held token is 409 token_taken", "5", token_history)
    c.check("TOK03", "feed/scanner role and flag forms both work", "5", feed_scanner_forms)
    c.check("TOK04", "token selector validation and unknown team", "4,5", token_body_errors)


def scenario_idempotency(c):
    body = {"package": "idem", "version": "1.0.0", "day": 0}

    def key_validation():
        c.reset()
        r = c.post("/releases", TOK_FEED, body)
        c.error(r, "validation_failed", "missing Idempotency-Key")
        r = c.post("/releases", TOK_FEED, body, idem="")
        c.error(r, "validation_failed", "empty Idempotency-Key")
        r = c.post("/releases", TOK_FEED, body, idem="x" * 201)
        c.error(r, "validation_failed", "Idempotency-Key over 200 chars")

    def success_replay():
        c.reset()
        k = fresh_key()
        first = c.post("/releases", TOK_FEED, body, idem=k)
        c.created(first, "release", {"ecosystem": "plain", "package": "idem",
                                    "requires": [], "version": "1.0.0", "day": 0}, "first release")
        again = c.post("/releases", TOK_FEED, body, idem=k)
        c.expect((again.status, again.data) == (first.status, first.data),
                 "replay differs: first=%s/%r again=%s/%r" %
                 (first.status, first.data[:120], again.status, again.data[:120]))
        r = c.post("/releases", TOK_FEED, body, idem=fresh_key())
        c.error(r, "already_released", "replay created a second release")

    def refusal_replay():
        c.reset()
        seed = c.post("/releases", TOK_FEED, body, idem=fresh_key())
        c.status(seed, 201, "seed the refusal")
        k = fresh_key()
        first = c.post("/releases", TOK_FEED, body, idem=k)
        c.error(first, "already_released", "first refusal")
        again = c.post("/releases", TOK_FEED, body, idem=k)
        c.expect((again.status, again.data) == (first.status, first.data),
                 "refusal replay differs: %s/%r vs %s/%r" %
                 (first.status, first.data[:120], again.status, again.data[:120]))

    def reuse_is_conflict():
        c.reset()
        k = fresh_key()
        r = c.post("/releases", TOK_FEED, body, idem=k)
        c.status(r, 201, "seed key")
        r = c.post("/releases", TOK_FEED, {"package": "idem", "version": "1.0.1", "day": 0}, idem=k)
        c.error(r, "idempotency_key_reuse", "same key, different body")
        r = c.post("/advisories", TOK_FEED,
                   {"advisory_id": "IDEMREUSE", "package": "idem",
                    "ranges": [{"introduced": None, "fixed": None}],
                    "severity": 50, "likelihood": 500, "day": 0}, idem=k)
        c.error(r, "idempotency_key_reuse", "same key, different path")

    def replay_before_stale():
        c.reset()
        k = fresh_key()
        first = c.post("/releases", TOK_FEED,
                       {"package": "timely", "version": "1.0.0", "day": 5}, idem=k)
        c.status(first, 201, "release at day 5")
        r = c.post("/releases", TOK_FEED, {"package": "later", "version": "1.0.0", "day": 10},
                   idem=fresh_key())
        c.status(r, 201, "advance to day 10")
        again = c.post("/releases", TOK_FEED,
                       {"package": "timely", "version": "1.0.0", "day": 5}, idem=k)
        c.expect((again.status, again.data) == (first.status, first.data),
                 "stale retry was not replayed: %s/%r" % (again.status, again.data[:120]))

    def caller_scoped_keys():
        c.reset()
        r = c.post("/releases", TOK_FEED, {"package": "libz", "version": "1.0.0", "day": 0},
                   idem=fresh_key())
        c.status(r, 201, "publish libz")
        k = fresh_key()
        scan_body = {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}
        first = c.post("/deployments/depA/scans", TOK_SCAN, scan_body, idem=k)
        c.status(first, 200, "first scan")
        rotate_exact(c, "scanner", "role", "tok-scanner-new", 2)
        r = c.post("/deployments/depA/scans", TOK_SCAN, scan_body, idem=fresh_key())
        c.error(r, "unauthenticated", "old scanner token after rotation")
        again = c.post("/deployments/depA/scans", "tok-scanner-new", scan_body, idem=k)
        c.expect((again.status, again.data) == (first.status, first.data),
                 "caller-scoped replay after rotation failed: %s/%r" %
                 (again.status, again.data[:120]))

    def concurrent_same_key():
        c.reset()
        k = fresh_key()
        specs = [{"method": "POST", "path": "/releases", "token": TOK_FEED,
                  "body": {"package": "race", "version": "1.0.0", "day": 0}, "idem": k}
                 for _ in range(20)]
        out = c.client.many(specs)
        bad = [x for x in out if isinstance(x, Exception)]
        c.expect(not bad, "concurrent idempotent requests raised: %r" % bad[:3])
        c.expect(all(x.status == 201 and x.data == out[0].data for x in out),
                 "concurrent same-key results differ: %r" % [x.status for x in out])
        r = c.post("/releases", TOK_FEED,
                   {"package": "race", "version": "1.0.0", "day": 0}, idem=fresh_key())
        c.error(r, "already_released", "concurrent same-key made more than one release")

    c.reset()
    c.check("IDE01", "Idempotency-Key presence and length", "12", key_validation)
    c.check("IDE02", "successful response replay", "12", success_replay)
    c.check("IDE03", "refusal response replay", "12", refusal_replay)
    c.check("IDE04", "same key with different body or path is 409", "12", reuse_is_conflict)
    c.check("IDE05", "replay is recognised before stale_time", "12", replay_before_stale)
    c.check("IDE06", "concurrent same-key requests have one effect", "12,2", concurrent_same_key)
    c.check("IDE07", "caller-scoped keys survive token rotation", "12", caller_scoped_keys)


# --- Section 2/13: state transfer and restart hooks -------------------------
def scenario_transfer(c, opts):
    c.reset()
    r = c.post("/releases", TOK_FEED, {"package": "libz", "version": "1.0.0", "day": 0},
               idem=fresh_key())
    c.status(r, 201, "release libz")
    r = c.post("/advisories", TOK_FEED,
               {"advisory_id": "A1", "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 80, "likelihood": 500, "day": 1}, idem=fresh_key())
    c.status(r, 201, "advisory A1")
    scan_key = fresh_key()
    scan_body = {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}
    r = c.post("/deployments/depA/scans", TOK_SCAN, scan_body, idem=scan_key)
    c.status(r, 200, "scan depA")
    r = c.post("/plans", TOK_OPS, {"day": 7, "slots": 5}, idem=fresh_key())
    c.status(r, 201, "plan day 7")
    snapshot = {
        "deployment": c.get("/deployments/depA", TOK_A).json(),
        "exposures": c.get("/exposures", TOK_OPS).json(),
        "summary": c.get("/summary", TOK_OPS).json(),
    }
    replay = c.post("/deployments/depA/scans", TOK_SCAN, scan_body, idem=scan_key)

    # AMB-2: keep the exact bytes the service produced; the round trip must
    # import that unmodified document, and every rejected import must leave
    # observable state untouched.
    export_resp = c.get("/_test/export")
    c.status(export_resp, 200, "GET /_test/export")
    export_bytes = export_resp.data
    exported = export_resp.json()

    def export_ok():
        c.expect(isinstance(exported, dict) and bool(exported),
                 "export must be a non-empty JSON object")
        if opts.export_out:
            with open(opts.export_out, "wb") as fh:
                fh.write(export_bytes)

    c.check("XFR01", "export produces a JSON document", "13", export_ok)

    def unchanged(label):
        c.equal(c.get("/deployments/depA", TOK_A).json(), snapshot["deployment"],
                label + ": deployment changed")
        c.equal(c.get("/exposures", TOK_OPS).json(), snapshot["exposures"],
                label + ": exposures changed")
        c.equal(c.get("/summary", TOK_OPS).json(), snapshot["summary"],
                label + ": summary changed")
        again = c.get("/_test/export")
        c.status(again, 200, label + ": export unavailable")
        c.expect(again.data == export_bytes,
                 label + ": export document changed byte-for-byte")

    def bad_import():
        r = c.post("/_test/import", None, raw=b'{"not": valid')
        c.error(r, "validation_failed", "malformed import document")
        r = c.post("/_test/import", None, body={"teams": []}, long=True)
        c.error(r, "validation_failed", "foreign import document")
        unchanged("foreign or malformed import")

    c.check("XFR02", "foreign/malformed import is 422 and changes nothing", "13", bad_import)

    def round_trip():
        r = c.post("/_test/import", None, raw=export_bytes, long=True)
        c.status(r, 204, "import unmodified own export")
        c.equal(c.get("/deployments/depA", TOK_A).json(), snapshot["deployment"],
                "deployment changed after import")
        c.equal(c.get("/exposures", TOK_OPS).json(), snapshot["exposures"],
                "exposures changed after import")
        c.equal(c.get("/summary", TOK_OPS).json(), snapshot["summary"],
                "summary changed after import")
        again_export = c.get("/_test/export")
        c.status(again_export, 200, "export after import")
        c.expect(again_export.data == export_bytes,
                 "export document changed byte-for-byte after import")
        again = c.post("/deployments/depA/scans", TOK_SCAN, scan_body, idem=scan_key)
        c.expect((again.status, again.data) == (replay.status, replay.data),
                 "completed idempotency response lost on import")

    c.check("XFR03", "unmodified own export imports to 204 and restores behaviour", "13",
            round_trip)

    def tampered_import():
        r = c.post("/_test/import", None, body=tamper(exported), long=True)
        c.error(r, "validation_failed", "tampered export document")
        unchanged("tampered import")

    c.check("XFR04", "tampered export is 422 and changes nothing", "13", tampered_import)

    def extra_field_import():
        changed = dict(exported)
        changed["verifier_extra_field"] = 1
        r = c.post("/_test/import", None, body=changed, long=True)
        c.error(r, "validation_failed", "export document with an extra field")
        unchanged("extra-field import")

    c.check("XFR05", "schema-invalid export is 422 and changes nothing", "13",
            extra_field_import)

    def restart():
        r = subprocess.run(opts.restart_cmd, shell=True, capture_output=True, timeout=180)
        c.expect(r.returncode == 0, "restart command failed: %r" % r.stderr[:200])
        deadline = time.monotonic() + 60
        ready = False
        while time.monotonic() < deadline:
            try:
                p = c.get("/health")
                if p.status == 200:
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(0.2)
        c.expect(ready, "service not healthy within 60s of restart")
        c.equal(c.get("/deployments/depA", TOK_A).json(), snapshot["deployment"],
                "deployment lost after restart")
        c.equal(c.get("/summary", TOK_OPS).json(), snapshot["summary"],
                "highest accepted day or risk lost after restart")
        again = c.post("/deployments/depA/scans", TOK_SCAN, scan_body, idem=scan_key)
        c.expect((again.status, again.data) == (replay.status, replay.data),
                 "idempotency response lost after restart")

    if opts.restart_cmd:
        c.check("XFR06", "state and idempotency survive a restart", "2,12,13", restart)
    else:
        c.note("XFR06", "state and idempotency survive a container restart", "2,12,13",
               "No --restart-cmd supplied. Coordinator owns harness runs; "
               "re-run with --restart-cmd 'docker restart <name>' to prove this.")
    c.note("XFR07", "ungraceful restart with no shutdown hook", "2",
           "Requires the harness to kill the container without a clean shutdown; "
           "not reproducible through the HTTP checker alone.")
    c.note("XFR08", "export document schema", "13",
           "The document format is service-defined; only round-trip behaviour, tamper rejection and state preservation are checked.")


def run_all(c, opts):
    scenarios = [
        ("INF", ["INF"], scenario_infra, ()),
        ("AUTH", ["AUTH"], scenario_auth, ()),
        ("VAL", ["VAL"], scenario_validation, ()),
        ("FEED", ["FEED"], scenario_feed, ()),
        ("DEP", ["DEP"], scenario_deployments, ()),
        ("EXP", ["EXP"], scenario_exposures, ()),
        ("PLN", ["PLN"], scenario_plans, ()),
        ("SUM", ["SUM"], scenario_summary, ()),
        ("TOK", ["TOK"], scenario_tokens, ()),
        ("IDE", ["IDE"], scenario_idempotency, ()),
        ("XFR", ["XFR"], scenario_transfer, (opts,)),
    ]
    for prefix, ids, fn, args in scenarios:
        if c.only and not any(any(w.startswith(i) for i in ids) for w in c.only):
            continue
        try:
            fn(c, *args)
        except Exception as exc:
            c.results.append((prefix + "00", "scenario preconditions", "-", False,
                              "ERROR %s: %s" % (type(exc).__name__, exc)))
    c.note("GAP02", "full 180-day quarter history", "2",
           "Maximum state volume is covered independently by verify_scale.py; quarter history "
           "and loss have no complete HTTP observation.")
    c.note("GAP03", "error message text", "4",
           "Only error codes are asserted; the spec leaves message text unspecified.")
    c.note("GAP04", "stale_time on every mutating endpoint", "3,12",
           "Exercised on plans and via idempotent replay; other endpoints share the rule but "
           "are not each individually reversed.")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-url", default=os.environ.get("BASE_URL", "http://127.0.0.1:8080"),
                    help="service URL (default: $BASE_URL or http://127.0.0.1:8080)")
    ap.add_argument("--timeout", type=float, default=1.0, help="per-request timeout, seconds")
    ap.add_argument("--long-timeout", type=float, default=10.0,
                    help="timeout for reset and import, seconds")
    ap.add_argument("--only", default="", help="comma-separated check-id prefixes to run")
    ap.add_argument("--json-out", default="", help="write machine-readable results here")
    ap.add_argument("--export-out", default="", help="save the export document here")
    ap.add_argument("--restart-cmd", default="", help="command to restart the service mid-check")
    opts = ap.parse_args(argv)

    try:
        client = Client(opts.base_url, opts.timeout, opts.long_timeout)
    except ValueError as exc:
        print("BASE_URL error: %s" % exc, file=sys.stderr)
        return 2
    checker = Checker(client, [p.strip() for p in opts.only.split(",") if p.strip()])
    print("# verify_contract base_url=%s stage_dir=%s" %
          (opts.base_url, os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))))
    run_all(checker, opts)

    failed = 0
    for cid, desc, spec, ok, detail in checker.results:
        print("CHECK %s %s [%s] %s%s" %
              (cid, "PASS" if ok else "FAIL", spec, desc,
               "" if ok else " -- " + detail))
        if not ok:
            failed += 1
    passed = len(checker.results) - failed
    for cid, desc, spec, reason in checker.uncovered:
        print("UNCOVERED %s [%s] %s -- %s" % (cid, spec, desc, reason))
    print("# SUMMARY %d/%d PASS, %d UNCOVERED" %
          (passed, len(checker.results), len(checker.uncovered)))

    if opts.json_out:
        with open(opts.json_out, "w", encoding="utf-8") as fh:
            json.dump({
                "base_url": opts.base_url,
                "results": [{"id": c, "description": d, "spec": s, "pass": ok, "detail": det}
                            for c, d, s, ok, det in checker.results],
                "uncovered": [{"id": c, "description": d, "spec": s, "reason": r}
                              for c, d, s, r in checker.uncovered],
            }, fh, indent=2, sort_keys=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

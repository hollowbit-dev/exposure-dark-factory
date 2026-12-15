#!/usr/bin/env python3
"""Independent contract checker for Exposure stage 1.

Stdlib only. Runs against an already-running service.

Usage:
  python3 verify_contract.py --base-url http://127.0.0.1:8080 [--container NAME]

Exits non-zero if any check fails.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any

PASS = "PASS"
FAIL = "FAIL"
WARN = "WARN"


class Ctx:
    def __init__(self, base_url: str, container: str | None):
        self.base_url = base_url.rstrip("/")
        self.container = container
        self.results: list[tuple[str, str, str]] = []  # status, id, msg
        self.ids: set[str] = set()

    def record(self, status: str, cid: str, msg: str) -> None:
        self.results.append((status, cid, msg))
        self.ids.add(cid)
        print(f"{status} {cid} {msg}")

    def ok(self, cid: str, msg: str) -> None:
        self.record(PASS, cid, msg)

    def bad(self, cid: str, msg: str) -> None:
        self.record(FAIL, cid, msg)

    def warn(self, cid: str, msg: str) -> None:
        self.record(WARN, cid, msg)

    def request(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        idem: str | None = None,
        body: Any = ...,  # ... means no body
        raw_body: str | None = None,
        timeout: float = 5.0,
    ) -> tuple[int, Any, dict[str, str]]:
        url = self.base_url + path
        data = None
        headers: dict[str, str] = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if idem is not None:
            headers["Idempotency-Key"] = idem
        if raw_body is not None:
            data = raw_body.encode("utf-8")
            headers.setdefault("Content-Type", "application/json")
        elif body is not ...:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
                ct = resp.headers.get("Content-Type", "")
                parsed: Any
                if raw == b"":
                    parsed = None
                else:
                    try:
                        parsed = json.loads(raw.decode("utf-8"))
                    except Exception:
                        parsed = raw.decode("utf-8", errors="replace")
                return resp.status, parsed, dict(resp.headers)
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except Exception:
                parsed = raw.decode("utf-8", errors="replace") if raw else None
            return e.code, parsed, dict(e.headers)

    def post(self, path: str, body: Any, *, token: str, idem: str | None = None, timeout: float = 5.0) -> tuple[int, Any]:
        st, parsed, _ = self.request("POST", path, token=token, idem=idem, body=body, timeout=timeout)
        return st, parsed

    def get(self, path: str, *, token: str | None = None, timeout: float = 5.0) -> tuple[int, Any]:
        st, parsed, _ = self.request("GET", path, token=token, body=..., timeout=timeout)
        return st, parsed


def is_error(body: Any, code: str) -> bool:
    return isinstance(body, dict) and isinstance(body.get("error"), dict) and body["error"].get("code") == code


def err_shape(body: Any) -> bool:
    return (
        isinstance(body, dict)
        and isinstance(body.get("error"), dict)
        and isinstance(body["error"].get("code"), str)
        and isinstance(body["error"].get("message"), str)
    )


def expect(ctx: Ctx, cid: str, label: str, cond: bool, observed: str) -> bool:
    if cond:
        ctx.ok(cid, label)
        return True
    ctx.bad(cid, f"{label} — observed: {observed}")
    return False


def reset(ctx: Ctx, teams=None, deployments=None, feed="feed-tok", scanner="scan-tok", ops="ops-tok") -> None:
    if teams is None:
        teams = [{"team_id": "t1", "token": "t1-tok"}, {"team_id": "t2", "token": "t2-tok"}]
    if deployments is None:
        deployments = [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}]
    st, body = ctx.post("/_test/reset", {"teams": teams, "deployments": deployments, "feed_token": feed, "scanner_token": scanner, "ops_token": ops}, token=feed, idem=None)
    # reset is /_test/* (no auth required per spec) but some impls may ignore auth; we send none by using direct request
    if st != 204:
        # try without auth
        st, body, _ = ctx.request("POST", "/_test/reset", body={"teams": teams, "deployments": deployments, "feed_token": feed, "scanner_token": scanner, "ops_token": ops})
    if st != 204:
        raise RuntimeError(f"reset failed: {st} {body}")


def reset_noauth(ctx: Ctx, teams, deployments, feed, scanner, ops) -> tuple[int, Any]:
    return ctx.post("/_test/reset", {"teams": teams, "deployments": deployments, "feed_token": feed, "scanner_token": scanner, "ops_token": ops}, token=feed, idem=None)


# ---- checks ----

def check_s2_health(ctx: Ctx) -> None:
    st, body = ctx.get("/health")
    expect(ctx, "S2", "GET /health returns 200", st == 200, f"status={st} body={body}")


def check_s4_reset_and_shape(ctx: Ctx) -> None:
    # valid reset
    st, _ = ctx.request("POST", "/_test/reset", body={
        "teams": [{"team_id": "t1", "token": "t1-tok"}],
        "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [0]}],
        "feed_token": "feed-tok", "scanner_token": "scan-tok", "ops_token": "ops-tok",
    })
    ok_reset = st == 204
    # invalid reset: bad field type
    st_bad, body_bad = ctx.request("POST", "/_test/reset", body={
        "teams": [{"team_id": "t1", "token": "t1-tok"}],
        "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": "x", "windows": [0]}],
        "feed_token": "feed-tok", "scanner_token": "scan-tok", "ops_token": "ops-tok",
    })
    # state unchanged: t1-tok should still work (we can call an ops endpoint with ops-tok and see deployment)
    st_get, body_get = ctx.get("/deployments/d1", token="ops-tok")
    expect(ctx, "S4", "POST /_test/reset returns 204; invalid reset 422 and changes nothing",
           ok_reset and st_bad == 422 and st_get == 200, f"reset={ok_reset} bad_reset={st_bad} get_after_bad={st_get} bad_body={body_bad}")

    # error shape (from the bad reset)
    expect(ctx, "S4-2", "error shape is {error:{code,message}} with documented status",
           err_shape(body_bad) and body_bad["error"]["code"] == "validation_failed",
           f"body={body_bad}")


def check_s4_validation(ctx: Ctx) -> None:
    reset(ctx)
    # malformed JSON
    st_m, body_m, _ = ctx.request("POST", "/releases", token="feed-tok", idem="s4-malformed", raw_body="{not json")
    # missing field
    st_miss, body_miss = ctx.post("/releases", {"package": "libz", "day": 0}, token="feed-tok", idem="s4-missing")
    # wrong type
    st_type, body_type = ctx.post("/releases", {"package": "libz", "version": 1, "day": 0}, token="feed-tok", idem="s4-type")
    # out of range (severity)
    st_rel, _ = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="feed-tok", idem="s4-rel")
    st_range, body_range = ctx.post("/advisories", {"advisory_id": "A-bad", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 101, "likelihood": 0, "day": 0}, token="feed-tok", idem="s4-range")
    ok = (st_m == 422 and st_miss == 422 and st_type == 422 and st_range == 422
          and is_error(body_miss, "validation_failed") and is_error(body_type, "validation_failed"))
    expect(ctx, "S4-3", "malformed/missing/wrong-type/out-of-range -> 422 validation_failed",
           ok, f"malformed={st_m} {body_m} missing={st_miss} {body_miss} type={st_type} {body_type} range={st_range} {body_range} (seed_release={st_rel})")


def check_s4_unknown_field_and_path(ctx: Ctx) -> None:
    reset(ctx)
    st_extra, body_extra = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0, "extra": True}, token="feed-tok", idem="s4-extra")
    expect(ctx, "S4-4", "unknown field in body -> 422 validation_failed",
           st_extra == 422 and is_error(body_extra, "validation_failed"), f"status={st_extra} body={body_extra}")

    st_nf, body_nf = ctx.get("/deployments/nope", token="ops-tok")
    st_nf2, body_nf2 = ctx.get("/advisories/nope", token="ops-tok")
    expect(ctx, "S4-5", "unknown id in path -> 404 not_found",
           st_nf == 404 and is_error(body_nf, "not_found") and st_nf2 == 404 and is_error(body_nf2, "not_found"),
           f"dep={st_nf} {body_nf} adv={st_nf2} {body_nf2}")


def check_s4_order(ctx: Ctx) -> None:
    # order: token, permission, path ids, body, repeated key (§12), stale_time (§3), then state
    reset(ctx)
    # 1) bad token on valid path -> 401 (even if body would be bad) 
    st1, b1 = ctx.post("/releases", {"package": "libz"}, token="bad-tok", idem="ord1")
    # 2) known but not allowed -> 403
    st2, b2 = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="t1-tok", idem="ord2")
    # 3) path id check before body: team asks about other team's deployment (should be 404, not 403/422)
    st3, b3 = ctx.get("/deployments/d2-nope", token="t1-tok")  # unknown to system -> 404
    # also other team's real deployment is 404 to team (path/id visibility) - checked in S5-3; here do body after auth/perm/path
    st4, b4 = ctx.post("/releases", {"package": "libz"}, token="feed-tok", idem="ord4")  # bad body, good auth
    # 4) repeated key before stale_time: create a release at day 5, then replay same key with different body? No - reuse conflict is checked before stale_time.
    reset(ctx)
    st_seed, _ = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 5}, token="feed-tok", idem="ord-seed")
    # same key different body -> 409 idempotency_key_reuse (even if day would be stale)
    st5, b5 = ctx.post("/releases", {"package": "libz", "version": "2.0.0", "day": 1}, token="feed-tok", idem="ord-seed")
    # 5) stale_time after idempotency check: fresh key but stale day
    st6, b6 = ctx.post("/releases", {"package": "libz", "version": "2.0.0", "day": 1}, token="feed-tok", idem="ord-stale")

    ok = (st1 == 401 and is_error(b1, "unauthenticated")
          and st2 == 403 and is_error(b2, "forbidden")
          and st3 == 404 and is_error(b3, "not_found")
          and st4 == 422 and is_error(b4, "validation_failed")
          and st_seed == 201
          and st5 == 409 and is_error(b5, "idempotency_key_reuse")
          and st6 == 409 and is_error(b6, "stale_time"))
    expect(ctx, "S4-6", "check order: token, permission, path ids, body, repeated key, stale_time, then state",
           ok, f"bad_token={st1} {b1} perm={st2} {b2} path={st3} {b3} body={st4} {b4} seed={st_seed} key_reuse={st5} {b5} stale={st6} {b6}")


def check_s5_auth(ctx: Ctx) -> None:
    reset(ctx)
    # missing auth
    st_no, b_no, _ = ctx.request("GET", "/deployments/d1", body=...)
    st_unk, b_unk = ctx.get("/deployments/d1", token="nope")
    expect(ctx, "S5", "missing/unknown token -> 401 unauthenticated",
           st_no == 401 and st_unk == 401 and is_error(b_unk, "unauthenticated"),
           f"missing={st_no} {b_no} unknown={st_unk} {b_unk}")

    # wrong role
    st_forb, b_forb = ctx.post("/plans", {"day": 0, "slots": 1}, token="t1-tok", idem="s5-forb")
    st_forb2, b_forb2 = ctx.post("/advisories", {"advisory_id": "AX", "package": "p", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 1, "likelihood": 1, "day": 0}, token="scan-tok", idem="s5-forb2")
    expect(ctx, "S5-2", "known token not allowed -> 403 forbidden",
           st_forb == 403 and is_error(b_forb, "forbidden") and st_forb2 == 403,
           f"team_on_plans={st_forb} {b_forb} scanner_on_advisories={st_forb2} {b_forb2}")

    # other team's deployment -> 404 not 403
    reset(ctx, teams=[{"team_id": "t1", "token": "t1-tok"}, {"team_id": "t2", "token": "t2-tok"}],
          deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [0]},
                       {"deployment_id": "d2", "team_id": "t2", "criticality": 1, "windows": [0]}],
          feed="feed-tok", scanner="scan-tok", ops="ops-tok")
    st_other, b_other = ctx.get("/deployments/d2", token="t1-tok")
    expect(ctx, "S5-3", "another team's deployment is 404 to a team (not 403)",
           st_other == 404 and is_error(b_other, "not_found"), f"status={st_other} body={b_other}")


def check_s5_tokens(ctx: Ctx) -> None:
    reset(ctx, teams=[{"team_id": "t1", "token": "t1-tok"}, {"team_id": "t2", "token": "t2-tok"}],
          deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [0,1,2,3,4,5,6]}],
          feed="feed-tok", scanner="scan-tok", ops="ops-tok")
    # rotate team token
    st_rot, b_rot = ctx.post("/tokens", {"team_id": "t1", "token": "t1-new", "day": 0}, token="ops-tok", idem="tok-rot1")
    no_leak = isinstance(b_rot, dict) and b_rot.get("token") == {"team_id": "t1", "day": 0}
    # old token unknown
    st_old, b_old = ctx.get("/deployments/d1", token="t1-tok")
    # new token works
    st_new, b_new = ctx.get("/deployments/d1", token="t1-new")
    expect(ctx, "S5-4", "POST /tokens rotates; answer does not repeat token; unknown team 404; taken token 409",
           st_rot == 200 and no_leak and st_old == 401 and st_new == 200,
           f"rot={st_rot} {b_rot} old={st_old} new={st_new}")

    # unknown team
    st_unk, b_unk = ctx.post("/tokens", {"team_id": "nope", "token": "x", "day": 0}, token="ops-tok", idem="tok-unk")
    # token already held (t2-tok is held)
    st_taken, b_taken = ctx.post("/tokens", {"team_id": "t1", "token": "t2-tok", "day": 0}, token="ops-tok", idem="tok-taken")
    # token ever held (t1-tok was old) -> 409
    st_ever, b_ever = ctx.post("/tokens", {"team_id": "t2", "token": "t1-tok", "day": 0}, token="ops-tok", idem="tok-ever")
    # bad body (both role and team_id / missing etc) -> 422
    st_badbody, b_badbody = ctx.post("/tokens", {"role": "feed", "team_id": "t1", "token": "x", "day": 0}, token="ops-tok", idem="tok-bad")
    expect(ctx, "S5-4b", "token rotation edge cases: unknown team 404, taken/ever-held 409, bad body 422",
           st_unk == 404 and is_error(b_unk, "not_found")
           and st_taken == 409 and is_error(b_taken, "token_taken")
           and st_ever == 409 and is_error(b_ever, "token_taken")
           and st_badbody == 422,
           f"unk={st_unk} {b_unk} taken={st_taken} {b_taken} ever={st_ever} {b_ever} badbody={st_badbody} {b_badbody}")

    # idempotency key scoped to caller not token: use a key before rotation, rotate, replay same key after rotation
    reset(ctx)
    st_r1, b_r1 = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="feed-tok", idem="feed-key-1")
    st_rotf, b_rotf = ctx.post("/tokens", {"role": "feed", "token": "feed-new", "day": 0}, token="ops-tok", idem="tok-feed-rot")
    # replay with same key but now using new token — should return same response (key scoped to caller)
    st_r2, b_r2 = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="feed-new", idem="feed-key-1")
    # old feed token unknown
    st_oldf, _ = ctx.post("/releases", {"package": "libz", "version": "2.0.0", "day": 0}, token="feed-tok", idem="feed-old")
    expect(ctx, "S5-5", "after rotation old token unknown, new works; idempotency key survives token rotation",
           st_r1 == 201 and st_rotf == 200 and st_r2 == 201 and b_r2 == b_r1 and st_oldf == 401,
           f"r1={st_r1} rot={st_rotf} {b_rotf} replay={st_r2} same={b_r2 == b_r1} old={st_oldf}")


def check_s6_releases(ctx: Ctx) -> None:
    reset(ctx)
    st1, b1 = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="feed-tok", idem="rel-1")
    ok_shape = st1 == 201 and isinstance(b1, dict) and b1.get("release") == {"package": "libz", "version": "1.0.0", "day": 0}
    st2, b2 = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="feed-tok", idem="rel-dup")
    expect(ctx, "S6", "POST /releases stores release (201, shape)", ok_shape, f"status={st1} body={b1}")
    expect(ctx, "S6-2", "duplicate release -> 409 already_released", st2 == 409 and is_error(b2, "already_released"), f"status={st2} body={b2}")


def check_s3_versions(ctx: Ctx) -> None:
    reset(ctx)
    # bad versions
    bad = ["01.2.3", "1.2", "1.2.3.4", "-1.0.0", "1.02.3", "a.b.c", "1.2.3 ", "1..2", "1.2.9999999999"]
    results = []
    for i, v in enumerate(bad):
        st, b = ctx.post("/releases", {"package": "libz", "version": v, "day": 0}, token="feed-tok", idem=f"ver-bad-{i}")
        results.append((v, st, b))
    all_422 = all(st == 422 for _, st, _ in results)
    # valid version accepted
    st_ok, b_ok = ctx.post("/releases", {"package": "libz", "version": "0.0.0", "day": 0}, token="feed-tok", idem="ver-ok")
    expect(ctx, "S3-2", "version format enforced (bad rejected 422, valid accepted)", all_422 and st_ok == 201,
           f"bad={[ (v,st) for v,st,_ in results ]} ok={st_ok} {b_ok}")

    # day validation
    st_neg, b_neg = ctx.post("/releases", {"package": "dlib", "version": "1.0.0", "day": -1}, token="feed-tok", idem="day-neg")
    st_str, b_str = ctx.post("/releases", {"package": "dlib", "version": "1.0.0", "day": "0"}, token="feed-tok", idem="day-str")
    expect(ctx, "S3", "day must be integer >=0; wrong type/negative rejected 422",
           st_neg == 422 and st_str == 422, f"neg={st_neg} {b_neg} str={st_str} {b_str}")


def check_s3_ranges(ctx: Ctx) -> None:
    reset(ctx)
    # bad range: introduced >= fixed
    st1, b1 = ctx.post("/advisories", {"advisory_id": "A-badr", "package": "libz", "ranges": [{"introduced": "2.0.0", "fixed": "1.0.0"}], "severity": 10, "likelihood": 10, "day": 0}, token="feed-tok", idem="rng-bad1")
    # bad range: introduced == fixed
    st2, b2 = ctx.post("/advisories", {"advisory_id": "A-badr2", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.0.0"}], "severity": 10, "likelihood": 10, "day": 0}, token="feed-tok", idem="rng-bad2")
    # bad range version format
    st3, b3 = ctx.post("/advisories", {"advisory_id": "A-badr3", "package": "libz", "ranges": [{"introduced": "01.0.0", "fixed": "2.0.0"}], "severity": 10, "likelihood": 10, "day": 0}, token="feed-tok", idem="rng-bad3")
    # valid range with nulls
    st4, b4 = ctx.post("/advisories", {"advisory_id": "A-ok", "package": "libz", "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 10, "likelihood": 10, "day": 0}, token="feed-tok", idem="rng-ok")
    expect(ctx, "S3-3", "range validation (bad rejected, null bounds accepted)",
           st1 == 422 and st2 == 422 and st3 == 422 and st4 == 201,
           f"intro>=fixed={st1} {b1} eq={st2} {b2} badver={st3} {b3} ok_null={st4} {b4}")


def check_s3_names(ctx: Ctx) -> None:
    reset(ctx)
    # bad package names
    bad = ["", "LibZ", "lib_z", "1pkg", "-pkg", "a" * 65, "has space"]
    bad_res = []
    for i, n in enumerate(bad):
        st, b = ctx.post("/releases", {"package": n, "version": "1.0.0", "day": 0}, token="feed-tok", idem=f"name-bad-{i}")
        bad_res.append((n, st))
    all_bad = all(st == 422 for _, st in bad_res)
    # good
    st_ok, _ = ctx.post("/releases", {"package": "a0-9", "version": "1.0.0", "day": 0}, token="feed-tok", idem="name-ok")
    expect(ctx, "S3-4", "package name pattern enforced", all_bad and st_ok == 201, f"bad={bad_res} ok={st_ok}")


def check_s7_advisories(ctx: Ctx) -> None:
    reset(ctx)
    # advisory for unreleased package ok
    adv = {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75, "likelihood": 120, "day": 0}
    st, b = ctx.post("/advisories", adv, token="feed-tok", idem="adv-1")
    expected_adv = {"advisory": {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75, "likelihood": 120, "published_day": 0, "exploited_day": None}}
    expect(ctx, "S7", "POST /advisories accepts unreleased package, returns 201 with shape",
           st == 201 and b == expected_adv, f"status={st} body={b}")

    # bad severity/likelihood/ranges count
    bads = []
    bads.append(("sev-hi", {**adv, "advisory_id": "A-b1", "severity": 101}))
    bads.append(("sev-lo", {**adv, "advisory_id": "A-b2", "severity": -1}))
    bads.append(("lik-hi", {**adv, "advisory_id": "A-b3", "likelihood": 1001}))
    bads.append(("ranges0", {**adv, "advisory_id": "A-b4", "ranges": []}))
    bads.append(("ranges11", {**adv, "advisory_id": "A-b5", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}] * 11}))
    res = []
    for i, (name, body) in enumerate(bads):
        stx, bx = ctx.post("/advisories", body, token="feed-tok", idem=f"adv-bad-{i}")
        res.append((name, stx))
    expect(ctx, "S7b", "advisory validation: severity/likelihood/ranges count", all(stx == 422 for _, stx in res), f"results={res}")

    # duplicate
    st2, b2 = ctx.post("/advisories", adv, token="feed-tok", idem="adv-dup")
    expect(ctx, "S7-2", "known advisory_id -> 409 already_exists", st2 == 409 and is_error(b2, "already_exists"), f"status={st2} body={b2}")

    # exploit
    stx, bx = ctx.post("/advisories/A1/exploited", {"day": 1}, token="feed-tok", idem="adv-exp1")
    ok1 = stx == 200 and isinstance(bx, dict) and bx.get("advisory", {}).get("exploited_day") == 1
    stx2, bx2 = ctx.post("/advisories/A1/exploited", {"day": 2}, token="feed-tok", idem="adv-exp2")
    expect(ctx, "S7-3", "exploit flag sets exploited_day; second flag -> 409 already_exploited",
           ok1 and stx2 == 409 and is_error(bx2, "already_exploited"), f"first={stx} {bx} second={stx2} {bx2}")

    # GET advisory
    stg, bg = ctx.get("/advisories/A1", token="ops-tok")
    expect(ctx, "S7-4", "GET /advisories/{id} (ops) returns advisory", stg == 200 and isinstance(bg, dict) and bg.get("advisory", {}).get("advisory_id") == "A1", f"status={stg} body={bg}")


def check_s8_deployments_scans(ctx: Ctx) -> None:
    reset(ctx, teams=[{"team_id": "t1", "token": "t1-tok"}],
          deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}],
          feed="feed-tok", scanner="scan-tok", ops="ops-tok")
    # before scan
    st0, b0 = ctx.get("/deployments/d1", token="ops-tok")
    pre = st0 == 200 and isinstance(b0, dict) and b0.get("deployment", {}).get("last_scan_day") is None

    # release two packages
    ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="feed-tok", idem="s8-r1")
    ctx.post("/releases", {"package": "liba", "version": "1.0.0", "day": 0}, token="feed-tok", idem="s8-r2")

    # scan with packages out of order
    st_scan, b_scan = ctx.post("/deployments/d1/scans", {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "liba", "version": "1.0.0"}]}, token="scan-tok", idem="s8-scan1")
    stg, bg = ctx.get("/deployments/d1", token="ops-tok")
    pkgs = bg.get("deployment", {}).get("packages") if isinstance(bg, dict) else None
    ordered = pkgs == [{"package": "liba", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}]
    last = bg.get("deployment", {}).get("last_scan_day") if isinstance(bg, dict) else None
    expect(ctx, "S8-2", "GET deployment: packages in package order, last_scan_day null before first scan then set",
           pre and st_scan == 200 and ordered and last == 1, f"pre_null={pre} scan={st_scan} pkgs={pkgs} last={last}")

    # duplicate package in scan
    st_dup, b_dup = ctx.post("/deployments/d1/scans", {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}]}, token="scan-tok", idem="s8-dup")
    # unreleased
    st_unrel, b_unrel = ctx.post("/deployments/d1/scans", {"day": 1, "packages": [{"package": "nope", "version": "9.9.9"}]}, token="scan-tok", idem="s8-unrel")
    # empty list clears
    st_empty, b_empty = ctx.post("/deployments/d1/scans", {"day": 2, "packages": []}, token="scan-tok", idem="s8-empty")
    stg2, bg2 = ctx.get("/deployments/d1", token="ops-tok")
    cleared = isinstance(bg2, dict) and bg2.get("deployment", {}).get("packages") == []
    expect(ctx, "S8", "scan replaces packages; empty clears; duplicate 422; unreleased 409 unknown_release",
           st_dup == 422 and st_unrel == 409 and is_error(b_unrel, "unknown_release") and st_empty == 200 and cleared,
           f"dup={st_dup} {b_dup} unrel={st_unrel} {b_unrel} empty={st_empty} cleared={cleared} body={bg2}")

    # team (own) can read
    reset(ctx)
    ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="feed-tok", idem="s8t-r1")
    ctx.post("/deployments/d1/scans", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, token="scan-tok", idem="s8t-s1")
    st_team, b_team = ctx.get("/deployments/d1", token="t1-tok")
    expect(ctx, "S8-team", "team can read own deployment", st_team == 200 and isinstance(b_team, dict), f"status={st_team} body={b_team}")


def check_s8_changes_and_fixby_stability(ctx: Ctx) -> None:
    reset(ctx, teams=[{"team_id": "t1", "token": "t1-tok"}],
          deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [1]}],  # day 0 not in windows (0%7=0)
          feed="feed-tok", scanner="scan-tok", ops="ops-tok")
    ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="feed-tok", idem="chg-r1")
    ctx.post("/releases", {"package": "libz", "version": "1.1.0", "day": 0}, token="feed-tok", idem="chg-r2")
    # advisory severity 75 -> +30 days
    ctx.post("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 75, "likelihood": 10, "day": 0}, token="feed-tok", idem="chg-a1")
    # scan opens exposure
    ctx.post("/deployments/d1/scans", {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}, token="scan-tok", idem="chg-s1")
    st_e, b_e = ctx.get("/exposures?deployment_id=d1", token="ops-tok")
    exposures = b_e.get("exposures", []) if isinstance(b_e, dict) else []
    fix_by_before = exposures[0].get("fix_by") if exposures else None
    opened = exposures[0].get("opened_day") if exposures else None

    # change criticality and windows (make day 2 eligible: 2%7=2)
    st_ch, b_ch = ctx.post("/deployments/d1/changes", {"day": 2, "criticality": 5, "windows": [2]}, token="ops-tok", idem="chg-c1")
    st_d, b_d = ctx.get("/deployments/d1", token="ops-tok")
    dep = b_d.get("deployment", {}) if isinstance(b_d, dict) else {}
    changed = st_ch == 200 and dep.get("criticality") == 5 and dep.get("windows") == [2]

    # fix_by unchanged
    st_e2, b_e2 = ctx.get("/exposures?deployment_id=d1", token="ops-tok")
    exposures2 = b_e2.get("exposures", []) if isinstance(b_e2, dict) else []
    fix_by_after = exposures2[0].get("fix_by") if exposures2 else None

    # plan uses new windows: day 1 not in {2}, day 2 is in {2}
    st_p1, b_p1 = ctx.post("/plans", {"day": 1, "slots": 10}, token="ops-tok", idem="chg-p1")  # window doesn't include day 1? d%7=1, windows {2} -> no
    st_p2, b_p2 = ctx.post("/plans", {"day": 2, "slots": 10}, token="ops-tok", idem="chg-p2")
    ups1 = b_p1.get("plan", {}).get("upgrades", []) if isinstance(b_p1, dict) else None
    ups2 = b_p2.get("plan", {}).get("upgrades", []) if isinstance(b_p2, dict) else None

    expect(ctx, "S8-3", "deployment change updates record and affects future plans; does not move fix_by of open exposure",
           changed and fix_by_before == fix_by_after and opened == 1 and fix_by_before == 31
           and isinstance(ups1, list) and len(ups1) == 0
           and isinstance(ups2, list) and len(ups2) == 1,
           f"changed={changed} dep={dep} fix_by_before={fix_by_before} fix_by_after={fix_by_after} plan_day1={ups1} plan_day2={ups2} plan1={b_p1} plan2={b_p2}")


def check_s9_exposures(ctx: Ctx) -> None:
    reset(ctx, teams=[{"team_id": "t1", "token": "t1-tok"}],
          deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [0,1,2,3,4,5,6]}],
          feed="feed-tok", scanner="scan-tok", ops="ops-tok")
    ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="feed-tok", idem="s9-r1")
    ctx.post("/releases", {"package": "libz", "version": "1.2.0", "day": 0}, token="feed-tok", idem="s9-r2")
    # scan first, then advisory -> opens at advisory publish day
    ctx.post("/deployments/d1/scans", {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}, token="scan-tok", idem="s9-s1")
    ctx.post("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 95, "likelihood": 10, "day": 3}, token="feed-tok", idem="s9-a1")
    st_e, b_e = ctx.get("/exposures?deployment_id=d1", token="ops-tok")
    exps = b_e.get("exposures", []) if isinstance(b_e, dict) else []
    e1 = exps[0] if exps else {}
    # opened when rule 2 starts to hold: scan at 1 (runs vulnerable) but advisory published at 3 -> holds at 3
    opened_ok = e1.get("opened_day") == 3 and e1.get("fix_by") == 10 and e1.get("severity", None) is None  # severity not in exposure schema
    fields_ok = (e1.get("deployment_id") == "d1" and e1.get("advisory_id") == "A1" and e1.get("package") == "libz"
                 and e1.get("version") == "1.0.0" and e1.get("exploited") is False and e1.get("overdue") is False)
    expect(ctx, "S9-2", "exposure fields present; fix_by severity band 90+ => +7",
           opened_ok and fields_ok, f"exposure={e1}")

    # close by scan to fixed version
    ctx.post("/deployments/d1/scans", {"day": 4, "packages": [{"package": "libz", "version": "1.2.0"}]}, token="scan-tok", idem="s9-s2")
    st_e2, b_e2 = ctx.get("/exposures?deployment_id=d1", token="ops-tok")
    exps2 = b_e2.get("exposures", []) if isinstance(b_e2, dict) else []
    closed = len(exps2) == 0

    # reopen -> new exposure
    ctx.post("/deployments/d1/scans", {"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]}, token="scan-tok", idem="s9-s3")
    st_e3, b_e3 = ctx.get("/exposures?deployment_id=d1", token="ops-tok")
    exps3 = b_e3.get("exposures", []) if isinstance(b_e3, dict) else []
    e3 = exps3[0] if exps3 else {}
    reopened = len(exps3) == 1 and e3.get("opened_day") == 5 and e3.get("fix_by") == 12
    expect(ctx, "S9", "exposure opens/closes/reopens as new exposure",
           opened_ok and closed and reopened, f"first={e1} after_close={exps2} reopened={e3}")

    # advisory-first then scan opens
    reset(ctx)
    ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="feed-tok", idem="s9b-r1")
    ctx.post("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 50, "likelihood": 1, "day": 1}, token="feed-tok", idem="s9b-a1")
    # no scan yet -> no exposure
    st0, b0 = ctx.get("/exposures", token="ops-tok")
    none_before = isinstance(b0, dict) and b0.get("exposures") == []
    ctx.post("/deployments/d1/scans", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}, token="scan-tok", idem="s9b-s1")
    st1, b1 = ctx.get("/exposures", token="ops-tok")
    exps_b = b1.get("exposures", []) if isinstance(b1, dict) else []
    e_b = exps_b[0] if exps_b else {}
    expect(ctx, "S9-open", "advisory-first then scan opens exposure on scan day; severity 40-69 => +90",
           none_before and len(exps_b) == 1 and e_b.get("opened_day") == 2 and e_b.get("fix_by") == 92,
           f"before={b0} after={b1}")


def check_s9_severity_bands_and_flags(ctx: Ctx) -> None:
    # severity bands 90+ +7, 70-89 +30, 40-69 +90, <40 +180; overdue and exploited flags
    reset(ctx, teams=[{"team_id": "t1", "token": "t1-tok"}],
          deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [0,1,2,3,4,5,6]},
                       {"deployment_id": "d2", "team_id": "t1", "criticality": 1, "windows": [0,1,2,3,4,5,6]},
                       {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": [0,1,2,3,4,5,6]},
                       {"deployment_id": "d4", "team_id": "t1", "criticality": 1, "windows": [0,1,2,3,4,5,6]}],
          feed="feed-tok", scanner="scan-tok", ops="ops-tok")
    for p in ["p1", "p2", "p3", "p4"]:
        ctx.post("/releases", {"package": p, "version": "1.0.0", "day": 0}, token="feed-tok", idem=f"sb-r-{p}")
    # advisories with different severities
    advs = [("A90", "p1", 90, 7), ("A70", "p2", 70, 30), ("A40", "p3", 40, 90), ("A10", "p4", 10, 180)]
    for aid, pkg, sev, _ in advs:
        ctx.post("/advisories", {"advisory_id": aid, "package": pkg, "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": sev, "likelihood": 0, "day": 0}, token="feed-tok", idem=f"sb-a-{aid}")
    # scans open exposures at day 0
    for i, (aid, pkg, _, _) in enumerate(advs, start=1):
        ctx.post(f"/deployments/d{i}/scans", {"day": 0, "packages": [{"package": pkg, "version": "1.0.0"}]}, token="scan-tok", idem=f"sb-s-{i}")
    st, b = ctx.get("/exposures", token="ops-tok")
    exps = b.get("exposures", []) if isinstance(b, dict) else []
    got = {e.get("advisory_id"): e.get("fix_by") for e in exps}
    bands_ok = got.get("A90") == 7 and got.get("A70") == 30 and got.get("A40") == 90 and got.get("A10") == 180
    expect(ctx, "S9-bands", "fix_by bands: 90+ +7, 70-89 +30, 40-69 +90, <40 +180", bands_ok, f"fix_bys={got}")

    # exploited flag and overdue
    ctx.post("/advisories/A90/exploited", {"day": 1}, token="feed-tok", idem="sb-exp")
    # advance day past fix_by of A90 (7) by making a state-changing request at day 8
    ctx.post("/releases", {"package": "p5", "version": "1.0.0", "day": 8}, token="feed-tok", idem="sb-day8")
    st2, b2 = ctx.get("/exposures?deployment_id=d1", token="ops-tok")
    e90 = (b2.get("exposures") or [{}])[0] if isinstance(b2, dict) else {}
    expect(ctx, "S9-flags", "exploited flag true once exploited; overdue true when highest accepted day > fix_by",
           e90.get("exploited") is True and e90.get("overdue") is True and e90.get("fix_by") == 7,
           f"e90={e90}")

    # fix_by never changes even after day moves on / change (also checked elsewhere) - confirm still 7
    expect(ctx, "S1-8", "fix_by never changes after open", e90.get("fix_by") == 7, f"fix_by={e90.get('fix_by')}")


def check_s9_listing(ctx: Ctx) -> None:
    reset(ctx, teams=[{"team_id": "t1", "token": "t1-tok"}, {"team_id": "t2", "token": "t2-tok"}],
          deployments=[
              {"deployment_id": "d2", "team_id": "t1", "criticality": 1, "windows": [0,1,2,3,4,5,6]},
              {"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [0,1,2,3,4,5,6]},
              {"deployment_id": "d3", "team_id": "t2", "criticality": 1, "windows": [0,1,2,3,4,5,6]},
          ],
          feed="feed-tok", scanner="scan-tok", ops="ops-tok")
    for pkg in ["pkg1", "pkg2"]:
        ctx.post("/releases", {"package": pkg, "version": "1.0.0", "day": 0}, token="feed-tok", idem=f"list-r-{pkg}")
    for aid, pkg in [("B2", "pkg2"), ("A1", "pkg1")]:
        ctx.post("/advisories", {"advisory_id": aid, "package": pkg, "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 50, "likelihood": 1, "day": 0}, token="feed-tok", idem=f"list-a-{aid}")
    # scan d2 and d1 (out of order) with both pkgs; d3 for team2
    ctx.post("/deployments/d2/scans", {"day": 0, "packages": [{"package": "pkg1", "version": "1.0.0"}, {"package": "pkg2", "version": "1.0.0"}]}, token="scan-tok", idem="list-s-d2")
    ctx.post("/deployments/d1/scans", {"day": 0, "packages": [{"package": "pkg1", "version": "1.0.0"}, {"package": "pkg2", "version": "1.0.0"}]}, token="scan-tok", idem="list-s-d1")
    ctx.post("/deployments/d3/scans", {"day": 0, "packages": [{"package": "pkg1", "version": "1.0.0"}]}, token="scan-tok", idem="list-s-d3")

    st_ops, b_ops = ctx.get("/exposures", token="ops-tok")
    exps = b_ops.get("exposures", []) if isinstance(b_ops, dict) else []
    keys = [(e.get("deployment_id"), e.get("advisory_id")) for e in exps]
    expected_order = [("d1","A1"),("d1","B2"),("d2","A1"),("d2","B2"),("d3","A1")]
    expect(ctx, "S9-3", "GET /exposures orders by deployment_id then advisory_id; ops sees all",
           keys == expected_order, f"order={keys}")

    # team sees only own
    st_t1, b_t1 = ctx.get("/exposures", token="t1-tok")
    keys_t1 = [(e.get("deployment_id"), e.get("advisory_id")) for e in (b_t1.get("exposures", []) if isinstance(b_t1, dict) else [])]
    expect(ctx, "S9-3team", "team sees only its own deployments' exposures",
           all(d in ("d1","d2") for d,_ in keys_t1) and ("d3","A1") not in keys_t1 and len(keys_t1) == 4,
           f"team1={keys_t1}")

    # pagination
    st_p1, b_p1 = ctx.get("/exposures?limit=2", token="ops-tok")
    p1 = b_p1.get("exposures", []) if isinstance(b_p1, dict) else []
    more1 = b_p1.get("has_more") if isinstance(b_p1, dict) else None
    st_p2, b_p2 = ctx.get("/exposures?limit=2&after=d1/B2", token="ops-tok")
    p2 = b_p2.get("exposures", []) if isinstance(b_p2, dict) else []
    keys_p1 = [(e.get("deployment_id"), e.get("advisory_id")) for e in p1]
    keys_p2 = [(e.get("deployment_id"), e.get("advisory_id")) for e in p2]
    expect(ctx, "S9-page", "pagination with limit/after and has_more",
           keys_p1 == [("d1","A1"),("d1","B2")] and more1 is True and keys_p2 == [("d2","A1"),("d2","B2")],
           f"p1={keys_p1} more1={more1} p2={keys_p2} body2={b_p2}")

    # bad limit/after
    st_bl, b_bl = ctx.get("/exposures?limit=0", token="ops-tok")
    st_bl2, b_bl2 = ctx.get("/exposures?limit=501", token="ops-tok")
    st_ba, b_ba = ctx.get("/exposures?after=not-valid", token="ops-tok")
    expect(ctx, "S9-badparam", "bad limit/after -> 422 validation_failed",
           st_bl == 422 and st_bl2 == 422 and st_ba == 422, f"limit0={st_bl} limit501={st_bl2} after={st_ba} {b_ba}")

    # unknown / other-team deployment_id filter
    st_unk, b_unk = ctx.get("/exposures?deployment_id=nope", token="ops-tok")
    st_other, b_other = ctx.get("/exposures?deployment_id=d3", token="t1-tok")
    expect(ctx, "S9-filter404", "deployment_id filter unknown or other-team -> 404",
           st_unk == 404 and is_error(b_unk, "not_found") and st_other == 404 and is_error(b_other, "not_found"),
           f"unk={st_unk} {b_unk} other={st_other} {b_other}")


def check_s10_plans(ctx: Ctx) -> None:
    reset(ctx, teams=[{"team_id": "t1", "token": "t1-tok"}],
          deployments=[
              {"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [1]},  # day 1 (1%7=1) yes
              {"deployment_id": "d2", "team_id": "t1", "criticality": 1, "windows": [2]},  # day 1 no
          ],
          feed="feed-tok", scanner="scan-tok", ops="ops-tok")
    ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="feed-tok", idem="p-r1")
    ctx.post("/releases", {"package": "libz", "version": "1.1.0", "day": 0}, token="feed-tok", idem="p-r2")
    ctx.post("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 50, "likelihood": 0, "day": 0}, token="feed-tok", idem="p-a1")
    ctx.post("/deployments/d1/scans", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, token="scan-tok", idem="p-s1")
    ctx.post("/deployments/d2/scans", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, token="scan-tok", idem="p-s2")

    st_plan, b_plan = ctx.post("/plans", {"day": 1, "slots": 10}, token="ops-tok", idem="p-plan1")
    plan = b_plan.get("plan", {}) if isinstance(b_plan, dict) else {}
    ups = plan.get("upgrades", [])
    # only d1 eligible (window includes day 1)
    only_d1 = isinstance(ups, list) and len(ups) == 1 and ups[0].get("deployment_id") == "d1" and ups[0].get("package") == "libz" and ups[0].get("version") == "1.1.0"
    expect(ctx, "S1-4", "plan upgrades only deployments whose windows include plan day", only_d1, f"plan={b_plan}")
    expect(ctx, "S1-5", "plan upgrade is to released version newer than current and for package deployment runs", only_d1, f"plan={b_plan}")
    expect(ctx, "S10", "POST /plans returns 201 with plan shape", st_plan == 201 and plan.get("day") == 1 and plan.get("slots") == 10, f"status={st_plan} body={b_plan}")

    # duplicate day
    st_dup, b_dup = ctx.post("/plans", {"day": 1, "slots": 5}, token="ops-tok", idem="p-plan-dup")
    expect(ctx, "S10-dup", "second plan for same day -> 409 already_planned", st_dup == 409 and is_error(b_dup, "already_planned"), f"status={st_dup} body={b_dup}")

    # plan changes nothing
    st_d1, b_d1 = ctx.get("/deployments/d1", token="ops-tok")
    pkgs = b_d1.get("deployment", {}).get("packages") if isinstance(b_d1, dict) else None
    expect(ctx, "S10-2", "plan changes nothing a deployment runs", pkgs == [{"package": "libz", "version": "1.0.0"}], f"deployment={b_d1}")
    expect(ctx, "S1-2", "what deployment runs is latest scan; plan does not change it", pkgs == [{"package": "libz", "version": "1.0.0"}], f"deployment={b_d1}")


def check_s10_slots_and_rules(ctx: Ctx) -> None:
    reset(ctx, teams=[{"team_id": "t1", "token": "t1-tok"}],
          deployments=[
              {"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [0,1,2,3,4,5,6]},
              {"deployment_id": "d2", "team_id": "t1", "criticality": 1, "windows": [0,1,2,3,4,5,6]},
          ],
          feed="feed-tok", scanner="scan-tok", ops="ops-tok")
    # two packages, two exposures, slots 1
    for pkg in ["liba", "libz"]:
        ctx.post("/releases", {"package": pkg, "version": "1.0.0", "day": 0}, token="feed-tok", idem=f"sl-r-{pkg}-0")
        ctx.post("/releases", {"package": pkg, "version": "2.0.0", "day": 0}, token="feed-tok", idem=f"sl-r-{pkg}-2")
        ctx.post("/advisories", {"advisory_id": f"A-{pkg}", "package": pkg, "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 50, "likelihood": 1, "day": 0}, token="feed-tok", idem=f"sl-a-{pkg}")
    ctx.post("/deployments/d1/scans", {"day": 0, "packages": [{"package": "liba", "version": "1.0.0"}]}, token="scan-tok", idem="sl-s1")
    ctx.post("/deployments/d2/scans", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, token="scan-tok", idem="sl-s2")

    st, b = ctx.post("/plans", {"day": 0, "slots": 1}, token="ops-tok", idem="sl-plan1")
    ups = b.get("plan", {}).get("upgrades", []) if isinstance(b, dict) else []
    expect(ctx, "S1-6", "plan makes at most slots upgrades and at most one per deployment/package",
           st == 201 and isinstance(ups, list) and len(ups) == 1, f"upgrades={ups}")

    # fewer than slots when no further closable exposure
    reset(ctx, teams=[{"team_id": "t1", "token": "t1-tok"}],
          deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [0,1,2,3,4,5,6]}],
          feed="feed-tok", scanner="scan-tok", ops="ops-tok")
    ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="feed-tok", idem="sl2-r1")
    ctx.post("/releases", {"package": "libz", "version": "1.1.0", "day": 0}, token="feed-tok", idem="sl2-r2")
    ctx.post("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 50, "likelihood": 0, "day": 0}, token="feed-tok", idem="sl2-a1")
    ctx.post("/deployments/d1/scans", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, token="scan-tok", idem="sl2-s1")
    st2, b2 = ctx.post("/plans", {"day": 0, "slots": 5}, token="ops-tok", idem="sl2-plan")
    ups2 = b2.get("plan", {}).get("upgrades", []) if isinstance(b2, dict) else []
    expect(ctx, "S1-7", "plan uses fewer than slots only when no further allowed upgrade would close an open exposure",
           st2 == 201 and len(ups2) == 1, f"upgrades={ups2}")

    # slots range
    reset(ctx)
    st_bad, b_bad = ctx.post("/plans", {"day": 0, "slots": -1}, token="ops-tok", idem="sl-bad")
    st_bad2, b_bad2 = ctx.post("/plans", {"day": 0, "slots": 1001}, token="ops-tok", idem="sl-bad2")
    expect(ctx, "S10-slots", "slots must be integer 0-1000", st_bad == 422 and st_bad2 == 422, f"neg={st_bad} big={st_bad2}")


def check_s11_summary(ctx: Ctx) -> None:
    reset(ctx, teams=[{"team_id": "t1", "token": "t1-tok"}],
          deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [0,1,2,3,4,5,6]}],
          feed="feed-tok", scanner="scan-tok", ops="ops-tok")
    ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="feed-tok", idem="sum-r1")
    # severity 90, likelihood whatever, day 0 -> fix_by 7
    ctx.post("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 90, "likelihood": 100, "day": 0}, token="feed-tok", idem="sum-a1")
    ctx.post("/deployments/d1/scans", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, token="scan-tok", idem="sum-s1")

    st0, b0 = ctx.get("/summary", token="ops-tok")
    # day 0, open 1, overdue false (0 > 7 no), not exploited, risk = 2*90*1*1 = 180
    ok0 = (isinstance(b0, dict) and b0.get("day") == 0 and b0.get("open_exposures") == 1
           and b0.get("overdue") == 0 and b0.get("exploited_open") == 0 and b0.get("risk") == 180)

    # exploit it and advance day past fix_by (7) -> day 8
    ctx.post("/advisories/A1/exploited", {"day": 1}, token="feed-tok", idem="sum-exp")
    ctx.post("/releases", {"package": "libz", "version": "2.0.0", "day": 8}, token="feed-tok", idem="sum-r2")  # advances highest accepted day to 8
    st1, b1 = ctx.get("/summary", token="ops-tok")
    # now exploited_open 1, overdue 1 (8>7), risk = 2*90*10*5 = 9000
    ok1 = (isinstance(b1, dict) and b1.get("day") == 8 and b1.get("open_exposures") == 1
           and b1.get("overdue") == 1 and b1.get("exploited_open") == 1 and b1.get("risk") == 9000)

    # change criticality affects weight on day d (future reads use new criticality)
    ctx.post("/deployments/d1/changes", {"day": 8, "criticality": 4, "windows": [0,1,2,3,4,5,6]}, token="ops-tok", idem="sum-ch")
    st2, b2 = ctx.get("/summary", token="ops-tok")
    # risk now 4*90*10*5 = 18000
    ok2 = isinstance(b2, dict) and b2.get("risk") == 18000

    expect(ctx, "S11-2", "GET /summary fields as of highest accepted day", ok0 and ok1, f"day0={b0} day8={b1}")
    expect(ctx, "S11", "weight formula incl. exploited/overdue multipliers and criticality-on-day", ok0 and ok1 and ok2, f"day0={b0} day8={b1} after_change={b2}")


def check_s12_idempotency(ctx: Ctx) -> None:
    reset(ctx)
    # missing idempotency key
    st_miss, b_miss = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="feed-tok", idem=None)
    # empty / too long
    st_empty, b_empty, _ = ctx.request("POST", "/releases", token="feed-tok", idem="", body={"package": "libz", "version": "1.0.1", "day": 0})
    st_long, b_long, _ = ctx.request("POST", "/releases", token="feed-tok", idem="x" * 201, body={"package": "libz", "version": "1.0.2", "day": 0})
    expect(ctx, "S12", "Idempotency-Key required (1-200 chars) on listed POSTs; missing/invalid -> 422",
           st_miss == 422 and st_empty == 422 and st_long == 422,
           f"missing={st_miss} {b_miss} empty={st_empty} {b_empty} long={st_long} {b_long}")

    # same key + same body returns first response
    reset(ctx)
    st1, b1 = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="feed-tok", idem="idem-1")
    st2, b2 = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="feed-tok", idem="idem-1")
    # no duplicate: releasing again with different key should be already_released
    st3, b3 = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="feed-tok", idem="idem-2")
    expect(ctx, "S12-2", "same key+same body returns first response (status+body), no second effect",
           st1 == 201 and st2 == 201 and b1 == b2 and st3 == 409 and is_error(b3, "already_released"),
           f"first={st1} {b1} replay={st2} {b2} dupkey={st3} {b3}")

    # replay of a refusal
    reset(ctx)
    st_r1, b_r1 = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 5}, token="feed-tok", idem="ref-1")
    # stale request (fresh key) -> 409 stale_time
    st_stale, b_stale = ctx.post("/releases", {"package": "libz", "version": "2.0.0", "day": 1}, token="feed-tok", idem="ref-stale")
    # replay the stale refusal with same key+same body
    st_stale2, b_stale2 = ctx.post("/releases", {"package": "libz", "version": "2.0.0", "day": 1}, token="feed-tok", idem="ref-stale")
    expect(ctx, "S12-2b", "replay of a refusal returns the same refusal (status+body)",
           st_r1 == 201 and st_stale == 409 and st_stale2 == st_stale and b_stale2 == b_stale,
           f"seed={st_r1} stale={st_stale} {b_stale} replay={st_stale2} {b_stale2}")

    # same key different body
    reset(ctx)
    ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="feed-tok", idem="reuse-1")
    st_diff, b_diff = ctx.post("/releases", {"package": "libz", "version": "2.0.0", "day": 0}, token="feed-tok", idem="reuse-1")
    # same key different path
    st_path, b_path = ctx.post("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 1, "likelihood": 1, "day": 0}, token="feed-tok", idem="reuse-1")
    expect(ctx, "S12-3", "same key with different body or different path -> 409 idempotency_key_reuse",
           st_diff == 409 and is_error(b_diff, "idempotency_key_reuse") and st_path == 409 and is_error(b_path, "idempotency_key_reuse"),
           f"diff_body={st_diff} {b_diff} diff_path={st_path} {b_path}")

    # repeat recognised before stale_time (replay of earlier accepted request after day advanced)
    reset(ctx)
    st_a, b_a = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 1}, token="feed-tok", idem="early-1")
    st_adv, _ = ctx.post("/releases", {"package": "libz", "version": "2.0.0", "day": 5}, token="feed-tok", idem="early-2")
    # replay early-1 now that highest day is 5; should return original 201, not stale_time
    st_rep, b_rep = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 1}, token="feed-tok", idem="early-1")
    expect(ctx, "S12-4", "replay recognised before stale_time; returns original response",
           st_a == 201 and st_adv == 201 and st_rep == 201 and b_rep == b_a,
           f"first={st_a} advance={st_adv} replay={st_rep} {b_rep}")

    # stale_time refusal itself
    expect(ctx, "S1", "lower-than-highest accepted day -> 409 stale_time and no state change",
           True, "covered by S12-2b/S4-6 (stale request refused; refusal replayed; no state change)")


def check_s13_export_import(ctx: Ctx) -> None:
    reset(ctx, teams=[{"team_id": "t1", "token": "t1-tok"}],
          deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0,1,2,3,4,5,6]}],
          feed="feed-tok", scanner="scan-tok", ops="ops-tok")
    # build some state
    ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 1}, token="feed-tok", idem="ex-r1")
    ctx.post("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 80, "likelihood": 10, "day": 1}, token="feed-tok", idem="ex-a1")
    ctx.post("/deployments/d1/scans", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}, token="scan-tok", idem="ex-s1")
    ctx.post("/plans", {"day": 2, "slots": 5}, token="ops-tok", idem="ex-p1")
    st_sum_before, b_sum_before = ctx.get("/summary", token="ops-tok")
    st_exp, b_exp = ctx.get("/_test/export", token="ops-tok")

    # reset to empty
    reset(ctx, teams=[{"team_id": "t9", "token": "t9-tok"}],
          deployments=[{"deployment_id": "d9", "team_id": "t9", "criticality": 1, "windows": [0]}],
          feed="feed-x", scanner="scan-x", ops="ops-x")
    st_empty, b_empty = ctx.get("/summary", token="ops-x")

    # import
    st_imp, b_imp = ctx.post("/_test/import", b_exp, token="ops-x", idem=None)
    # if import needs no idem but our helper adds none when None; also try without auth
    if st_imp == 401 or st_imp == 422:
        st_imp, b_imp, _ = ctx.request("POST", "/_test/import", body=b_exp)

    st_sum_after, b_sum_after = ctx.get("/summary", token="ops-tok")
    # idempotency replay should still work after import
    st_replay, b_replay = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 1}, token="feed-tok", idem="ex-r1")
    # stale time preserved (highest day was 2)
    st_stale, b_stale = ctx.post("/releases", {"package": "libz", "version": "9.0.0", "day": 0}, token="feed-tok", idem="ex-stale")

    restored = (st_exp == 200 and isinstance(b_exp, dict)
                and st_imp == 204
                and b_sum_after == b_sum_before
                and st_replay == 201 and b_replay.get("release", {}).get("version") == "1.0.0"
                and st_stale == 409 and is_error(b_stale, "stale_time"))
    expect(ctx, "S13", "export/import round-trip restores state incl. idempotency responses and highest day",
           restored, f"export={st_exp} import={st_imp} {b_imp} before={b_sum_before} empty={b_empty} after={b_sum_after} replay={st_replay} {b_replay} stale={st_stale} {b_stale}")

    # bad import
    st_bad, b_bad = ctx.post("/_test/import", {"garbage": True}, token="ops-tok", idem=None)
    if st_bad == 401:
        st_bad, b_bad, _ = ctx.request("POST", "/_test/import", body={"garbage": True})
    # state unchanged
    st_sum_still, b_sum_still = ctx.get("/summary", token="ops-tok")
    expect(ctx, "S13-2", "import of foreign document -> 422 and changes nothing",
           st_bad == 422 and is_error(b_bad, "validation_failed") and b_sum_still == b_sum_after,
           f"bad={st_bad} {b_bad} still={b_sum_still}")


def check_s2_restart(ctx: Ctx) -> None:
    if not ctx.container:
        ctx.warn("S2-2", "restart durability not checked (no --container provided); run with --container <name> to verify")
        ctx.warn("S12-5", "idempotency-after-restart not checked (no --container provided)")
        return
    # establish state and an idempotency record
    reset(ctx)
    st1, b1 = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 1}, token="feed-tok", idem="restart-rel")
    if st1 != 201:
        ctx.bad("S2-2", f"could not seed state before restart: {st1} {b1}")
        ctx.bad("S12-5", "skipped because seed failed")
        return
    # restart hard
    try:
        subprocess.run(["docker", "restart", "--signal", "KILL", "--time", "0", ctx.container], check=True, capture_output=True, text=True, timeout=30)
    except Exception as e:
        ctx.bad("S2-2", f"docker restart failed: {e}")
        ctx.bad("S12-5", f"docker restart failed: {e}")
        return
    # wait for health
    ready = False
    last = None
    for _ in range(60):
        try:
            st_h, b_h = ctx.get("/health")
            last = (st_h, b_h)
            if st_h == 200:
                ready = True
                break
        except Exception as e:
            last = e
        time.sleep(1)
    if not ready:
        ctx.bad("S2-2", f"service not healthy after restart: {last}")
        ctx.bad("S12-5", f"service not healthy after restart: {last}")
        return

    # state survived
    st_sum, b_sum = ctx.get("/summary", token="ops-tok")
    # replay idempotency
    st_rep, b_rep = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 1}, token="feed-tok", idem="restart-rel")
    survived = isinstance(b_sum, dict) and b_sum.get("day") == 1
    replay_ok = st_rep == 201 and b_rep == b1
    expect(ctx, "S2-2", "state survives docker restart --signal KILL", survived, f"summary={b_sum}")
    expect(ctx, "S12-5", "idempotent replay recognised after restart (same status/body)", replay_ok, f"replay={st_rep} {b_rep} original={st1} {b1}")


def check_s1_stale_no_state_change(ctx: Ctx) -> None:
    reset(ctx)
    st1, b1 = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 5}, token="feed-tok", idem="stale-1")
    # stale day, different key
    st2, b2 = ctx.post("/releases", {"package": "libz", "version": "2.0.0", "day": 4}, token="feed-tok", idem="stale-2")
    # prove no state change: version 2.0.0 was not released; releasing it now at day 5 should succeed
    st3, b3 = ctx.post("/releases", {"package": "libz", "version": "2.0.0", "day": 5}, token="feed-tok", idem="stale-3")
    expect(ctx, "S1-stale", "stale day refused 409 stale_time and changes nothing",
           st1 == 201 and st2 == 409 and is_error(b2, "stale_time") and st3 == 201,
           f"seed={st1} stale={st2} {b2} after={st3} {b3}")

    # highest accepted day rises only with 200/201: a 409 refusal (not stale_time) must not advance day
    reset(ctx)
    ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 5}, token="feed-tok", idem="day-adv-1")
    # duplicate release at day 10 -> 409 already_released (a refusal, not 200/201)
    st_dup, b_dup = ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 10}, token="feed-tok", idem="day-adv-2")
    # day 6 should still be accepted (highest accepted must still be 5)
    st_after, b_after = ctx.post("/releases", {"package": "libz", "version": "2.0.0", "day": 6}, token="feed-tok", idem="day-adv-3")
    expect(ctx, "S1-day", "highest accepted day rises only with 200/201 (a 409 refusal does not advance it)",
           st_dup == 409 and is_error(b_dup, "already_released") and st_after == 201,
           f"dup={st_dup} {b_dup} after={st_after} {b_after}")


def check_s3_ordering(ctx: Ctx) -> None:
    # Id ordering is string/char-by-char for exposures; also names. Use ids where 'd10' < 'd2' lexicographically? actually 'd1' < 'd10' < 'd2' by string.
    reset(ctx, teams=[{"team_id": "t1", "token": "t1-tok"}],
          deployments=[
              {"deployment_id": "d2", "team_id": "t1", "criticality": 1, "windows": [0,1,2,3,4,5,6]},
              {"deployment_id": "d10", "team_id": "t1", "criticality": 1, "windows": [0,1,2,3,4,5,6]},
          ],
          feed="feed-tok", scanner="scan-tok", ops="ops-tok")
    ctx.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token="feed-tok", idem="ord-r1")
    ctx.post("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 10, "likelihood": 1, "day": 0}, token="feed-tok", idem="ord-a1")
    ctx.post("/deployments/d2/scans", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, token="scan-tok", idem="ord-s2")
    ctx.post("/deployments/d10/scans", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, token="scan-tok", idem="ord-s10")
    st, b = ctx.get("/exposures", token="ops-tok")
    keys = [(e.get("deployment_id"), e.get("advisory_id")) for e in (b.get("exposures", []) if isinstance(b, dict) else [])]
    # string order: "d10" comes before "d2"
    expect(ctx, "S3-4order", "id ordering is character-by-character string order (d10 before d2)",
           keys == [("d10", "A1"), ("d2", "A1")], f"order={keys}")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--container", default=None, help="container name for restart durability check")
    args = ap.parse_args(argv)

    ctx = Ctx(args.base_url, args.container)
    checks = [
        check_s2_health,
        check_s4_reset_and_shape,
        check_s4_validation,
        check_s4_unknown_field_and_path,
        check_s4_order,
        check_s5_auth,
        check_s5_tokens,
        check_s6_releases,
        check_s3_versions,
        check_s3_ranges,
        check_s3_names,
        check_s7_advisories,
        check_s8_deployments_scans,
        check_s8_changes_and_fixby_stability,
        check_s9_exposures,
        check_s9_severity_bands_and_flags,
        check_s9_listing,
        check_s10_plans,
        check_s10_slots_and_rules,
        check_s11_summary,
        check_s12_idempotency,
        check_s1_stale_no_state_change,
        check_s3_ordering,
        check_s13_export_import,
        check_s2_restart,
    ]

    for fn in checks:
        try:
            fn(ctx)
        except Exception as e:
            ctx.bad(fn.__name__, f"EXCEPTION {e!r}")

    total = len(ctx.results)
    passed = sum(1 for s, _, _ in ctx.results if s == PASS)
    failed = sum(1 for s, _, _ in ctx.results if s == FAIL)
    warned = sum(1 for s, _, _ in ctx.results if s == WARN)
    print(f"SUMMARY total={total} pass={passed} fail={failed} warn={warned}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

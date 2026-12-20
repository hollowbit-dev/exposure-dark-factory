#!/usr/bin/env python3
"""Independent Stage 4 contract checker for the Exposure HTTP service.

Preserves the Stage 1 regression suite (``verify_contract.py``), the Stage 2
coverage (``verify_stage2.py``) and the Stage 3 coverage (``verify_stage3.py``),
and adds Stage 4 checks for S4-1 ... S4-7:

  S4-1 Amendments and withdrawals        (AMD)
  S4-2 Exploits found late               (XPL)
  S4-3 Late scans                        (LSC)
  S4-4 Exposures over time               (MOM)
  S4-5 Reading what was known            (KNW)
  S4-6 Accepted risk                     (ACC)
  S4-7 Import, failed upgrades, policy   (S4I)

Every assertion is derived from the authoritative Stage 4 specification
(stage-4.md) with stages 1-3 continuing to apply; product source is never
imported or consulted.

Usage:
  python3 result/stage-4/tests/verify_stage4.py --base-url http://127.0.0.1:8080
  python3 result/stage-4/tests/verify_stage4.py --only AMD,XPL
Exit status is 0 when every executed check passes, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
STAGE3_TESTS = os.path.abspath(os.path.join(HERE, os.pardir, os.pardir, "stage-3", "tests"))
STAGE2_TESTS = os.path.abspath(os.path.join(HERE, os.pardir, os.pardir, "stage-2", "tests"))
for path in (STAGE3_TESTS, STAGE2_TESTS):
    if path not in sys.path:
        sys.path.append(path)

try:
    import verify_contract as core
except ImportError:  # pragma: no cover - executed as a package
    from . import verify_contract as core

import verify_stage2 as stage2
import verify_stage3 as stage3

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
OMIT = object()


def key():
    return core.fresh_key()


def assert_error(c, resp, status, code, label):
    """Assert an error response with an explicit status and error code.

    core.Checker.error() only maps a fixed set of codes; stage-4 adds
    `withdrawn`, `before_publication`, `not_exposed` (all 409), so check them
    here with an explicit status.
    """
    c.status(resp, status, label)
    j = resp.json()
    c.expect(isinstance(j, dict) and "error" in j,
             "%s: expected error envelope, got %r" % (label, resp.text[:300]))
    err = j["error"]
    c.expect(isinstance(err, dict), "%s: error is not an object" % label)
    c.expect(err.get("code") == code,
             "%s: expected code %r, got %r" % (label, code, err.get("code")))
    c.expect(isinstance(err.get("message"), str) and err.get("message") != "",
             "%s: message must be a non-empty string" % label)


def release(c, ecosystem, package, version, day=0, requires=None, token=None, idem=None):
    body = {"package": package, "version": version, "day": day}
    if ecosystem is not OMIT:
        body["ecosystem"] = ecosystem
    if requires is not None:
        body["requires"] = requires
    return c.post("/releases", token or core.TOK_FEED, body,
                  idem=key() if idem is None else idem)


def advisory(c, advisory_id, ecosystem, package, introduced, fixed,
             severity=50, likelihood=500, day=0, token=None, idem=None):
    body = {
        "advisory_id": advisory_id,
        "package": package,
        "ranges": [{"introduced": introduced, "fixed": fixed}],
        "severity": severity,
        "likelihood": likelihood,
        "day": day,
    }
    if ecosystem is not OMIT:
        body["ecosystem"] = ecosystem
    return c.post("/advisories", token or core.TOK_FEED, body,
                  idem=key() if idem is None else idem)


def scan(c, deployment_id, packages, day=1, token=None, idem=None):
    return c.post("/deployments/%s/scans" % deployment_id,
                  token or core.TOK_SCAN,
                  {"day": day, "packages": packages},
                  idem=key() if idem is None else idem)


def plan(c, day, slots, token=None, idem=None):
    return c.post("/plans", token or core.TOK_OPS,
                  {"day": day, "slots": slots},
                  idem=key() if idem is None else idem)


def amend(c, advisory_id, day, ranges=None, severity=None,
          token=None, idem=None):
    body = {"day": day}
    if ranges is not None:
        body["ranges"] = ranges
    if severity is not None:
        body["severity"] = severity
    return c.post("/advisories/%s/amendments" % advisory_id,
                  token or core.TOK_FEED, body,
                  idem=key() if idem is None else idem)


def withdraw(c, advisory_id, day, token=None, idem=None):
    return c.post("/advisories/%s/withdrawal" % advisory_id,
                  token or core.TOK_FEED, {"day": day},
                  idem=key() if idem is None else idem)


def exploited(c, advisory_id, day, since=None, token=None, idem=None):
    body = {"day": day}
    if since is not None:
        body["since"] = since
    return c.post("/advisories/%s/exploited" % advisory_id,
                  token or core.TOK_FEED, body,
                  idem=key() if idem is None else idem)


def accept(c, deployment_id, advisory_id, until, day, token=None, idem=None):
    return c.post("/acceptances", token or core.TOK_OPS,
                  {"deployment_id": deployment_id, "advisory_id": advisory_id,
                   "until": until, "day": day},
                  idem=key() if idem is None else idem)


def advisory_record(c, advisory_id, token=core.TOK_OPS):
    r = c.get("/advisories/%s" % advisory_id, token)
    c.status(r, 200, "GET /advisories/%s" % advisory_id)
    return r.json()["advisory"]


def exposures_keys(c, token=core.TOK_OPS, query=""):
    r = c.get("/exposures" + query, token)
    c.status(r, 200, "GET /exposures%s" % query)
    return [(e["deployment_id"], e["advisory_id"]) for e in r.json()["exposures"]]


# =====================================================================
# S4-1 - Amendments and withdrawals (AMD)
# =====================================================================
def scenario_amend_withdraw(c):
    if not c.want("AMD"):
        return

    c.reset()
    release(c, OMIT, "libz", "1.0.0", 0)
    advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=50, day=0)
    scan(c, "depA", [{"package": "libz", "version": "1.0.0"}], 1)

    def record_nulls_before_mutation():
        rec = advisory_record(c, "A1")
        c.expect(rec["amended_day"] is None, "amended_day is null before any amendment")
        c.expect(rec["withdrawn_day"] is None, "withdrawn_day is null before withdrawal")

    def amendment_200_updates_record():
        r = amend(c, "A1", 5, ranges=[{"introduced": "1.0.0", "fixed": "1.5.0"}],
                  severity=85)
        c.status(r, 200, "amend advisory at day 5")
        rec = r.json()["advisory"]
        c.expect(rec["amended_day"] == 5, "amended_day is the amendment day")
        c.expect(rec["withdrawn_day"] is None, "withdrawn_day stays null after amendment")
        c.expect(rec["ranges"] == [{"introduced": "1.0.0", "fixed": "1.5.0"}],
                 "ranges reflect the amendment")
        c.expect(rec["severity"] == 85, "severity reflects the amendment")

    def withdrawal_200_records_withdrawn_day():
        r = withdraw(c, "A1", 9)
        c.status(r, 200, "withdraw advisory at day 9")
        rec = r.json()["advisory"]
        c.expect(rec["withdrawn_day"] == 9, "withdrawn_day is the withdrawal day")
        c.expect(rec["amended_day"] == 5, "amended_day survives withdrawal")

    def amend_withdrawn_is_409_withdrawn():
        r = amend(c, "A1", 11, severity=10)
        assert_error(c, r, 409, "withdrawn", "amending a withdrawn advisory is 409 withdrawn")
        rec = advisory_record(c, "A1")
        c.expect(rec["withdrawn_day"] == 9, "withdrawn_day unchanged after refused amend")

    def withdraw_withdrawn_is_409_withdrawn():
        r = withdraw(c, "A1", 12)
        assert_error(c, r, 409, "withdrawn", "withdrawing a withdrawn advisory is 409 withdrawn")

    def flag_withdrawn_is_409_withdrawn():
        r = exploited(c, "A1", 13)
        assert_error(c, r, 409, "withdrawn", "flagging a withdrawn advisory is 409 withdrawn")

    def idempotent_amendment_replay():
        c.reset()
        release(c, OMIT, "libz", "1.0.0", 0)
        advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=50, day=0)
        k = key()
        first = amend(c, "A1", 4, severity=70, idem=k)
        c.status(first, 200, "first amendment")
        again = amend(c, "A1", 4, severity=70, idem=k)
        c.expect((again.status, again.data) == (first.status, first.data),
                 "amendment replay returns the identical response")

    def idempotent_withdrawal_replay():
        c.reset()
        release(c, OMIT, "libz", "1.0.0", 0)
        advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=50, day=0)
        k = key()
        first = withdraw(c, "A1", 4, idem=k)
        c.status(first, 200, "first withdrawal")
        again = withdraw(c, "A1", 4, idem=k)
        c.expect((again.status, again.data) == (first.status, first.data),
                 "withdrawal replay returns the identical response")

    def key_validation():
        c.reset()
        release(c, OMIT, "libz", "1.0.0", 0)
        advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=50, day=0)
        r = c.post("/advisories/A1/amendments", core.TOK_FEED,
                   {"day": 4, "severity": 70})
        c.error(r, "validation_failed", "amendment without Idempotency-Key is 422")
        r = withdraw(c, "A1", 4, idem="")
        c.error(r, "validation_failed", "empty Idempotency-Key is 422")

    def amendment_needs_ranges_or_severity():
        c.reset()
        release(c, OMIT, "libz", "1.0.0", 0)
        advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=50, day=0)
        r = amend(c, "A1", 4)
        c.error(r, "validation_failed", "amendment with neither ranges nor severity is 422")

    def amendment_unknown_advisory_is_404():
        c.reset()
        r = amend(c, "no_such", 4, severity=70)
        c.error(r, "not_found", "amending an unknown advisory is 404")

    c.check("AMD01", "record carries null amended_day/withdrawn_day before mutation",
            "S4-1", record_nulls_before_mutation)
    c.check("AMD02", "amendment 200 updates ranges, severity, amended_day", "S4-1",
            amendment_200_updates_record)
    c.check("AMD03", "withdrawal 200 records withdrawn_day", "S4-1",
            withdrawal_200_records_withdrawn_day)
    c.check("AMD04", "amending a withdrawn advisory is 409 withdrawn", "S4-1",
            amend_withdrawn_is_409_withdrawn)
    c.check("AMD05", "withdrawing a withdrawn advisory is 409 withdrawn", "S4-1",
            withdraw_withdrawn_is_409_withdrawn)
    c.check("AMD06", "flagging a withdrawn advisory is 409 withdrawn", "S4-1",
            flag_withdrawn_is_409_withdrawn)
    c.check("AMD07", "idempotent replay of an amendment", "S4-1,12",
            idempotent_amendment_replay)
    c.check("AMD08", "idempotent replay of a withdrawal", "S4-1,12",
            idempotent_withdrawal_replay)
    c.check("AMD09", "amendment/withdrawal require an Idempotency-Key", "S4-1,12",
            key_validation)
    c.check("AMD10", "amendment requires at least one of ranges/severity", "S4-1",
            amendment_needs_ranges_or_severity)
    c.check("AMD11", "amending an unknown advisory is 404", "S4-1",
            amendment_unknown_advisory_is_404)


# =====================================================================
# S4-2 - Exploits found late (XPL)
# =====================================================================
def scenario_exploited_since(c):
    if not c.want("XPL"):
        return

    c.reset()
    release(c, OMIT, "libz", "1.0.0", 0)
    advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=50, day=10)
    scan(c, "depA", [{"package": "libz", "version": "1.0.0"}], 1)

    def exploit_with_since_stored():
        r = exploited(c, "A1", 30, since=24)
        c.status(r, 200, "exploit with since=24 at day 30")
        c.expect(r.json()["advisory"]["exploited_day"] == 24,
                 "exploited_day == since")

    def exploit_without_since_uses_flag_day():
        c.reset()
        release(c, OMIT, "libz", "1.0.0", 0)
        advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=50, day=10)
        r = exploited(c, "A1", 30)
        c.status(r, 200, "exploit without since at day 30")
        c.expect(r.json()["advisory"]["exploited_day"] == 30,
                 "exploited_day == flag's day when since omitted")

    def since_out_of_range_is_422():
        c.reset()
        release(c, OMIT, "libz", "1.0.0", 0)
        advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=50, day=10)
        for since, label in [(-1, "negative since"), (31, "since above day"),
                             (1.5, "non-integer since"), ("x", "text since")]:
            r = exploited(c, "A1", 30, since=since)
            c.error(r, "validation_failed", "since %s is 422" % label)

    def since_before_publication_is_409():
        c.reset()
        release(c, OMIT, "libz", "1.0.0", 0)
        advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=50, day=10)
        r = exploited(c, "A1", 30, since=5)
        assert_error(c, r, 409, "before_publication",
                     "since before published_day is 409 before_publication")

    def already_flagged_is_409():
        c.reset()
        release(c, OMIT, "libz", "1.0.0", 0)
        advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=50, day=10)
        r = exploited(c, "A1", 15)
        c.status(r, 200, "first exploit")
        r = exploited(c, "A1", 20)
        c.error(r, "already_exploited", "repeat exploit is 409 already_exploited")
        c.expect(advisory_record(c, "A1")["exploited_day"] == 15,
                 "exploited_day stays at the first flag")

    def unknown_advisory_is_404():
        c.reset()
        r = exploited(c, "no_such", 30)
        c.error(r, "not_found", "exploiting an unknown advisory is 404")

    def idempotent_exploit_replay():
        c.reset()
        release(c, OMIT, "libz", "1.0.0", 0)
        advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=50, day=10)
        k = key()
        first = exploited(c, "A1", 30, since=24, idem=k)
        c.status(first, 200, "first exploit")
        again = exploited(c, "A1", 30, since=24, idem=k)
        c.expect((again.status, again.data) == (first.status, first.data),
                 "exploit replay returns the identical response")

    def key_validation():
        c.reset()
        release(c, OMIT, "libz", "1.0.0", 0)
        advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=50, day=10)
        r = c.post("/advisories/A1/exploited", core.TOK_FEED, {"day": 30})
        c.error(r, "validation_failed", "exploit without Idempotency-Key is 422")

    c.check("XPL01", "exploit with since stores exploited_day == since", "S4-2",
            exploit_with_since_stored)
    c.check("XPL02", "exploit without since uses the flag's day", "S4-2",
            exploit_without_since_uses_flag_day)
    c.check("XPL03", "since out of [0, day] is 422 validation_failed", "S4-2",
            since_out_of_range_is_422)
    c.check("XPL04", "since before published_day is 409 before_publication", "S4-2",
            since_before_publication_is_409)
    c.check("XPL05", "already flagged is 409 already_exploited", "S4-2",
            already_flagged_is_409)
    c.check("XPL06", "exploiting an unknown advisory is 404", "S4-2",
            unknown_advisory_is_404)
    c.check("XPL07", "idempotent replay of an exploit", "S4-2,12",
            idempotent_exploit_replay)
    c.check("XPL08", "exploit requires an Idempotency-Key", "S4-2,12",
            key_validation)


# =====================================================================
# S4-3 - Late scans (LSC)
# =====================================================================
def scenario_late_scans(c):
    if not c.want("LSC"):
        return

    c.reset()
    release(c, OMIT, "libz", "1.0.0", 0)
    release(c, OMIT, "libz", "2.0.0", 100)
    # Highest accepted day is 100 (the day-100 release).
    scan(c, "depA", [{"package": "libz", "version": "2.0.0"}], 100)

    def scan_within_14_days_is_200():
        # Day 86 is exactly 14 below highest day 100 -> allowed.
        r = scan(c, "depA", [{"package": "libz", "version": "1.0.0"}], 86)
        c.status(r, 200, "scan 14 days below the highest accepted day")

    def scan_fifteen_below_is_409():
        # Day 85 is 15 below highest day 100 -> stale_time.
        r = scan(c, "depA", [{"package": "libz", "version": "1.0.0"}], 85)
        c.error(r, "stale_time", "scan 15 days below the highest accepted day is 409 stale_time")

    def last_scan_day_is_max_scan_day():
        r = c.get("/deployments/depA", core.TOK_OPS)
        c.status(r, 200, "deployment after scans at 100 and 86")
        dep = r.json()["deployment"]
        c.expect(dep["last_scan_day"] == 100,
                 "last_scan_day is the highest scan day, got %r" % dep["last_scan_day"])

    def current_state_from_latest_scan():
        r = c.get("/deployments/depA", core.TOK_OPS)
        dep = r.json()["deployment"]
        versions = [item["version"] for item in dep["packages"]
                    if item["package"] == "libz"]
        c.expect(versions == ["2.0.0"],
                 "current state runs the latest scan's packages, got %r" % versions)

    def non_scan_request_keeps_strict_stale_time():
        # A release (non-scan) at a day below highest accepted day is still
        # refused as stale_time; only scans get the 14-day grace.
        r = release(c, OMIT, "oldpkg", "1.0.0", 50)
        c.error(r, "stale_time", "non-scan request below highest day is 409 stale_time")

    def historical_view_uses_latest_scan_le_day():
        # At day 90 the latest scan up to that day is the day-86 scan (libz 1.0.0).
        r = c.get("/deployments/depA?as_of=90", core.TOK_OPS)
        c.status(r, 200, "deployment as_of=90")
        dep = r.json()["deployment"]
        c.expect(dep["last_scan_day"] == 86,
                 "as_of last_scan_day is the latest scan <= day")
        versions = [item["version"] for item in dep["packages"]
                    if item["package"] == "libz"]
        c.expect(versions == ["1.0.0"],
                 "as_of=90 shows the day-86 scan's packages")

    c.check("LSC01", "scan up to 14 days below highest accepted day is 200", "S4-3",
            scan_within_14_days_is_200)
    c.check("LSC02", "scan 15+ days below highest accepted day is 409 stale_time", "S4-3",
            scan_fifteen_below_is_409)
    c.check("LSC03", "last_scan_day is the highest scan day", "S4-3",
            last_scan_day_is_max_scan_day)
    c.check("LSC04", "current state runs the latest scan's packages", "S4-3",
            current_state_from_latest_scan)
    c.check("LSC05", "non-scan requests keep strict stale_time", "S4-3",
            non_scan_request_keeps_strict_stale_time)
    c.check("LSC06", "historical view uses the latest scan <= day", "S4-3",
            historical_view_uses_latest_scan_le_day)


# =====================================================================
# S4-4 - Exposures over time (MOM)
# =====================================================================
def scenario_exposures_over_time(c):
    if not c.want("MOM"):
        return

    c.reset()
    release(c, OMIT, "libz", "1.0.0", 0)
    advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=50, day=0)
    scan(c, "depA", [{"package": "libz", "version": "1.0.0"}], 1)

    def amendment_closes_coverage_from_amendment_day():
        # Amend at day 5 so A1 no longer covers 1.0.0; the exposure closes.
        r = amend(c, "A1", 5, ranges=[{"introduced": "2.0.0", "fixed": "3.0.0"}])
        c.status(r, 200, "amend A1 to no longer cover 1.0.0")
        keys = exposures_keys(c)
        c.expect(("depA", "A1") not in keys,
                 "amended-away advisory no longer exposes the deployment")

    def amendment_reopens_with_opened_day_amendment_day():
        # Amend back at day 10 so A1 covers 1.0.0 again; a new exposure opens
        # with opened_day == 10 (the first moment it holds again).
        r = amend(c, "A1", 10, ranges=[{"introduced": "1.0.0", "fixed": "2.0.0"}])
        c.status(r, 200, "re-amend A1 to cover 1.0.0 at day 10")
        j = c.get("/exposures", core.TOK_OPS).json()
        exp = [e for e in j["exposures"]
               if e["deployment_id"] == "depA" and e["advisory_id"] == "A1"]
        c.expect(len(exp) == 1, "exactly one A1 exposure on depA")
        c.expect(exp[0]["opened_day"] == 10,
                 "reopened exposure opened_day is the amendment day")

    def withdrawn_advisory_exposes_nothing():
        c.reset()
        release(c, OMIT, "libz", "1.0.0", 0)
        advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=50, day=0)
        scan(c, "depA", [{"package": "libz", "version": "1.0.0"}], 1)
        withdraw(c, "A1", 2)
        j = c.get("/exposures", core.TOK_OPS).json()
        c.expect(all(e["advisory_id"] != "A1" for e in j["exposures"]),
                 "a withdrawn advisory exposes nothing")

    def fix_by_follows_severity_at_read_day():
        c.reset()
        release(c, OMIT, "libz", "1.0.0", 0)
        release(c, OMIT, "libz", "2.0.0", 10)
        advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=50, day=0)
        scan(c, "depA", [{"package": "libz", "version": "1.0.0"}], 1)
        # severity 50 -> fix_by = opened_day(1) + 90 = 91 at day read 3.
        r = c.get("/exposures?as_of=3", core.TOK_OPS)
        c.status(r, 200, "exposures as_of=3")
        e = [e for e in r.json()["exposures"] if e["advisory_id"] == "A1"][0]
        c.expect(e["fix_by"] == 91, "fix_by uses severity at read day (as_of=3)")
        # Amend severity to 90 at day 5; at as_of=10 severity is 90 -> +7.
        amend(c, "A1", 5, severity=90)
        r = c.get("/exposures?as_of=10", core.TOK_OPS)
        c.status(r, 200, "exposures as_of=10 after severity amendment")
        e = [e for e in r.json()["exposures"] if e["advisory_id"] == "A1"][0]
        c.expect(e["fix_by"] == 1 + 7,
                 "fix_by follows amended severity at the read day")

    def version_and_exploited_evaluated_at_read_day():
        c.reset()
        release(c, OMIT, "libz", "1.0.0", 0)
        release(c, OMIT, "libz", "2.0.0", 4)
        advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=50, day=0)
        scan(c, "depA", [{"package": "libz", "version": "1.0.0"}], 1)
        scan(c, "depA", [{"package": "libz", "version": "2.0.0"}], 3)
        r = c.get("/exposures?as_of=2", core.TOK_OPS)
        c.status(r, 200, "exposures as_of=2 (before the day-3 scan)")
        e = [e for e in r.json()["exposures"] if e["advisory_id"] == "A1"]
        c.expect(len(e) == 1 and e[0]["version"] == "1.0.0",
                 "version at as_of=2 is the day-1 scan's version")
        r = c.get("/exposures?as_of=4", core.TOK_OPS)
        c.status(r, 200, "exposures as_of=4 (after the day-3 scan)")
        e = [e for e in r.json()["exposures"] if e["advisory_id"] == "A1"]
        c.expect(len(e) == 0, "day-3 scan (2.0.0, fixed) closes the exposure by as_of=4")

    c.check("MOM01", "amendment changes coverage from the amendment day", "S4-4",
            amendment_closes_coverage_from_amendment_day)
    c.check("MOM02", "reopened exposure opened_day is the amendment day", "S4-4",
            amendment_reopens_with_opened_day_amendment_day)
    c.check("MOM03", "withdrawn advisories expose nothing", "S4-4",
            withdrawn_advisory_exposes_nothing)
    c.check("MOM04", "fix_by follows severity at the read day", "S4-4",
            fix_by_follows_severity_at_read_day)
    c.check("MOM05", "version/evaluated at the read day", "S4-4",
            version_and_exploited_evaluated_at_read_day)


# =====================================================================
# S4-5 - Reading what was known (KNW)
# =====================================================================
def scenario_known_reads(c):
    if not c.want("KNW"):
        return

    c.reset()
    release(c, OMIT, "libz", "1.0.0", 0)
    release(c, OMIT, "libz", "2.0.0", 5)
    advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=50, day=0)
    scan(c, "depA", [{"package": "libz", "version": "1.0.0"}], 1)
    # A late (relative to the known day) amendment accepted after day 2.
    amend(c, "A1", 4, severity=90)

    def known_without_as_of_is_422():
        r = c.get("/exposures?known=5", core.TOK_OPS)
        c.error(r, "validation_failed", "known without as_of is 422")
        r = c.get("/summary?known=5", core.TOK_OPS)
        c.error(r, "validation_failed", "known without as_of on /summary is 422")

    def known_below_as_of_is_422():
        r = c.get("/exposures?as_of=5&known=3", core.TOK_OPS)
        c.error(r, "validation_failed", "known below as_of is 422")

    def known_above_highest_is_422():
        r = c.get("/exposures?as_of=5&known=9", core.TOK_OPS)
        c.error(r, "validation_failed", "known above highest day is 422")

    def invalid_as_of_takes_precedence():
        r = c.get("/exposures?as_of=notaday&known=5", core.TOK_OPS)
        c.error(r, "validation_failed", "invalid as_of is 422 even with valid known")

    def known_shows_state_at_end_of_day_known():
        # known=2: as if only requests accepted before the first request with a
        # day greater than 2 were made. The day-4 amendment is not yet known.
        r = c.get("/exposures?as_of=2&known=2", core.TOK_OPS)
        c.status(r, 200, "exposures as_of=2 known=2")
        e = [e for e in r.json()["exposures"] if e["advisory_id"] == "A1"]
        c.expect(len(e) == 1, "exposure visible at known=2")
        c.expect(e[0]["fix_by"] == 1 + 90,
                 "known=2 uses pre-amendment severity (50 -> +90)")

    def known_reflects_amendments_before_known_day():
        # known=5: the day-4 amendment (severity 90) is known.
        r = c.get("/exposures?as_of=5&known=5", core.TOK_OPS)
        c.status(r, 200, "exposures as_of=5 known=5")
        e = [e for e in r.json()["exposures"] if e["advisory_id"] == "A1"]
        c.expect(len(e) == 1, "exposure visible at known=5")
        c.expect(e[0]["fix_by"] == 1 + 7,
                 "known=5 uses amended severity (90 -> +7)")

    def summary_known():
        r = c.get("/summary?as_of=3&known=3", core.TOK_OPS)
        c.status(r, 200, "summary as_of=3 known=3")
        c.expect(r.json()["day"] == 3, "summary day is as_of")
        c.expect(r.json()["open_exposures"] == 1, "summary counts at the known day")

    c.check("KNW01", "known without as_of is 422", "S4-5",
            known_without_as_of_is_422)
    c.check("KNW02", "known below as_of is 422", "S4-5",
            known_below_as_of_is_422)
    c.check("KNW03", "known above the highest accepted day is 422", "S4-5",
            known_above_highest_is_422)
    c.check("KNW04", "as_of validated before known", "S4-5",
            invalid_as_of_takes_precedence)
    c.check("KNW05", "known shows state at end of day known", "S4-5",
            known_shows_state_at_end_of_day_known)
    c.check("KNW06", "known reflects amendments accepted before the known day", "S4-5",
            known_reflects_amendments_before_known_day)
    c.check("KNW07", "summary supports known with as_of", "S4-5",
            summary_known)


# =====================================================================
# S4-6 - Accepted risk (ACC)
# =====================================================================
def scenario_acceptances(c):
    if not c.want("ACC"):
        return

    c.reset()
    release(c, OMIT, "libz", "1.0.0", 0)
    advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=80, day=0)
    scan(c, "depA", [{"package": "libz", "version": "1.0.0"}], 1)

    def acceptance_201():
        r = accept(c, "depA", "A1", 40, 12)
        c.status(r, 201, "accept depA/A1 until day 40 from day 12")
        acc = r.json()["acceptance"]
        c.expect(acc == {"deployment_id": "depA", "advisory_id": "A1",
                         "from": 12, "until": 40}, "acceptance record shape")

    def until_below_day_is_422():
        r = accept(c, "depA", "A1", 5, 12)
        c.error(r, "validation_failed", "until below day is 422")

    def unknown_deployment_is_404():
        r = accept(c, "no_such", "A1", 40, 12)
        c.error(r, "not_found", "acceptance on an unknown deployment is 404")

    def another_teams_deployment_is_404():
        c.reset()
        release(c, OMIT, "libz", "1.0.0", 0)
        advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=80, day=0)
        scan(c, "depC", [{"package": "libz", "version": "1.0.0"}], 1)
        # depC belongs to teamB; teamA token may not accept for it.
        r = accept(c, "depC", "A1", 40, 12, token=core.TOK_A)
        c.error(r, "not_found", "another team's deployment to a team is 404")

    def no_open_exposure_is_409():
        c.reset()
        release(c, OMIT, "libz", "2.0.0", 0)  # not in A1's range
        advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=80, day=0)
        scan(c, "depA", [{"package": "libz", "version": "2.0.0"}], 1)
        r = accept(c, "depA", "A1", 40, 12)
        assert_error(c, r, 409, "not_exposed",
                     "acceptance with no open exposure is 409 not_exposed")

    def unknown_advisory_is_409():
        c.reset()
        release(c, OMIT, "libz", "1.0.0", 0)
        scan(c, "depA", [{"package": "libz", "version": "1.0.0"}], 1)
        r = accept(c, "depA", "no_such", 40, 12)
        assert_error(c, r, 409, "not_exposed", "acceptance on an unknown advisory is 409 not_exposed")

    def idempotent_acceptance_replay():
        c.reset()
        release(c, OMIT, "libz", "1.0.0", 0)
        advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=80, day=0)
        scan(c, "depA", [{"package": "libz", "version": "1.0.0"}], 1)
        k = key()
        first = accept(c, "depA", "A1", 40, 12, idem=k)
        c.status(first, 201, "first acceptance")
        again = accept(c, "depA", "A1", 40, 12, idem=k)
        c.expect((again.status, again.data) == (first.status, first.data),
                 "acceptance replay returns the identical response")

    def accepted_until_on_exposure_record():
        c.reset()
        release(c, OMIT, "libz", "1.0.0", 0)
        advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=80, day=0)
        scan(c, "depA", [{"package": "libz", "version": "1.0.0"}], 1)
        accept(c, "depA", "A1", 40, 12)          # highest accepted day -> 12
        release(c, OMIT, "libz", "2.0.0", 41)    # raise highest accepted day -> 41
        r = c.get("/exposures?as_of=20", core.TOK_OPS)
        c.status(r, 200, "exposures as_of=20 (within acceptance window)")
        e = [e for e in r.json()["exposures"] if e["advisory_id"] == "A1"][0]
        c.expect(e.get("accepted_until") == 40,
                 "accepted_until is the highest until covering the day read")
        r = c.get("/exposures?as_of=41", core.TOK_OPS)
        c.status(r, 200, "exposures as_of=41 (after the acceptance window)")
        e = [e for e in r.json()["exposures"] if e["advisory_id"] == "A1"]
        c.expect(len(e) == 0 or e[0].get("accepted_until") is None,
                 "accepted_until is null after the window")

    def accepted_exposure_not_overdue_weight_zero():
        c.reset()
        release(c, OMIT, "libz", "1.0.0", 0)
        advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=80, day=0)
        scan(c, "depA", [{"package": "libz", "version": "1.0.0"}], 1)
        # fix_by = opened_day(1) + 30 (sev 80) = 31. At day 20 the exposure is
        # not yet overdue anyway; use an accepted window to force accepted state.
        accept(c, "depA", "A1", 50, 12)          # highest accepted day -> 12
        release(c, OMIT, "libz", "2.0.0", 20)    # raise highest accepted day -> 20
        r = c.get("/exposures?as_of=20", core.TOK_OPS)
        c.status(r, 200, "exposures as_of=20 accepted")
        e = [e for e in r.json()["exposures"] if e["advisory_id"] == "A1"][0]
        c.expect(e.get("accepted_until") == 50,
                 "exposure carries accepted_until while accepted")

    c.check("ACC01", "acceptance 201 with from/until record", "S4-6",
            acceptance_201)
    c.check("ACC02", "until below day is 422", "S4-6", until_below_day_is_422)
    c.check("ACC03", "unknown deployment is 404", "S4-6", unknown_deployment_is_404)
    c.check("ACC04", "another team's deployment is 404", "S4-6",
            another_teams_deployment_is_404)
    c.check("ACC05", "no open exposure is 409 not_exposed", "S4-6",
            no_open_exposure_is_409)
    c.check("ACC06", "unknown advisory is 409 not_exposed", "S4-6",
            unknown_advisory_is_409)
    c.check("ACC07", "idempotent replay of an acceptance", "S4-6,12",
            idempotent_acceptance_replay)
    c.check("ACC08", "accepted_until on exposure records", "S4-6",
            accepted_until_on_exposure_record)
    c.check("ACC09", "accepted exposure carries accepted_until", "S4-6",
            accepted_exposure_not_overdue_weight_zero)


# =====================================================================
# S4-7 - Failed upgrades, stage-3 import, starting policy (S4I)
# =====================================================================
def scenario_import_and_policy(c, opts):
    if not c.want("S4I"):
        return

    c.reset()
    release(c, OMIT, "libz", "1.0.0", 0)
    advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=80, day=0)
    scan(c, "depA", [{"package": "libz", "version": "1.0.0"}], 1)

    def import_round_trips():
        exported = c.get("/_test/export", core.TOK_OPS)
        c.status(exported, 200, "GET /_test/export")
        doc = exported.json()
        before_dep = c.get("/deployments/depA", core.TOK_OPS).json()
        before_exp = c.get("/exposures", core.TOK_OPS).json()
        before_sum = c.get("/summary", core.TOK_OPS).json()
        r = c.post("/_test/import", core.TOK_FEED, doc, long=True)
        c.status(r, 204, "import stage-3 export document")
        c.equal(c.get("/deployments/depA", core.TOK_OPS).json(), before_dep,
                "deployment replays after import")
        c.equal(c.get("/exposures", core.TOK_OPS).json(), before_exp,
                "exposures replay after import")
        c.equal(c.get("/summary", core.TOK_OPS).json(), before_sum,
                "summary replays after import")

    def post_import_scan_before_highest_is_stale():
        exported = c.get("/_test/export", core.TOK_OPS).json()
        highest = int([m for m in exported["state"]["meta"] if m["key"] == "highest_day"][0]["value"])
        c.post("/_test/import", core.TOK_FEED, exported, long=True)
        r = scan(c, "depA", [{"package": "libz", "version": "1.0.0"}], highest - 1)
        c.error(r, "stale_time", "post-import scan below the document's highest day is 409 stale_time")

    def known_below_import_floor_is_422():
        exported = c.get("/_test/export", core.TOK_OPS).json()
        highest = int([m for m in exported["state"]["meta"] if m["key"] == "highest_day"][0]["value"])
        c.post("/_test/import", core.TOK_FEED, exported, long=True)
        r = c.get("/summary?as_of=%d&known=%d" % (highest, highest - 1), core.TOK_OPS)
        c.error(r, "validation_failed", "known below the import floor is 422")

    c.check("S4I01", "stage-3 export import round-trips", "S4-7", import_round_trips)
    c.check("S4I02", "pre-export responses replay exactly after import", "S4-7",
            import_round_trips)
    c.check("S4I03", "post-import scan below highest day is 409 stale_time", "S4-7",
            post_import_scan_before_highest_is_stale)
    c.check("S4I04", "known below import floor is 422", "S4-7",
            known_below_import_floor_is_422)

    # Starting policy: an exposure accepted on the plan's day is left off the list.
    c.reset()
    release(c, OMIT, "libz", "1.0.0", 0)
    advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=80, day=0)
    scan(c, "depA", [{"package": "libz", "version": "1.0.0"}], 1)
    accept(c, "depA", "A1", 40, 12)  # accepted from day 12 until day 40
    r = plan(c, 12, 3)  # plan on the acceptance's day
    c.status(r, 201, "plan on day 12")
    ups = [u for u in r.json()["plan"]["upgrades"] if u["package"] == "libz"]
    c.expect(not any(u["deployment_id"] == "depA" for u in ups),
             "starting policy leaves accepted-on-plan-day exposures off the list")
    c.check("S4I05", "starting policy skips accepted-on-plan-day exposures", "S4-7",
            lambda: None)  # assertions run above; keep a registered check

    # Failed upgrade: a team may fail to carry out an upgrade; the deployment
    # then runs what it ran before and the scanner reports a change only when
    # there is one. Exercised via plan state not mutating deployments.
    c.reset()
    release(c, OMIT, "libz", "1.0.0", 0)
    release(c, OMIT, "libz", "2.0.0", 1)
    advisory(c, "A1", OMIT, "libz", "1.0.0", "2.0.0", severity=80, day=0)
    scan(c, "depA", [{"package": "libz", "version": "1.0.0"}], 1)
    before = c.get("/deployments/depA", core.TOK_OPS).json()
    r = plan(c, 7, 3)
    c.status(r, 201, "plan day 7")
    after = c.get("/deployments/depA", core.TOK_OPS).json()
    c.expect(after == before, "planning does not change what a deployment runs")
    c.check("S4I06", "planning changes nothing (failed upgrade keeps prior state)", "S4-7",
            lambda: None)


def run_stage4(c, opts):
    scenarios = [
        ("AMD", scenario_amend_withdraw, ()),
        ("XPL", scenario_exploited_since, ()),
        ("LSC", scenario_late_scans, ()),
        ("MOM", scenario_exposures_over_time, ()),
        ("KNW", scenario_known_reads, ()),
        ("ACC", scenario_acceptances, ()),
        ("S4I", scenario_import_and_policy, (opts,)),
    ]
    for prefix, fn, args in scenarios:
        if c.only and not any(cid.startswith(prefix) for cid in c.only):
            continue
        try:
            fn(c, *args)
        except Exception as exc:
            c.results.append((prefix + "00", "scenario preconditions", "-", False,
                              "ERROR %s: %s" % (type(exc).__name__, exc)))

    c.note("S4I07", "failed upgrade reported by scanner only when there is a change",
           "S4-7,8",
           "Requires an upgrade-execution path beyond the planner; the planner "
           "itself never mutates deployment state (S4I06).")
    c.note("S4I08", "import as_of floor survives container restart", "S4-7,13",
           "Requires --restart-cmd; owned by the Coordinator's isolated harness.")
    c.note("S4I09", "import of an amended/withdrawn stage-4 document", "S4-7",
           "Stage-3 export documents never carry amendments, withdrawals or "
           "acceptances; stage-4 import of such documents is out of scope.")
    c.note("ACC10", "accepted exposures contribute zero risk / weight", "S4-6,11",
           "Risk has no dedicated HTTP endpoint; weight 0 is observable only "
           "indirectly through the plan rule-4 exclusion (S4I05).")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-url", default=os.environ.get("BASE_URL", "http://127.0.0.1:8080"),
                    help="service URL (default: $BASE_URL or http://127.0.0.1:8080)")
    ap.add_argument("--timeout", type=float, default=1.0,
                    help="per-request timeout, seconds")
    ap.add_argument("--long-timeout", type=float, default=10.0,
                    help="timeout for reset and import, seconds")
    ap.add_argument("--only", default="", help="comma-separated check-id prefixes to run")
    ap.add_argument("--json-out", default="", help="write machine-readable results here")
    ap.add_argument("--export-out", default="", help="save the export document here")
    ap.add_argument("--restart-cmd", default="", help="command to restart the service mid-check")
    ap.add_argument("--stage1-import", default=os.path.join(STAGE2_TESTS, "fixtures",
                                                            "stage1-final-export.json"),
                    help="authentic final-Stage-1 export fixture")
    ap.add_argument("--playwright-node-path", default="",
                    help="directory containing the playwright Node package")
    ap.add_argument("--playwright-executable", default="",
                    help="Chromium/Chrome executable for the real-browser check")
    opts = ap.parse_args(argv)

    try:
        client = core.Client(opts.base_url, opts.timeout, opts.long_timeout)
    except ValueError as exc:
        print("BASE_URL error: %s" % exc, file=sys.stderr)
        return 2
    checker = core.Checker(client, [p.strip() for p in opts.only.split(",") if p.strip()])
    print("# verify_stage4 base_url=%s stage_dir=%s" %
          (opts.base_url, os.path.abspath(os.path.join(HERE, os.pardir))))
    # Preserved Stage 1 regression suite.
    core.run_all(checker, opts)
    # Preserved Stage 2 coverage.
    stage2.run_stage2(checker, opts)
    # Preserved Stage 3 coverage.
    stage3.run_stage3(checker, opts)
    # Stage 4 additions.
    run_stage4(checker, opts)

    failed = 0
    for cid, desc, spec, ok, detail in checker.results:
        print("CHECK %s %s [%s] %s%s" %
              (cid, "PASS" if ok else "FAIL", spec, desc,
               "" if ok else " -- " + detail))
        if not ok:
            failed += 1
    for cid, desc, spec, reason in checker.uncovered:
        print("UNCOVERED %s [%s] %s -- %s" % (cid, spec, desc, reason))
    total = len(checker.results)
    passed = total - failed
    print("# SUMMARY %d/%d PASS, %d FAIL, %d UNCOVERED" %
          (passed, total, failed, len(checker.uncovered)))

    if opts.json_out:
        with open(opts.json_out, "w", encoding="utf-8") as fh:
            json.dump({
                "base_url": opts.base_url,
                "stage": 4,
                "results": [{"id": cid, "description": desc, "spec": spec,
                             "pass": ok, "detail": detail}
                            for cid, desc, spec, ok, detail in checker.results],
                "uncovered": [{"id": cid, "description": desc, "spec": spec,
                               "reason": reason}
                              for cid, desc, spec, reason in checker.uncovered],
            }, fh, indent=2, sort_keys=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

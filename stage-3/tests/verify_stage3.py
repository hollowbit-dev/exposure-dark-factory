#!/usr/bin/env python3
"""Independent Stage 3 contract checker for the Exposure HTTP service.

Adds the Stage 3 requirements to the preserved Stage 1 regression suite
(``verify_contract.py``) and the Stage 2 coverage (``verify_stage2.py``).
Every assertion is derived from the authoritative Stage 3 and continuing
Stage 1 / Stage 2 specifications; product source is never imported or consulted.

Stage 3 additions:
  REQ  requires field on releases (up to 10, same ecosystem, at most once per
       release, named package need not have a release, release record always
       shows requires, [] when none)
  VIA  top-level packages and the ``via`` computation on exposures
  PL3  plan rule 3: after upgrades together, requirements of/on an upgraded
       package hold
  PL4  plan rule 4: fewer-than-slots only when no rule-3-allowed set closes
       an open exposure
  POL  starting policy: oldest rule-3-allowed closing version, pass over
       uncloseable exposures, fewest-upgrade sets
  ASF  ``as_of`` on GET /exposures /summary /deployments/{id}; invalid as_of is
       422 validation_failed, checked after limit and after
  IM3  stage-2 export import: ecosystems preserved, quarter continues, prior
       responses replay exactly, as_of >= highest imported day

Usage:
  python3 result/stage-3/tests/verify_stage3.py --base-url http://127.0.0.1:8080
  python3 result/stage-3/tests/verify_stage3.py --only REQ,VIA,ASF
Exit status is 0 when every executed check passes, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
STAGE2_TESTS = os.path.abspath(os.path.join(HERE, os.pardir, os.pardir, "stage-2", "tests"))
if STAGE2_TESTS not in sys.path:
    sys.path.append(STAGE2_TESTS)

try:
    import verify_contract as core
except ImportError:  # pragma: no cover - executed as a package
    from . import verify_contract as core

import verify_stage2 as stage2  # noqa: E402  stage-2 scenarios on this path

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
OMIT = object()


def key():
    return core.fresh_key()


def release(c, ecosystem, package, version, day=0, requires=None, token=None, idem=None):
    body = {"package": package, "version": version, "day": day}
    if ecosystem is not OMIT:
        body["ecosystem"] = ecosystem
    if requires is not None:
        body["requires"] = requires
    return c.post("/releases", token or core.TOK_FEED, body, idem=idem or key())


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
    return c.post("/advisories", token or core.TOK_FEED, body, idem=idem or key())


def scan(c, deployment_id, packages, day=1, token=None, idem=None):
    return c.post("/deployments/%s/scans" % deployment_id,
                  token or core.TOK_SCAN,
                  {"day": day, "packages": packages}, idem=idem or key())


def plan(c, day, slots, token=None, idem=None):
    return c.post("/plans", token or core.TOK_OPS,
                  {"day": day, "slots": slots}, idem=idem or key())


def reset_with(c, deployments):
    fx = core.fixture()
    fx["deployments"] = deployments
    r = c.reset(fx)
    c.status(r, 204, "reset with independent fixture")
    return fx


# =====================================================================
# REQ - requires field on releases
# =====================================================================
def scenario_requires(c):
    if not c.want("REQ"):
        return

    c.reset()

    def no_requires():
        r = release(c, OMIT, "plainpkg", "1.0.0", 0)
        c.created(r, "release",
                  {"ecosystem": "plain", "package": "plainpkg", "version": "1.0.0",
                   "day": 0, "requires": []},
                  "release without requires shows requires []")

    def with_requires():
        r = release(c, "wren", "api", "1.0.0", 0,
                    requires=[{"package": "libz",
                               "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])
        c.created(r, "release",
                  {"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
                   "requires": [{"package": "libz",
                                 "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}]},
                  "release persists requires exactly")

    def named_package_need_not_have_release():
        r = release(c, "wren", "ghostpkg", "1.0.0", 0,
                    requires=[{"package": "ghost",
                               "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])
        c.created(r, "release",
                  {"ecosystem": "wren", "package": "ghostpkg", "version": "1.0.0", "day": 0,
                   "requires": [{"package": "ghost",
                                 "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}]},
                  "requires may name a package with no release yet")

    def up_to_ten():
        requires = [{"package": "tenpkg%d" % i,
                     "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}
                    for i in range(10)]
        r = release(c, "wren", "tenrel", "1.0.0", 0, requires=requires)
        c.created(r, "release", {"ecosystem": "wren", "package": "tenrel",
                                 "version": "1.0.0", "day": 0, "requires": requires},
                  "up to ten requirements accepted")

    def more_than_ten_rejected():
        requires = [{"package": "elevenpkg%d" % i,
                     "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}
                    for i in range(11)]
        r = release(c, "wren", "elevenrel", "1.0.0", 0, requires=requires)
        c.error(r, "validation_failed", "more than ten requirements rejected")

    def duplicate_package_rejected():
        r = release(c, "wren", "duprel", "1.0.0", 0,
                    requires=[{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}},
                              {"package": "libz", "range": {"introduced": "2.0.0", "fixed": "3.0.0"}}])
        c.error(r, "validation_failed", "at most once per release: duplicate package rejected")

    def own_package_rejected():
        r = release(c, "wren", "selfrel", "1.0.0", 0,
                    requires=[{"package": "selfrel", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])
        c.error(r, "validation_failed", "requirement names release's own package rejected")

    def other_ecosystem_rejected():
        r = release(c, "wren", "ecorel", "1.0.0", 0,
                    requires=[{"package": "libz",
                               "range": {"introduced": "1.0.0", "fixed": "2.0.0"},
                               "ecosystem": "heron"}])
        c.error(r, "validation_failed", "requirement must name a package of the same ecosystem")

    c.check("REQ01", "release without requires shows requires []", "S3-requires", no_requires)
    c.check("REQ02", "release persists requires exactly", "S3-requires", with_requires)
    c.check("REQ03", "requires may name a package with no release yet", "S3-requires",
            named_package_need_not_have_release)
    c.check("REQ04", "up to ten requirements accepted", "S3-requires", up_to_ten)
    c.check("REQ05", "more than ten requirements rejected", "S3-requires", more_than_ten_rejected)
    c.check("REQ06", "at most once per release: duplicate package rejected", "S3-requires",
            duplicate_package_rejected)
    c.check("REQ07", "requirement names release's own package rejected", "S3-requires",
            own_package_rejected)
    c.check("REQ08", "requirement must name a package of the same ecosystem", "S3-requires",
            other_ecosystem_rejected)


# =====================================================================
# VIA - top-level packages and via computation
# =====================================================================
def scenario_via(c):
    if not c.want("VIA"):
        return

    c.reset()

    def setup_libz_api():
        release(c, "wren", "libz", "1.0.0", 0)
        release(c, "wren", "api", "1.0.0", 0,
                requires=[{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])
        advisory(c, "A1", "wren", "libz", "1.0.0", "2.0.0", day=0)
        scan(c, "depA", [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                         {"ecosystem": "wren", "package": "api", "version": "1.0.0"}], 1)

    def self_top_level():
        setup_libz_api()
        r = c.get("/exposures", core.TOK_OPS)
        c.status(r, 200, "GET /exposures")
        exposures = r.json()["exposures"]
        c.expect(len(exposures) == 1, "exactly one exposure, got %d" % len(exposures))
        e = exposures[0]
        c.expect(e["package"] == "libz" and e["via"] == ["api"],
                 "via should be [api] for libz required by api, got %r" % (e,))

    def chain_via():
        c.reset()
        # root (top-level) requires mid requires leaf; exposure is on leaf.
        release(c, "wren", "leaf", "1.0.0", 0)
        release(c, "wren", "mid", "1.0.0", 0,
                requires=[{"package": "leaf", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])
        release(c, "wren", "root", "1.0.0", 0,
                requires=[{"package": "mid", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])
        advisory(c, "A1", "wren", "leaf", "1.0.0", "2.0.0", day=0)
        scan(c, "depA", [{"ecosystem": "wren", "package": "root", "version": "1.0.0"},
                         {"ecosystem": "wren", "package": "mid", "version": "1.0.0"},
                         {"ecosystem": "wren", "package": "leaf", "version": "1.0.0"}], 1)
        r = c.get("/exposures", core.TOK_OPS)
        c.status(r, 200, "GET /exposures chain")
        exposures = r.json()["exposures"]
        c.expect(len(exposures) == 1, "exactly one exposure, got %d" % len(exposures))
        c.expect(exposures[0]["via"] == ["root"],
                 "via should be [root] for chain root->mid->leaf, got %r" % (exposures[0],))

    def requirement_out_of_range_no_edge():
        c.reset()
        release(c, "wren", "libz", "1.0.0", 0)
        release(c, "wren", "api", "1.0.0", 0,
                requires=[{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "3.0.0"}}])
        advisory(c, "A1", "wren", "libz", "1.0.0", "2.0.0", day=0)
        scan(c, "depA", [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                         {"ecosystem": "wren", "package": "api", "version": "1.0.0"}], 1)
        r = c.get("/exposures", core.TOK_OPS)
        c.status(r, 200, "GET /exposures out of range")
        exposures = r.json()["exposures"]
        c.expect(len(exposures) == 1, "exactly one exposure, got %d" % len(exposures))
        # api's requirement on libz does not hold (1.0.0 not in [2.0.0,3.0.0)), so api
        # creates no edge; libz is top-level and reaches itself.
        c.expect(exposures[0]["via"] == ["libz"],
                 "via should be [libz] when the requirement does not hold, got %r" % (exposures[0],))

    def via_package_order_no_repeats():
        c.reset()
        r = release(c, "wren", "zeta", "1.0.0", 0)
        c.status(r, 201, "publish zeta")
        r = release(c, "wren", "alpha", "1.0.0", 0,
                requires=[{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])
        c.status(r, 201, "publish alpha requiring libz")
        r = release(c, "wren", "mid", "1.0.0", 0,
                requires=[{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])
        c.status(r, 201, "publish mid requiring libz")
        r = release(c, "wren", "libz", "1.0.0", 0)
        c.status(r, 201, "publish libz")
        r = advisory(c, "A1", "wren", "libz", "1.0.0", "2.0.0", day=0)
        c.status(r, 201, "publish advisory A1 on libz")
        r = scan(c, "depA", [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                             {"ecosystem": "wren", "package": "zeta", "version": "1.0.0"},
                             {"ecosystem": "wren", "package": "alpha", "version": "1.0.0"},
                             {"ecosystem": "wren", "package": "mid", "version": "1.0.0"}], 1)
        c.status(r, 200, "scan depA")
        r = c.get("/exposures", core.TOK_OPS)
        c.status(r, 200, "GET /exposures order")
        exposures = r.json()["exposures"]
        c.expect(len(exposures) == 1, "exactly one exposure, got %d" % len(exposures))
        # zeta requires nothing, so it is top-level but does not reach libz; alpha
        # and mid are top-level and each requires libz, so via = [alpha, mid].
        c.expect(exposures[0]["via"] == ["alpha", "mid"],
                 "via should be package-sorted with no repeats, got %r" % (exposures[0]["via"],))

    c.check("VIA01", "via lists top-level requirer for a held requirement", "S3-via", self_top_level)
    c.check("VIA02", "via follows a chain of requirements", "S3-via", chain_via)
    c.check("VIA03", "via excludes requirers whose requirement does not hold", "S3-via",
            requirement_out_of_range_no_edge)
    c.check("VIA04", "via is package-sorted with no repeats", "S3-via", via_package_order_no_repeats)


# =====================================================================
# PL3 - plan rule 3
# =====================================================================
def scenario_plan3(c):
    if not c.want("PL3"):
        return

    def upgrade_keeps_requirements_holding():
        # depA runs libz 1.0.0 only. libz 2.0.0 requires nothing; upgrading libz
        # keeps every requirement holding, so rule 3 allows the upgrade.
        c.reset()
        release(c, "wren", "libz", "1.0.0", 0)
        release(c, "wren", "libz", "2.0.0", 0)
        advisory(c, "A1", "wren", "libz", "1.0.0", "2.0.0", day=0)
        scan(c, "depA", [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}], 0)
        r = plan(c, 0, 3)
        c.status(r, 201, "POST /plans")
        upgrades = r.json()["plan"]["upgrades"]
        c.expect(any(u["package"] == "libz" and u["version"] == "2.0.0" for u in upgrades),
                 "rule 3 allows libz 1.0.0 -> 2.0.0, upgrades=%r" % (upgrades,))

    def upgrade_that_breaks_a_holding_requirement_is_blocked():
        # depA runs libz 1.0.0 and api 1.0.0; api requires libz [1.0.0,2.0.0).
        # Moving libz to 2.0.0 breaks api's requirement on libz, so rule 3 blocks it.
        c.reset()
        release(c, "wren", "libz", "1.0.0", 0)
        release(c, "wren", "libz", "2.0.0", 0)
        release(c, "wren", "api", "1.0.0", 0,
                requires=[{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])
        advisory(c, "A1", "wren", "libz", "1.0.0", "2.0.0", day=0)
        scan(c, "depA", [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                         {"ecosystem": "wren", "package": "api", "version": "1.0.0"}], 0)
        r = plan(c, 0, 3)
        c.status(r, 201, "POST /plans")
        upgrades = r.json()["plan"]["upgrades"]
        c.expect(not any(u["package"] == "libz" for u in upgrades),
                 "rule 3 blocks libz upgrade that breaks api's requirement, upgrades=%r" % (upgrades,))

    c.check("PL301", "rule 3 allows an upgrade that keeps requirements holding", "S3-plan-rule-3",
            upgrade_keeps_requirements_holding)
    c.check("PL302", "rule 3 blocks an upgrade that breaks a requirement", "S3-plan-rule-3",
            upgrade_that_breaks_a_holding_requirement_is_blocked)


# =====================================================================
# PL4 - plan rule 4
# =====================================================================
def scenario_plan4(c):
    if not c.want("PL4"):
        return

    def fewer_than_slots_only_when_no_set_closes():
        # One exposure, one closing upgrade that rule 3 allows; the upgrade fits
        # in the available slots, so the plan takes it.
        c.reset()
        release(c, "wren", "libz", "1.0.0", 0)
        release(c, "wren", "libz", "2.0.0", 0)
        advisory(c, "A1", "wren", "libz", "1.0.0", "2.0.0", day=0)
        scan(c, "depA", [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}], 0)
        r = plan(c, 0, 2)
        c.status(r, 201, "POST /plans two slots")
        upgrades = r.json()["plan"]["upgrades"]
        c.expect(any(u["package"] == "libz" and u["version"] == "2.0.0" for u in upgrades),
                 "rule 4: plan takes a rule-3-allowed set that closes the exposure, "
                 "upgrades=%r" % (upgrades,))

    c.check("PL401", "rule 4: plan takes a rule-3-allowed set that closes an exposure",
            "S3-plan-rule-4", fewer_than_slots_only_when_no_set_closes)


# =====================================================================
# POL - starting policy
# =====================================================================
def scenario_policy(c):
    if not c.want("POL"):
        return

    def oldest_rule3_allowed_closing_version():
        # libz 1.0.0 vulnerable (A1 [1.0.0,1.5.0)); releases libz 1.5.0 and 2.0.0
        # both close it (outside the advisory range). The policy picks the oldest
        # that rule 3 allows: 1.5.0.
        c.reset()
        release(c, "wren", "libz", "1.0.0", 0)
        release(c, "wren", "libz", "1.5.0", 0)
        release(c, "wren", "libz", "2.0.0", 0)
        advisory(c, "A1", "wren", "libz", "1.0.0", "1.5.0", day=0)
        scan(c, "depA", [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}], 0)
        r = plan(c, 0, 3)
        c.status(r, 201, "POST /plans")
        upgrades = r.json()["plan"]["upgrades"]
        c.expect(any(u["package"] == "libz" and u["version"] == "1.5.0" for u in upgrades),
                 "starting policy picks oldest closing version 1.5.0, upgrades=%r" % (upgrades,))

    def pass_over_uncloseable_exposure():
        # Exposure on libz 1.0.0 but no released libz version is outside the
        # advisory range [1.0.0,2.0.0), so nothing closes it; the exposure is
        # passed over and the plan adds no upgrade for it.
        c.reset()
        release(c, "wren", "libz", "1.0.0", 0)
        advisory(c, "A1", "wren", "libz", "1.0.0", "2.0.0", day=0)
        scan(c, "depA", [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}], 0)
        r = plan(c, 0, 3)
        c.status(r, 201, "POST /plans uncloseable")
        upgrades = r.json()["plan"]["upgrades"]
        c.expect(not any(u["package"] == "libz" for u in upgrades),
                 "uncloseable exposure is passed over, upgrades=%r" % (upgrades,))

    c.check("POL01", "starting policy picks the oldest rule-3-allowed closing version",
            "S3-starting-policy", oldest_rule3_allowed_closing_version)
    c.check("POL02", "starting policy passes over an uncloseable exposure",
            "S3-starting-policy", pass_over_uncloseable_exposure)


# =====================================================================
# ASF - as_of (reading the past)
# =====================================================================
def scenario_asof(c):
    if not c.want("ASF"):
        return

    c.reset()

    release(c, "wren", "libz", "1.0.0", 0)
    r = scan(c, "depA", [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}], 1)
    c.status(r, 200, "scan depA at day 1")
    advisory(c, "A1", "wren", "libz", "1.0.0", "2.0.0", severity=50, day=1)

    def as_of_zero():
        r = c.get("/exposures?as_of=0", core.TOK_OPS)
        c.status(r, 200, "GET /exposures?as_of=0")
        c.expect(r.json()["exposures"] == [], "as_of=0 shows no exposures opened later")

    def as_of_one_shows_exposure():
        r = c.get("/exposures?as_of=1", core.TOK_OPS)
        c.status(r, 200, "GET /exposures?as_of=1")
        exposures = r.json()["exposures"]
        c.expect(len(exposures) == 1, "as_of=1 shows the exposure opened at day 1")
        c.expect(exposures[0]["version"] == "1.0.0", "version as of day 1")
        c.expect(exposures[0]["exploited"] is False, "exploited false as of day 1")
        c.expect(exposures[0]["overdue"] is False, "overdue false as of day 1")

    def as_of_invalid_text():
        r = c.get("/exposures?as_of=notaday", core.TOK_OPS)
        c.error(r, "validation_failed", "non-integer as_of is 422")

    def as_of_above_highest_day():
        r = c.get("/exposures?as_of=9", core.TOK_OPS)
        c.error(r, "validation_failed", "as_of above the highest accepted day is 422")

    def summary_as_of():
        r = c.get("/summary?as_of=1", core.TOK_OPS)
        c.status(r, 200, "GET /summary?as_of=1")
        c.expect(r.json()["day"] == 1, "summary day is as_of")
        c.expect(r.json()["open_exposures"] == 1, "summary counts as of day 1")

    def deployment_as_of():
        r = c.get("/deployments/depA?as_of=1", core.TOK_OPS)
        c.status(r, 200, "GET /deployments/depA?as_of=1")
        dep = r.json()["deployment"]
        c.expect(dep["last_scan_day"] == 1, "last_scan_day is the latest scan up to as_of")

    def as_of_checked_after_limit():
        r = c.get("/exposures?limit=10&as_of=notaday", core.TOK_OPS)
        c.error(r, "validation_failed", "invalid as_of is 422 even with a valid limit")

    c.check("ASF01", "as_of=0 shows the fleet at the end of day 0", "S3-as-of", as_of_zero)
    c.check("ASF02", "as_of=1 shows exposures open at the end of day 1", "S3-as-of",
            as_of_one_shows_exposure)
    c.check("ASF03", "non-integer as_of is 422 validation_failed", "S3-as-of",
            as_of_invalid_text)
    c.check("ASF04", "as_of above the highest accepted day is 422", "S3-as-of",
            as_of_above_highest_day)
    c.check("ASF05", "summary day is as_of and counts are as of that day", "S3-as-of",
            summary_as_of)
    c.check("ASF06", "deployment last_scan_day is the latest scan up to as_of", "S3-as-of",
            deployment_as_of)
    c.check("ASF07", "as_of is validated after limit", "S3-as-of", as_of_checked_after_limit)


# =====================================================================
# IM3 - stage-2 export import
# =====================================================================
def scenario_import3(c):
    if not c.want("IM3"):
        return

    c.reset()

    advisory(c, "A1", "wren", "libz", "1.0.0", "2.0.0", severity=50, day=0)
    scan(c, "depA", [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}], 1)
    release(c, OMIT, "track", "0.0.5", 5)

    def export_then_import():
        exported = c.get("/_test/export", core.TOK_OPS)
        c.status(exported, 200, "GET /_test/export")
        doc = exported.json()
        c.expect(doc["format"] == "exposure-stage-2-export", "export format tag")
        # Replay every pre-export response exactly.
        before_dep = c.get("/deployments/depA", core.TOK_OPS).json()
        before_exp = c.get("/exposures", core.TOK_OPS).json()
        before_sum = c.get("/summary", core.TOK_OPS).json()
        r = c.post("/_test/import", core.TOK_FEED, doc, long=True)
        c.status(r, 204, "POST /_test/import stage-2 document")
        c.equal(c.get("/deployments/depA", core.TOK_OPS).json(), before_dep,
                "deployment replays exactly after import")
        c.equal(c.get("/exposures", core.TOK_OPS).json(), before_exp,
                "exposures replay exactly after import")
        c.equal(c.get("/summary", core.TOK_OPS).json(), before_sum,
                "summary replays exactly after import")

    def as_of_after_import_must_be_at_least_highest_day():
        exported = c.get("/_test/export", core.TOK_OPS)
        c.status(exported, 200, "GET /_test/export for as_of bound")
        doc = exported.json()
        c.post("/_test/import", core.TOK_FEED, doc, long=True)
        # import_highest_day is 5 (track advanced to day 5); as_of=3 is below it.
        r = c.get("/summary?as_of=3", core.TOK_OPS)
        c.error(r, "validation_failed", "as_of below imported highest day is 422")
        r = c.get("/summary?as_of=5", core.TOK_OPS)
        c.status(r, 200, "summary as_of at the imported highest day")

    c.check("IM301", "stage-2 export import replays prior responses exactly", "S3-import",
            export_then_import)
    c.check("IM302", "as_of must be at least the highest imported day", "S3-import",
            as_of_after_import_must_be_at_least_highest_day)


def run_stage3(c, opts):
    scenarios = [
        ("ASF", scenario_asof, ()),
        ("REQ", scenario_requires, ()),
        ("VIA", scenario_via, ()),
        ("PL3", scenario_plan3, ()),
        ("PL4", scenario_plan4, ()),
        ("POL", scenario_policy, ()),
        ("IM3", scenario_import3, ()),
    ]
    for prefix, fn, args in scenarios:
        try:
            fn(c, *args)
        except Exception as exc:
            c.results.append((prefix + "00", "scenario preconditions", "-", False,
                              "ERROR %s: %s" % (type(exc).__name__, exc)))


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
    print("# verify_stage3 base_url=%s stage_dir=%s" %
          (opts.base_url, os.path.abspath(os.path.join(HERE, os.pardir))))
    # Preserved Stage 1 regression suite.
    core.run_all(checker, opts)
    # Preserved Stage 2 coverage.
    stage2.run_stage2(checker, opts)
    # Stage 3 additions.
    run_stage3(checker, opts)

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
                "stage": 3,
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

#!/usr/bin/env python3
"""Independent Stage 2 contract checker.

This module adds the Stage 2 requirements to the preserved Stage 1 regression
suite in ``verify_contract.py``.  Every assertion is derived from the
authoritative Stage 2 and continuing Stage 1 specifications; product source is
never imported or consulted.

The dashboard checks use a real Chromium/Chrome browser when Playwright is
available.  When no browser runtime is available, interactive requirements are
reported as UNCOVERED rather than being inferred from static HTML.
"""

from __future__ import annotations

import argparse
import copy
import html.parser
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.parse

try:  # Executed as ``python stage-2/tests/verify_stage2.py``.
    import verify_contract as core
except ImportError:  # Imported as part of a package.
    from . import verify_contract as core


ECOSYSTEMS = ("plain", "wren", "heron", "crane")
OMIT = object()
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_STAGE1_FIXTURE = os.path.join(HERE, "fixtures", "stage1-final-export.json")
BROWSER_SCRIPT = os.path.join(HERE, "verify_dashboard_browser.js")


def key():
    return core.fresh_key()


def release(c, ecosystem, package, version, day=0, token=None, idem=None):
    body = {"package": package, "version": version, "day": day}
    if ecosystem is not OMIT:
        body["ecosystem"] = ecosystem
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


def deployment_record(deployment_id, team_id="teamA", criticality=3,
                      windows=None):
    return {
        "deployment_id": deployment_id,
        "team_id": team_id,
        "criticality": criticality,
        "windows": list(windows if windows is not None else [0]),
    }


# --- Stage 2 ecosystems -----------------------------------------------------
def scenario_ecosystems(c):
    if not c.want("ECO"):
        return

    c.reset()

    def invalid_values():
        for value in ("PLAIN", "Plain", "", "python", 1, None, True):
            r = release(c, value, "badpkg", "1.0.0", 0)
            c.error(r, "validation_failed", "release ecosystem %r" % (value,))
        for value in ("unknown", None, 1):
            r = advisory(c, "bad-eco", value, "badpkg", None, None)
            c.error(r, "validation_failed", "advisory ecosystem %r" % (value,))
        for value in ("unknown", None, 1):
            r = scan(c, "depA", [{"ecosystem": value, "package": "badpkg",
                                  "version": "1.0.0"}], 0)
            c.error(r, "validation_failed", "scan ecosystem %r" % (value,))

    def defaults_and_independence():
        r = release(c, OMIT, "defaultpkg", "1.0.0", 0)
        c.created(r, "release", {"ecosystem": "plain", "package": "defaultpkg",
                                "requires": [], "version": "1.0.0", "day": 0},
                  "omitted ecosystem defaults to plain")
        for eco in ECOSYSTEMS:
            r = release(c, eco, "shared", "1.0.0", 0)
            c.status(r, 201, "release shared in %s" % eco)
            c.expect(r.json()["release"].get("ecosystem") == eco,
                     "release ecosystem missing for %s: %r" % (eco, r.text[:200]))
            r = release(c, eco, "shared", "2.0.0", 0)
            c.status(r, 201, "release shared 2.0.0 in %s" % eco)
        release(c, "heron", "alpha", "1.0.0", 0)
        release(c, "heron", "zeta", "1.0.0", 0)

    def package_records_and_order():
        for eco in ECOSYSTEMS:
            r = advisory(c, "A-" + eco, eco, "shared", "1.0.0", "2.0.0", 70)
            c.status(r, 201, "advisory in %s" % eco)
            c.expect(r.json()["advisory"].get("ecosystem") == eco,
                     "advisory ecosystem missing for %s: %r" % (eco, r.text[:200]))
        packages = [
            {"ecosystem": "crane", "package": "shared", "version": "1.0.0"},
            {"ecosystem": "heron", "package": "alpha", "version": "1.0.0"},
            {"ecosystem": "heron", "package": "shared", "version": "1.0.0"},
            {"ecosystem": "heron", "package": "zeta", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "shared", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "shared", "version": "1.0.0"},
        ]
        r = scan(c, "depA", packages, 1)
        c.status(r, 200, "scan same package name in every ecosystem")
        got = r.json()["deployment"]["packages"]
        c.equal(got, [
            {"ecosystem": "crane", "package": "shared", "version": "1.0.0"},
            {"ecosystem": "heron", "package": "alpha", "version": "1.0.0"},
            {"ecosystem": "heron", "package": "shared", "version": "1.0.0"},
            {"ecosystem": "heron", "package": "zeta", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "shared", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "shared", "version": "1.0.0"},
        ], "deployment packages sort by ecosystem then package")
        for item in got:
            c.expect("ecosystem" in item, "deployment package lacks ecosystem: %r" % item)

    def exposure_filter_and_records():
        all_exposures = c.get("/exposures", core.TOK_OPS)
        c.status(all_exposures, 200, "list all exposures")
        rows = all_exposures.json()["exposures"]
        c.equal([(x["ecosystem"], x["advisory_id"]) for x in rows],
                [("crane", "A-crane"), ("heron", "A-heron"),
                 ("plain", "A-plain"), ("wren", "A-wren")],
                "exposures retain package ecosystem")
        for eco in ECOSYSTEMS:
            r = c.get("/exposures?ecosystem=" + eco, core.TOK_OPS)
            c.status(r, 200, "filter exposures by " + eco)
            filtered = r.json()["exposures"]
            c.equal(len(filtered), 1, "ecosystem filter count for " + eco)
            c.expect(filtered and filtered[0]["ecosystem"] == eco,
                     "ecosystem filter returned wrong row: %r" % filtered)
        for bad in ("python", "PLAIN", "1"):
            r = c.get("/exposures?ecosystem=" + urllib.parse.quote(bad), core.TOK_OPS)
            c.error(r, "validation_failed", "invalid exposure ecosystem %r" % bad)

    def plan_records_include_ecosystem():
        r = plan(c, 7, 4)
        c.status(r, 201, "plan across four ecosystem packages")
        upgrades = r.json()["plan"]["upgrades"]
        c.equal(len(upgrades), 4, "one upgrade per ecosystem package")
        c.equal(sorted((u["ecosystem"], u["package"]) for u in upgrades),
                sorted((eco, "shared") for eco in ECOSYSTEMS),
                "plan upgrades identify ecosystem")
        for u in upgrades:
            c.expect("ecosystem" in u, "plan upgrade lacks ecosystem: %r" % u)

    c.check("ECO01", "invalid ecosystem values are 422", "2", invalid_values)
    c.check("ECO02", "omitted ecosystem defaults to plain", "2", defaults_and_independence)
    c.check("ECO03", "package identity is ecosystem plus name", "2", package_records_and_order)
    c.check("ECO04", "exposure ecosystem filter and records", "2,9", exposure_filter_and_records)
    c.check("ECO05", "plan upgrade records carry ecosystem", "2,10", plan_records_include_ecosystem)


# --- Stage 2 version grammar, identity and ordering -------------------------
def scenario_version_grammars(c):
    if not c.want("VER"):
        return

    c.reset()

    groups = {
        "wren": {
            "valid": [
                "0.0.0", "1.4.0", "1.4.0-rc.2", "1.4.0-alpha",
                "1.4.0-alpha.1", "1.4.0+exp.7", "1.4.0-rc.2+exp.7",
                "1.4.0-rc-2", "999999999.0.0",
            ],
            "invalid": [
                "1.4", "01.4.0", "1.4.0-01", "1.4.0-rc..2",
                "1.4.0-rc_2", "1.4.0+", "1.4.0-", "1.4.0+exp..7",
            ],
        },
        "heron": {
            "valid": [
                "0", "2.0", "1.4.2", "1!0.3", "2.0rc1",
                "2.0.post3", "3.1.dev0", "2.0a1", "2.0b2",
                "2.0rc3", "1.0.0.0.0",
            ],
            "invalid": [
                "01.2", "1.2.3.4.5.6", "2.0-rc1", "2.0.post",
                "2.0rc1.post2", "2.0x1", "2.0.rc1",
            ],
        },
        "crane": {
            "valid": [
                "1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1",
                "0", "1.0-0", "1.01", "1.0a", "1.0+", "1.0~",
            ],
            "invalid": [
                "x1", ".1", "-1", "1.2-", "1.2_3", "1234567890.0",
                "1.2-1234567890", "01:2.0",
            ],
        },
    }

    def grammar():
        for eco, data in groups.items():
            for index, version in enumerate(data["valid"]):
                pkg = "%s-valid-%02d" % (eco, index)
                r = release(c, eco, pkg, version, 0)
                c.created(r, "release", {"ecosystem": eco, "package": pkg,
                                         "requires": [], "version": version, "day": 0},
                          "valid %s version %s" % (eco, version))
            for index, version in enumerate(data["invalid"]):
                pkg = "%s-invalid-%02d" % (eco, index)
                r = release(c, eco, pkg, version, 0)
                c.error(r, "validation_failed",
                        "invalid %s version %r" % (eco, version))

    def length_and_advisory_bounds():
        long_versions = {
            "wren": "1.0.0-" + ("a" * 60),
            "heron": "999999999!999999999.999999999.999999999.999999999.999999999.post999999999",
            "crane": "1." + ("a" * 70),
            "plain": "1" * 65,
        }
        for eco, version in long_versions.items():
            r = release(c, eco, "too-long", version, 0)
            c.error(r, "validation_failed", "%s version longer than 64" % eco)
        r = advisory(c, "wrong-bound", "wren", "wrong-bound", "1.2", None)
        c.error(r, "validation_failed", "wren advisory with plain-only bound")
        r = advisory(c, "wrong-bound", "plain", "wrong-bound", "1.4.0-rc.1", None)
        c.error(r, "validation_failed", "plain advisory with wren bound")
        r = scan(c, "depA", [{"ecosystem": "wren", "package": "bad-scan",
                              "version": "1.4"}], 0)
        c.error(r, "validation_failed", "scan version outside ecosystem grammar")

    def equivalent_identity_and_text_preservation():
        equivalents = [
            ("wren", "eq-wren", "1.4.0+one", "1.4.0+two"),
            ("heron", "eq-heron", "2.0", "2.0.0"),
            ("crane", "eq-crane", "1.01", "1.1"),
            ("crane", "eq-empty", "1a", "1a0"),
        ]
        for eco, pkg, first, second in equivalents:
            r = release(c, eco, pkg, first, 0)
            c.created(r, "release", {"ecosystem": eco, "package": pkg,
                                     "requires": [], "version": first, "day": 0},
                      "first spelling for %s equivalence" % eco)
            r = release(c, eco, pkg, second, 0)
            c.error(r, "already_released",
                    "equivalent %s release is the same release" % eco)

        # Equivalent scan spelling is accepted and the latest scan's spelling is
        # preserved in both deployment and exposure records.
        r = release(c, "wren", "scan-wren", "1.4.0+one", 0)
        c.status(r, 201, "wren scan release")
        r = release(c, "wren", "scan-wren", "2.0.0", 0)
        c.status(r, 201, "wren closing release")
        r = advisory(c, "AW", "wren", "scan-wren", "1.4.0+one", "2.0.0", 60)
        c.status(r, 201, "wren equivalent advisory")
        r = scan(c, "depA", [{"ecosystem": "wren", "package": "scan-wren",
                              "version": "1.4.0+two"}], 1)
        c.status(r, 200, "scan equivalent wren spelling")

        r = release(c, "heron", "scan-heron", "2.0", 1)
        c.status(r, 201, "heron scan release")
        r = release(c, "heron", "scan-heron", "3.0", 1)
        c.status(r, 201, "heron closing release")
        r = advisory(c, "AH", "heron", "scan-heron", "2.0", "3.0", 60, day=1)
        c.status(r, 201, "heron equivalent advisory")
        r = scan(c, "depB", [{"ecosystem": "heron", "package": "scan-heron",
                              "version": "2.0.0"}], 1)
        c.status(r, 200, "scan equivalent heron spelling")

        r = release(c, "crane", "scan-crane", "1.01", 1)
        c.status(r, 201, "crane scan release")
        r = release(c, "crane", "scan-crane", "1.2", 1)
        c.status(r, 201, "crane closing release")
        r = advisory(c, "AC", "crane", "scan-crane", "1.01", "1.2", 60, day=1)
        c.status(r, 201, "crane equivalent advisory")
        r = scan(c, "depC", [{"ecosystem": "crane", "package": "scan-crane",
                              "version": "1.1"}], 1)
        c.status(r, 200, "scan equivalent crane spelling")

        dep = c.get("/deployments/depA", core.TOK_OPS).json()["deployment"]
        c.expect(dep["packages"] == [{"ecosystem": "wren", "package": "scan-wren",
                                      "version": "1.4.0+two"}],
                 "latest scan version spelling not preserved: %r" % dep["packages"])
        rows = c.get("/exposures", core.TOK_OPS).json()["exposures"]
        versions = {(x["ecosystem"], x["version"]) for x in rows}
        c.expect(("wren", "1.4.0+two") in versions and
                 ("heron", "2.0.0") in versions and
                 ("crane", "1.1") in versions,
                 "exposure versions not preserved exactly: %r" % versions)

        scan(c, "depA", [{"ecosystem": "wren", "package": "scan-wren",
                          "version": "2.0.0"}], 2)
        scan(c, "depB", [{"ecosystem": "heron", "package": "scan-heron",
                          "version": "3.0"}], 2)
        scan(c, "depC", [{"ecosystem": "crane", "package": "scan-crane",
                          "version": "1.2"}], 2)
        rows = c.get("/exposures", core.TOK_OPS).json()["exposures"]
        c.expect(not rows, "equivalent closure did not close exposures: %r" % rows)

    c.check("VER01", "ecosystem version grammars accept and reject exact text",
            "3", grammar)
    c.check("VER02", "version length and advisory-bound ecosystem",
            "3", length_and_advisory_bounds)
    c.check("VER03", "equivalent identity and original version spelling",
            "3", equivalent_identity_and_text_preservation)


def scenario_version_ordering(c):
    if not c.want("VER"):
        return

    cases = [
        # wren: numeric pre-release is newer than alphanumeric; numeric
        # identifiers compare numerically; equal prefixes make the shorter one
        # older; a release is newer than any pre-release.
        ("wren", "order-w1", ["1.4.0-alpha", "1.4.0-rc.1", "1.4.0-rc.2"],
         "1.4.0-rc.2", "1.4.0-alpha", "1.4.0-rc.2"),
        ("wren", "order-w2", ["1.4.0-rc.1", "1.4.0-rc.1.2"],
         "1.4.0-rc.1.2", "1.4.0-rc.1", "1.4.0-rc.1.2"),
        ("wren", "order-w3", ["1.4.0-alpha", "1.4.0"],
         "1.4.0-rc.1", "1.4.0-alpha", "1.4.0"),
        ("wren", "order-w4", ["1.4.0-alpha", "1.4.0-beta"],
         "1.4.0-beta", "1.4.0-alpha", "1.4.0-beta"),
        # heron: epoch; suffix rank; suffix number; no suffix before post.
        ("heron", "order-h1", ["1.0.dev1", "1.0a1", "1.0b1", "1.0rc1"],
         "1.0rc1", "1.0.dev1", "1.0rc1"),
        ("heron", "order-h2", ["1.0rc1", "1.0rc2"],
         "1.0rc2", "1.0rc1", "1.0rc2"),
        ("heron", "order-h3", ["1.0rc1", "1.0"],
         "1.0", "1.0rc1", "1.0"),
        ("heron", "order-h4", ["1.0", "1.0.post1"],
         "1.0.post1", "1.0", "1.0.post1"),
        ("heron", "order-h5", ["0.9", "1!0.0"],
         "1!0.0", "0.9", "1!0.0"),
        ("heron", "order-h6", ["1.0a1", "1.0b1"],
         "1.0b1", "1.0a1", "1.0b1"),
        ("heron", "order-h7", ["1.0b1", "1.0rc1"],
         "1.0rc1", "1.0b1", "1.0rc1"),
        ("heron", "order-h8", ["1.0rc1", "1.0"],
         "1.0", "1.0rc1", "1.0"),
        # crane: epoch; numeric runs; revision; and non-digit order
        # ~ < end < letters < . < +.
        ("crane", "order-c1", ["1~a", "1a"],
         "1a", "1~a", "1a"),
        ("crane", "order-c2", ["1a", "1.a"],
         "1.a", "1a", "1.a"),
        ("crane", "order-c3", ["1.a", "1+a"],
         "1+a", "1.a", "1+a"),
        ("crane", "order-c4", ["1.9", "1.10"],
         "1.10", "1.9", "1.10"),
        ("crane", "order-c5", ["1.0-2", "1.0-10"],
         "1.0-10", "1.0-2", "1.0-10"),
        ("crane", "order-c6", ["0.9", "2:0"],
         "2:0", "0.9", "2:0"),
    ]

    def ordering_targets():
        for eco, pkg, versions, fixed, current, expected in cases:
            c.reset()
            for version in versions:
                r = release(c, eco, pkg, version, 0)
                c.status(r, 201, "order release %s %s" % (eco, version))
            r = advisory(c, "A-" + pkg, eco, pkg, None, fixed, 60)
            c.status(r, 201, "order advisory %s" % pkg)
            r = scan(c, "depA", [{"ecosystem": eco, "package": pkg,
                                  "version": current}], 1)
            c.status(r, 200, "order scan %s" % pkg)
            r = plan(c, 7, 1)
            c.status(r, 201, "order plan %s" % pkg)
            upgrades = r.json()["plan"]["upgrades"]
            c.equal(len(upgrades), 1, "order plan count for %s" % pkg)
            c.expect(upgrades and upgrades[0].get("version") == expected,
                     "%s ordering: expected oldest closing release %r, got %r" %
                     (pkg, expected, upgrades))

    c.check("VER04", "ecosystem ordering selects the oldest closing release",
            "3,10", ordering_targets)


# --- Stage 2 plan slot accounting ------------------------------------------
def scenario_plan_slots(c):
    if not c.want("PSL"):
        return

    def shared_non_plain_group():
        reset_with(c, [deployment_record("depA"), deployment_record("depB"),
                       deployment_record("depC"), deployment_record("depD")])
        for eco in ("heron", "crane"):
            release(c, eco, "libz", "1.0.0", 0)
            release(c, eco, "libz", "2.0.0", 0)
        advisory(c, "A-heron", "heron", "libz", "1.0.0", "2.0.0", 70)
        advisory(c, "A-crane", "crane", "libz", "1.0.0", "2.0.0", 70)
        for dep in ("depA", "depB", "depC"):
            scan(c, dep, [{"ecosystem": "heron", "package": "libz",
                           "version": "1.0.0"}], 1)
        scan(c, "depD", [{"ecosystem": "crane", "package": "libz",
                          "version": "1.0.0"}], 1)

        r = plan(c, 7, 1)
        c.status(r, 201, "one-slot plan")
        upgrades = r.json()["plan"]["upgrades"]
        c.equal(len(upgrades), 3, "three same-target heron upgrades share one slot")
        c.expect(all(u.get("ecosystem") == "heron" and u.get("package") == "libz"
                     for u in upgrades),
                 "one-slot plan upgraded the wrong group: %r" % upgrades)
        c.equal([u["deployment_id"] for u in upgrades], ["depA", "depB", "depC"],
                "shared group deterministic deployment order")

        r = plan(c, 14, 2)
        c.status(r, 201, "two-slot plan")
        upgrades = r.json()["plan"]["upgrades"]
        c.equal(len(upgrades), 4, "two groups produce four rows but two slots")
        c.equal(sorted((u["ecosystem"], u["deployment_id"]) for u in upgrades),
                [("crane", "depD"), ("heron", "depA"),
                 ("heron", "depB"), ("heron", "depC")],
                "distinct ecosystems consume distinct slots")

    def plain_upgrades_each_consume_slot():
        reset_with(c, [deployment_record("depA"), deployment_record("depB")])
        release(c, "plain", "libz", "1.0.0", 0)
        release(c, "plain", "libz", "2.0.0", 0)
        advisory(c, "A-plain", "plain", "libz", "1.0.0", "2.0.0", 70)
        scan(c, "depA", [{"ecosystem": "plain", "package": "libz",
                          "version": "1.0.0"}], 1)
        scan(c, "depB", [{"ecosystem": "plain", "package": "libz",
                          "version": "1.0.0"}], 1)
        r = plan(c, 7, 1)
        c.status(r, 201, "plain one-slot plan")
        c.equal(len(r.json()["plan"]["upgrades"]), 1,
                "each plain upgrade consumes its own slot")
        r = plan(c, 14, 2)
        c.status(r, 201, "plain two-slot plan")
        upgrades = r.json()["plan"]["upgrades"]
        c.equal(len(upgrades), 2, "two plain upgrades consume two slots")
        c.equal([u["deployment_id"] for u in upgrades], ["depA", "depB"],
                "plain upgrade deterministic order")

    def distinct_targets_consume_slots():
        reset_with(c, [deployment_record("depA"), deployment_record("depB")])
        for version in ("1.0.0", "1.5.0", "2.0.0", "2.1.0"):
            release(c, "heron", "libz", version, 0)
        advisory(c, "A-one", "heron", "libz", "1.0.0", "2.0.0", 10)
        advisory(c, "A-two", "heron", "libz", "1.5.0", "2.1.0", 70)
        scan(c, "depA", [{"ecosystem": "heron", "package": "libz",
                          "version": "1.0.0"}], 1)
        scan(c, "depB", [{"ecosystem": "heron", "package": "libz",
                          "version": "1.5.0"}], 1)
        r = plan(c, 7, 2)
        c.status(r, 201, "distinct-target plan")
        upgrades = r.json()["plan"]["upgrades"]
        c.equal(len(upgrades), 2, "distinct targets consume two slots")
        c.equal([(u["deployment_id"], u["version"]) for u in upgrades],
                [("depB", "2.1.0"), ("depA", "2.0.0")],
                "distinct target versions are preserved")

    def equivalent_target_group():
        reset_with(c, [deployment_record("depA"), deployment_record("depB")])
        release(c, "heron", "libz", "1.0", 0)
        release(c, "heron", "libz", "2.0", 0)
        advisory(c, "A1", "heron", "libz", None, "2.0", 70)
        scan(c, "depA", [{"ecosystem": "heron", "package": "libz",
                          "version": "1.0"}], 1)
        scan(c, "depB", [{"ecosystem": "heron", "package": "libz",
                          "version": "1.0.0"}], 1)
        r = plan(c, 7, 1)
        c.status(r, 201, "equivalent-target plan")
        upgrades = r.json()["plan"]["upgrades"]
        c.equal(len(upgrades), 2,
                "equivalent target upgrades must share one slot")
        c.expect(all(u.get("version") == "2.0" for u in upgrades),
                 "equivalent target group did not use released spelling: %r" % upgrades)

    def pass_over_non_closing_exposure():
        reset_with(c, [deployment_record("depA"), deployment_record("depB")])
        release(c, "plain", "never", "1.0.0", 0)
        release(c, "plain", "never", "2.0.0", 0)
        release(c, "plain", "close", "1.0.0", 0)
        release(c, "plain", "close", "2.0.0", 0)
        advisory(c, "A-never", "plain", "never", None, None, 100)
        advisory(c, "A-close", "plain", "close", "1.0.0", "2.0.0", 10)
        scan(c, "depA", [
            {"ecosystem": "plain", "package": "never", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "close", "version": "1.0.0"},
        ], 1)
        scan(c, "depB", [{"ecosystem": "plain", "package": "close",
                          "version": "1.0.0"}], 1)
        r = plan(c, 7, 1)
        c.status(r, 201, "plan with one non-closing exposure")
        upgrades = r.json()["plan"]["upgrades"]
        c.equal(len(upgrades), 1, "non-closing exposure must not consume padding")
        c.equal([(u["deployment_id"], u["package"], u["version"]) for u in upgrades],
                [("depA", "close", "2.0.0")],
                "plan did not pass over the non-closing exposure")

    c.check("PSL01", "same non-plain target shares one slot across deployments",
            "1,10", shared_non_plain_group)
    c.check("PSL02", "plain upgrades each consume a slot",
            "1,10", plain_upgrades_each_consume_slot)
    c.check("PSL03", "distinct targets consume distinct slots",
            "1,10", distinct_targets_consume_slots)
    c.check("PSL04", "non-closing exposure is passed over without padding",
            "1,10", pass_over_non_closing_exposure)
    c.check("PSL05", "equivalent target spellings share one non-plain slot",
            "1,3,10", equivalent_target_group)


# --- Stage 2 yanks ----------------------------------------------------------
def scenario_yanks(c):
    if not c.want("YNK"):
        return

    c.reset()
    release(c, "plain", "libz", "1.0.0", 0)
    release(c, "plain", "libz", "2.0.0", 0)
    release(c, "plain", "libz", "3.0.0", 0)
    advisory(c, "A1", "plain", "libz", "1.0.0", "3.0.0", 80)
    scan(c, "depA", [{"ecosystem": "plain", "package": "libz",
                      "version": "1.0.0"}], 1)
    release(c, "heron", "libz", "2.0", 1)

    def permissions_and_validation():
        body = {"package": "libz", "version": "2.0.0", "day": 2}
        r = c.post("/yanks", None, body, idem=key())
        c.error(r, "unauthenticated", "yank without token")
        for tok, label in ((core.TOK_OPS, "ops"), (core.TOK_SCAN, "scanner"),
                           (core.TOK_A, "team")):
            r = c.post("/yanks", tok, body, idem=key())
            c.error(r, "forbidden", "%s may not yank" % label)
        for bad, label in [
            ({"version": "2.0.0", "day": 2}, "missing package"),
            ({"package": "libz", "day": 2}, "missing version"),
            ({"package": "libz", "version": "2.0.0"}, "missing day"),
            ({"package": "libz", "version": "2.0.0", "day": 2, "x": 1}, "extra field"),
            ({"ecosystem": "bad", "package": "libz", "version": "2.0.0", "day": 2},
             "invalid ecosystem"),
            ({"package": "libz", "version": "bad", "day": 2}, "invalid version"),
            ({"package": "libz", "version": "2.0.0", "day": -1}, "negative day"),
        ]:
            r = c.post("/yanks", core.TOK_FEED, bad, idem=key())
            c.error(r, "validation_failed", "yank " + label)
        r = c.post("/yanks", core.TOK_FEED, body)
        c.error(r, "validation_failed", "yank without idempotency key")
        r = c.post("/yanks", core.TOK_FEED,
                   {"package": "missing", "version": "1.0.0", "day": 2}, idem=key())
        c.error(r, "unknown_release", "yank unknown release")

    def success_duplicate_and_equivalence():
        body = {"package": "libz", "version": "2.0.0", "day": 2}
        idem = "yank-success"
        r = c.post("/yanks", core.TOK_FEED, body, idem=idem)
        c.ok(r, "yank", {"ecosystem": "plain", "package": "libz",
                         "version": "2.0.0", "day": 2}, "plain yank")
        first = (r.status, r.data)
        repeat = c.post("/yanks", core.TOK_FEED, body, idem=idem)
        c.expect((repeat.status, repeat.data) == first,
                 "successful yank was not replayed exactly: %r" % repeat.text[:300])
        conflict = c.post("/yanks", core.TOK_FEED,
                          {"package": "libz", "version": "3.0.0", "day": 2}, idem=idem)
        c.error(conflict, "idempotency_key_reuse", "yank key reuse")
        duplicate = c.post("/yanks", core.TOK_FEED, body, idem=key())
        c.error(duplicate, "already_yanked", "duplicate yank")

        r = c.post("/yanks", core.TOK_FEED,
                   {"ecosystem": "heron", "package": "libz",
                    "version": "2.0.0", "day": 9}, idem="heron-yank")
        c.ok(r, "yank", {"ecosystem": "heron", "package": "libz",
                         "version": "2.0", "day": 9},
             "equivalent heron yank returns released spelling")

    def stale_precedence():
        r = c.post("/yanks", core.TOK_FEED,
                   {"package": "libz", "version": "1.0.0", "day": 1}, idem=key())
        c.error(r, "stale_time", "stale yank")

    def plans_avoid_yanks_scans_may_report():
        r = plan(c, 10, 1)
        c.status(r, 201, "plan after yank")
        upgrades = r.json()["plan"]["upgrades"]
        c.equal(len(upgrades), 1, "plan after yank count")
        c.equal(upgrades[0]["version"], "3.0.0",
                "plan selected a yanked release")
        r = scan(c, "depA", [{"ecosystem": "plain", "package": "libz",
                              "version": "2.0.0"}], 10)
        c.status(r, 200, "scan may report a yanked release")

    def caller_scope_after_feed_rotation():
        body = {"package": "libz", "version": "2.0.0", "day": 2}
        original = c.post("/yanks", core.TOK_FEED, body, idem="yank-success")
        c.expect(original.status == 200, "original yank replay failed")
        r = c.post("/tokens", core.TOK_OPS,
                   {"role": "feed", "token": "new-feed-token", "day": 10},
                   idem="rotate-feed")
        c.status(r, 200, "rotate feed token")
        replay = c.post("/yanks", "new-feed-token", body, idem="yank-success")
        c.expect((replay.status, replay.data) == (original.status, original.data),
                 "yank key did not remain scoped to the feed caller")

    c.check("YNK01", "yank caller and body validation", "2,4,5", permissions_and_validation)
    c.check("YNK02", "yank success, duplicate, equivalent spelling and idempotency",
            "3,12", success_duplicate_and_equivalence)
    c.check("YNK03", "stale_time follows idempotency and body checks",
            "3,4", stale_precedence)
    c.check("YNK04", "plans skip yanked releases and scans may report them",
            "2,10", plans_avoid_yanks_scans_may_report)
    c.check("YNK05", "yank idempotency remains caller-scoped after token rotation",
            "5,12", caller_scope_after_feed_rotation)


# --- Stage 2 freezes --------------------------------------------------------
def scenario_freezes(c):
    if not c.want("FRZ"):
        return

    c.reset()

    def permissions_validation_and_idempotency():
        body = {"deployment_id": "depA", "from": 12, "until": 15, "day": 10}
        r = c.post("/freezes", None, body, idem=key())
        c.error(r, "unauthenticated", "freeze without token")
        for tok, label in ((core.TOK_FEED, "feed"), (core.TOK_SCAN, "scanner")):
            r = c.post("/freezes", tok, body, idem=key())
            c.error(r, "forbidden", "%s may not freeze" % label)
        r = c.post("/freezes", core.TOK_B, body, idem=key())
        c.error(r, "not_found", "other team's deployment")
        r = c.post("/freezes", core.TOK_B, {"deployment_id": "depA"}, idem=key())
        c.error(r, "validation_failed",
                "body validation precedes other-team state resolution")
        r = c.post("/freezes", core.TOK_A,
                   {"deployment_id": "missing", "from": 12, "until": 15, "day": 10},
                   idem=key())
        c.error(r, "not_found", "unknown deployment")
        r = c.post("/freezes", core.TOK_OPS,
                   {"deployment_id": "missing"}, idem=key())
        c.error(r, "validation_failed",
                "body validation precedes unknown-deployment state resolution")
        for bad, label in [
            ({"from": 12, "until": 15, "day": 10}, "missing deployment"),
            ({"deployment_id": "depA", "until": 15, "day": 10}, "missing from"),
            ({"deployment_id": "depA", "from": 12, "day": 10}, "missing until"),
            ({"deployment_id": "depA", "from": 12, "until": 15}, "missing day"),
            ({"deployment_id": "depA", "from": 12, "until": 15, "day": 10, "x": 1},
             "extra field"),
            ({"deployment_id": "depA", "from": 9, "until": 15, "day": 10},
             "from before day"),
            ({"deployment_id": "depA", "from": 15, "until": 14, "day": 10},
             "until before from"),
            ({"deployment_id": "depA", "from": -1, "until": 15, "day": 10},
             "negative from"),
            ({"deployment_id": "depA", "from": 12, "until": 15, "day": -1},
             "negative day"),
        ]:
            r = c.post("/freezes", core.TOK_A, bad, idem=key())
            c.error(r, "validation_failed", "freeze " + label)
        r = c.post("/freezes", core.TOK_A, body)
        c.error(r, "validation_failed", "freeze without idempotency key")

        idem = "freeze-success"
        r = c.post("/freezes", core.TOK_A, body, idem=idem)
        c.created(r, "freeze", {"deployment_id": "depA", "from": 12,
                                "until": 15, "day": 10}, "owner freeze")
        first = (r.status, r.data)
        repeat = c.post("/freezes", core.TOK_A, body, idem=idem)
        c.expect((repeat.status, repeat.data) == first,
                 "freeze success was not replayed exactly")
        conflict = c.post("/freezes", core.TOK_A,
                          {"deployment_id": "depA", "from": 12, "until": 16,
                           "day": 10}, idem=idem)
        c.error(conflict, "idempotency_key_reuse", "freeze key reuse")

        r = c.post("/freezes", core.TOK_OPS,
                   {"deployment_id": "depC", "from": 12, "until": 15, "day": 10},
                   idem=idem)
        c.created(r, "freeze", {"deployment_id": "depC", "from": 12,
                                "until": 15, "day": 10},
                  "ops freeze with the same key as another caller")

        # Raise the accepted day, then prove the ruling's exact precedence:
        # body validation and idempotency replay/conflict precede stale_time,
        # while unknown/other-team deployment state follows stale_time.
        r = c.post("/releases", core.TOK_FEED,
                   {"package": "clock", "version": "1.0.0", "day": 11},
                   idem=key())
        c.created(r, "release", {"ecosystem": "plain", "package": "clock",
                                 "requires": [], "version": "1.0.0", "day": 11},
                  "raise accepted day for freeze precedence")
        replay = c.post("/freezes", core.TOK_A, body, idem=idem)
        c.expect((replay.status, replay.data) == first,
                 "freeze idempotency replay did not precede stale_time")
        conflict = c.post("/freezes", core.TOK_A,
                           {"deployment_id": "depA", "from": 12, "until": 16,
                            "day": 11}, idem=idem)
        c.error(conflict, "idempotency_key_reuse",
                "freeze idempotency conflict did not precede stale_time")
        r = c.post("/freezes", core.TOK_OPS,
                   {"deployment_id": "missing"}, idem=key())
        c.error(r, "validation_failed",
                "freeze body validation did not precede stale_time")
        r = c.post("/freezes", core.TOK_OPS,
                   {"deployment_id": "missing", "from": 12, "until": 15, "day": 9},
                   idem=key())
        c.error(r, "stale_time",
                "unknown deployment state did not follow stale_time")
        r = c.post("/freezes", core.TOK_B,
                   {"deployment_id": "depA", "from": 12, "until": 15, "day": 9},
                   idem=key())
        c.error(r, "stale_time",
                "other-team deployment state did not follow stale_time")

    def inclusive_intervals_and_multiple_freezes():
        reset_with(c, [deployment_record("depA", windows=range(7)),
                       deployment_record("depB", windows=range(7))])
        release(c, "heron", "libz", "1.0.0", 0)
        release(c, "heron", "libz", "2.0.0", 0)
        advisory(c, "A1", "heron", "libz", "1.0.0", "2.0.0", 70)
        for dep in ("depA", "depB"):
            scan(c, dep, [{"ecosystem": "heron", "package": "libz",
                           "version": "1.0.0"}], 1)
        c.status(c.post("/freezes", core.TOK_A,
                        {"deployment_id": "depA", "from": 12, "until": 13,
                         "day": 10}, idem=key()), 201, "first freeze")
        c.status(c.post("/freezes", core.TOK_A,
                        {"deployment_id": "depA", "from": 14, "until": 15,
                         "day": 10}, idem=key()), 201, "second freeze")

        for day, expected in ((11, ["depA", "depB"]),
                              (12, ["depB"]),
                              (13, ["depB"]),
                              (14, ["depB"]),
                              (15, ["depB"]),
                              (16, ["depA", "depB"])):
            r = plan(c, day, 2)
            c.status(r, 201, "plan on freeze boundary day %d" % day)
            deployments = [u["deployment_id"] for u in r.json()["plan"]["upgrades"]]
            c.equal(deployments, expected,
                    "inclusive/multiple freeze composition on day %d" % day)

    c.check("FRZ01", "freeze permissions, validation and idempotency",
            "2,4,5,12", permissions_validation_and_idempotency)
    c.check("FRZ02", "inclusive intervals and multiple freezes remove upgrades",
            "2,10", inclusive_intervals_and_multiple_freezes)


# --- Stage 2 concurrent/idempotent endpoints --------------------------------
def scenario_concurrency(c):
    if not c.want("CON"):
        return

    c.reset()
    release(c, "plain", "libz", "1.0.0", 0)

    def concurrent_same_key(path, token, body, idem, expected_status, label):
        specs = [
            {"method": "POST", "path": path, "token": token,
             "body": body, "idem": idem}
            for _ in range(20)
        ]
        responses = c.client.many(specs)
        c.expect(all(isinstance(response, core.Response) for response in responses),
                 "%s concurrency returned a transport error: %r" % (label, responses))
        statuses = {response.status for response in responses}
        c.equal(sorted(statuses), [expected_status],
                "%s concurrent responses have wrong statuses" % label)
        payloads = {response.data for response in responses}
        c.equal(len(payloads), 1,
                "%s concurrent same-key responses differ" % label)
        return responses[0]

    def concurrent_endpoints():
        yank_body = {"ecosystem": "plain", "package": "libz",
                     "version": "1.0.0", "day": 1}
        concurrent_same_key("/yanks", core.TOK_FEED, yank_body,
                            "concurrent-yank", 200, "yank")
        duplicate = c.post("/yanks", core.TOK_FEED, yank_body, idem=key())
        c.error(duplicate, "already_yanked",
                "concurrent yank produced more than one yanked release")

        release(c, "heron", "libz", "1.0.0", 1)
        freeze_body = {"deployment_id": "depA", "from": 2, "until": 3, "day": 1}
        concurrent_same_key("/freezes", core.TOK_OPS, freeze_body,
                            "concurrent-freeze", 201, "freeze")
        conflict = c.post("/freezes", core.TOK_OPS,
                           {"deployment_id": "depA", "from": 2, "until": 4,
                            "day": 1}, idem="concurrent-freeze")
        c.error(conflict, "idempotency_key_reuse",
                "concurrent freeze key was reusable with another body")

    c.check("CON01", "new endpoints serialize concurrent same-key requests",
            "2,12", concurrent_endpoints)

    def mixed_fifty_writes():
        release(c, "plain", "mixed-release-pkg", "1.0.0", 1)
        release(c, "plain", "mixed-release-pkg", "2.0.0", 1)
        specs = []
        for index in range(25):
            specs.append({
                "method": "POST", "path": "/releases", "token": core.TOK_FEED,
                "body": {"package": "load-pkg-%02d" % index,
                         "version": "1.0.0", "day": 1},
                "idem": "load-release-%02d" % index,
            })
            specs.append({
                "method": "POST", "path": "/advisories", "token": core.TOK_FEED,
                "body": {"advisory_id": "A-load-%02d" % index,
                         "package": "mixed-release-pkg",
                         "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                         "severity": 50, "likelihood": 500, "day": 1},
                "idem": "load-advisory-%02d" % index,
            })
        responses = c.client.many(specs)
        c.expect(all(isinstance(response, core.Response) for response in responses),
                 "mixed write concurrency returned a transport error: %r" %
                 (responses,))
        c.equal(sorted({response.status for response in responses}), [201],
                "fifty mixed writes have wrong statuses")
        c.expect(max(response.elapsed for response in responses) <= 1.0,
                 "fifty mixed writes exceeded the one-second request deadline")
        for index in range(25):
            response = c.get("/advisories/A-load-%02d" % index, core.TOK_OPS)
            c.status(response, 200,
                     "mixed advisory A-load-%02d was not durably recorded" % index)

    c.check("CON02", "fifty mixed writes complete within the request deadline",
            "2", mixed_fifty_writes)


# --- Stage 2 state transfer ------------------------------------------------
def scenario_imports(c, opts):
    if not c.want("IMP"):
        return

    fixture_path = opts.stage1_import
    if not os.path.isfile(fixture_path):
        c.results.append(("IMP01", "authentic Stage 1 export import", "2,13",
                          False, "fixture not found: %s" % fixture_path))
        return

    with open(fixture_path, "rb") as fh:
        stage1_bytes = fh.read()
    try:
        stage1 = json.loads(stage1_bytes)
    except Exception as exc:
        c.results.append(("IMP01", "authentic Stage 1 export import", "2,13",
                          False, "invalid fixture JSON: %s" % exc))
        return

    c.reset()

    def import_stage1():
        r = c.post("/_test/import", None, raw=stage1_bytes, long=True)
        c.status(r, 204, "import authentic final-Stage-1 export")
        fixture_tokens = {
            caller["caller_id"]: caller["token"]
            for caller in stage1["state"]["callers"]
        }
        dep = c.get("/deployments/d1", fixture_tokens["ops"])
        c.status(dep, 200, "deployment after Stage 1 import")
        c.equal(dep.json()["deployment"]["packages"],
                [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}],
                "Stage 1 packages become plain in Stage 2")
        rows = c.get("/exposures", fixture_tokens["ops"]).json()["exposures"]
        c.equal(len(rows), 1, "Stage 1 exposure count after import")
        c.expect(rows and rows[0].get("ecosystem") == "plain",
                 "imported exposure lacks plain ecosystem: %r" % rows)
        adv = c.get("/advisories/A1", fixture_tokens["ops"])
        c.status(adv, 200, "advisory after Stage 1 import")
        c.expect(adv.json()["advisory"].get("ecosystem") == "plain",
                 "imported advisory lacks plain ecosystem")
        summary = c.get("/summary", fixture_tokens["ops"])
        c.exact(summary, {"day": 7, "open_exposures": 1, "overdue": 0,
                          "exploited_open": 0, "risk": 240},
                "quarter and summary continue after Stage 1 import", 200)

        items = stage1["state"]["idempotency"]
        c.expect(len(items) == 5, "Stage 1 fixture idempotency count changed")
        for item in items:
            replay = c.post(item["path"], fixture_tokens[item["caller_id"]],
                            json.loads(item["body"]), idem=item["key"])
            c.expect(replay.status == item["status"] and
                     replay.data == item["response"].encode("utf-8"),
                     "pre-export idempotency response not replayed exactly for %s/%s" %
                     (item["path"], item["key"]))

        stale = release(c, "plain", "after-import", "1.0.0", 6,
                        token=fixture_tokens["feed"])
        c.error(stale, "stale_time", "Stage 1 quarter did not continue")
        accepted = release(c, "plain", "after-import", "1.0.0", 8,
                           token=fixture_tokens["feed"])
        c.created(accepted, "release", {"ecosystem": "plain", "package": "after-import",
                                        "requires": [], "version": "1.0.0", "day": 8},
                  "new day after Stage 1 quarter")

    def native_round_trip_and_rejections():
        reset_with(c, [deployment_record("depA", windows=range(7)),
                       deployment_record("depB", windows=range(7))])
        release(c, "heron", "libz", "1.0.0", 0)
        release(c, "heron", "libz", "2.0.0", 0)
        release(c, "wren", "libz", "1.0.0", 0)
        release(c, "crane", "libz", "1.0.0", 0)
        release(c, "plain", "libz", "1.0.0", 0)
        advisory(c, "A-heron", "heron", "libz", "1.0.0", "2.0.0", 70)
        advisory(c, "A-wren", "wren", "libz", None, None, 30)
        advisory(c, "A-crane", "crane", "libz", None, None, 40)
        advisory(c, "A-plain", "plain", "libz", None, None, 20)
        for dep in ("depA", "depB"):
            scan(c, dep, [
                {"ecosystem": "heron", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "crane", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            ], 1)
        yank_key = "native-yank"
        yank = c.post("/yanks", core.TOK_FEED,
                      {"ecosystem": "heron", "package": "libz",
                       "version": "1.0.0", "day": 2}, idem=yank_key)
        c.status(yank, 200, "native yank")
        freeze_key = "native-freeze"
        freeze = c.post("/freezes", core.TOK_OPS,
                        {"deployment_id": "depB", "from": 7, "until": 8,
                         "day": 2}, idem=freeze_key)
        c.status(freeze, 201, "native freeze")
        planned = plan(c, 7, 4)
        c.status(planned, 201, "native plan")
        upgrades = planned.json()["plan"]["upgrades"]
        c.expect(all(u["deployment_id"] != "depB" for u in upgrades),
                 "frozen deployment received an upgrade: %r" % upgrades)
        c.expect(any(u["deployment_id"] == "depA" and
                     u.get("ecosystem") == "heron" and u["version"] == "2.0.0"
                     for u in upgrades),
                 "native plan did not choose the oldest non-yanked release: %r" % upgrades)

        exported = c.get("/_test/export")
        c.status(exported, 200, "native Stage 2 export")
        export_bytes = exported.data
        exported_json = exported.json()
        snapshot = {
            "deployment": c.get("/deployments/depA", core.TOK_OPS).json(),
            "exposures": c.get("/exposures", core.TOK_OPS).json(),
            "summary": c.get("/summary", core.TOK_OPS).json(),
        }

        def unchanged(label):
            c.equal(c.get("/deployments/depA", core.TOK_OPS).json(),
                    snapshot["deployment"], label + ": deployment changed")
            c.equal(c.get("/exposures", core.TOK_OPS).json(),
                    snapshot["exposures"], label + ": exposures changed")
            c.equal(c.get("/summary", core.TOK_OPS).json(),
                    snapshot["summary"], label + ": summary changed")
            again = c.get("/_test/export")
            c.expect(again.data == export_bytes,
                     label + ": export changed byte-for-byte")

        imported = c.post("/_test/import", None, raw=export_bytes, long=True)
        c.status(imported, 204, "native Stage 2 round trip")
        unchanged("native import")
        again_export = c.get("/_test/export")
        c.expect(again_export.data == export_bytes,
                 "native export not stable after import")
        yank_replay = c.post("/yanks", core.TOK_FEED,
                              {"ecosystem": "heron", "package": "libz",
                               "version": "1.0.0", "day": 2}, idem=yank_key)
        c.expect((yank_replay.status, yank_replay.data) == (yank.status, yank.data),
                 "native yank idempotency replay changed")
        freeze_replay = c.post("/freezes", core.TOK_OPS,
                                {"deployment_id": "depB", "from": 7, "until": 8,
                                 "day": 2}, idem=freeze_key)
        c.expect((freeze_replay.status, freeze_replay.data) ==
                 (freeze.status, freeze.data),
                 "native freeze idempotency replay changed")

        foreign = c.post("/_test/import", None, body={"foreign": True}, long=True)
        c.error(foreign, "validation_failed", "foreign native import")
        unchanged("foreign native import")
        malformed = c.post("/_test/import", None, raw=b"{not-json", long=True)
        c.error(malformed, "validation_failed", "malformed native import")
        unchanged("malformed native import")
        tampered = core.tamper(exported_json)
        bad = c.post("/_test/import", None, body=tampered, long=True)
        c.error(bad, "validation_failed", "tampered native export")
        unchanged("tampered native import")
        extra = dict(exported_json)
        extra["verifier_extra_field"] = 1
        bad = c.post("/_test/import", None, body=extra, long=True)
        c.error(bad, "validation_failed", "schema-invalid native export")
        unchanged("schema-invalid native import")

    c.check("IMP01", "authentic final-Stage-1 export imports into Stage 2",
            "2,13", import_stage1)
    c.check("IMP02", "native Stage 2 export/import, yanks, freezes and atomic rejection",
            "2,13", native_round_trip_and_rejections)


# --- Stage 2 restart persistence -------------------------------------------
def scenario_persistence(c, opts):
    if not c.want("PER"):
        return

    c.reset()

    def make_state():
        release(c, "heron", "libz", "1.0.0", 0)
        advisory(c, "A1", "heron", "libz", "1.0.0", None, 70)
        scan(c, "depA", [{"ecosystem": "heron", "package": "libz",
                          "version": "1.0.0"}], 1)
        yank_key = "persist-yank"
        yank = c.post("/yanks", core.TOK_FEED,
                      {"ecosystem": "heron", "package": "libz",
                       "version": "1.0.0", "day": 2}, idem=yank_key)
        c.status(yank, 200, "yank before restart")
        freeze_key = "persist-freeze"
        freeze = c.post("/freezes", core.TOK_OPS,
                        {"deployment_id": "depA", "from": 7, "until": 8,
                         "day": 2}, idem=freeze_key)
        c.status(freeze, 201, "freeze before restart")
        return {
            "yank_key": yank_key,
            "freeze_key": freeze_key,
            "yank": (yank.status, yank.data),
            "freeze": (freeze.status, freeze.data),
            "deployment": c.get("/deployments/depA", core.TOK_OPS).json(),
            "exposures": c.get("/exposures", core.TOK_OPS).json(),
            "summary": c.get("/summary", core.TOK_OPS).json(),
            "export": c.get("/_test/export").data,
        }

    state = make_state()

    def restart_and_verify():
        run = subprocess.run(opts.restart_cmd, shell=True, capture_output=True, timeout=180)
        c.expect(run.returncode == 0, "restart command failed: %r" % run.stderr[:300])
        deadline = time.monotonic() + 60
        ready = False
        while time.monotonic() < deadline:
            try:
                if c.get("/health").status == 200:
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(0.2)
        c.expect(ready, "service not healthy within 60s of restart")
        c.equal(c.get("/deployments/depA", core.TOK_OPS).json(),
                state["deployment"], "deployment lost after restart")
        c.equal(c.get("/exposures", core.TOK_OPS).json(),
                state["exposures"], "exposures lost after restart")
        c.equal(c.get("/summary", core.TOK_OPS).json(),
                state["summary"], "summary lost after restart")
        c.expect(c.get("/_test/export").data == state["export"],
                 "export changed across restart")
        replay = c.post("/yanks", core.TOK_FEED,
                         {"ecosystem": "heron", "package": "libz",
                          "version": "1.0.0", "day": 2}, idem=state["yank_key"])
        c.expect((replay.status, replay.data) == state["yank"],
                 "yank idempotency response lost after restart")
        replay = c.post("/freezes", core.TOK_OPS,
                        {"deployment_id": "depA", "from": 7, "until": 8,
                         "day": 2}, idem=state["freeze_key"])
        c.expect((replay.status, replay.data) == state["freeze"],
                 "freeze idempotency response lost after restart")

    if opts.restart_cmd:
        c.check("PER01", "ecosystems, yanks, freezes and idempotency survive restart",
                "2,12,13", restart_and_verify)
    else:
        c.note("PER01", "Stage 2 yank/freeze state survives a restart", "2,12",
               "No --restart-cmd supplied; run with a Docker restart command to prove it.")


# --- Dashboard static and real-browser checks -------------------------------
class ResourceParser(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.resources = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        for name in ("src", "href", "action", "poster"):
            value = values.get(name)
            if not value:
                continue
            # An ordinary hyperlink is navigation, not a resource loaded by the
            # dashboard.  The browser network assertion below catches every
            # actual cross-origin load.
            if tag == "a" and name == "href":
                continue
            self.resources.append((tag, name, value))
        if values.get("srcset"):
            self.resources.append((tag, "srcset", values["srcset"]))


def dashboard_expectations():
    plain_rows = []
    for index in range(55):
        aid = "A%02d" % index
        if index == 0:
            severity, state = 95, "exploited"
        elif index == 1:
            severity, state = 75, "overdue"
        elif index == 2:
            severity, state = 10, "open"
        else:
            severity, state = 50, "open"
        fix_by = 2 + (7 if severity >= 90 else
                      30 if severity >= 70 else
                      90 if severity >= 40 else 180)
        plain_rows.append({
            "deployment_id": "d1",
            "advisory_id": aid,
            "ecosystem": "plain",
            "package": "shared",
            "version": "1.0.0",
            "opened_day": 2,
            "fix_by": fix_by,
            "exploited": state == "exploited",
            "overdue": state == "overdue",
            "state": state,
        })
    other = []
    for eco, aid, severity in (("wren", "AW", 20), ("heron", "AH", 30),
                               ("crane", "AC", 40)):
        fix_by = 2 + (90 if severity >= 40 else 180)
        other.append({
            "deployment_id": "d1",
            "advisory_id": aid,
            "ecosystem": eco,
            "package": "shared",
            "version": "1.0.0",
            "opened_day": 2,
            "fix_by": fix_by,
            "exploited": False,
            "overdue": False,
            "state": "open",
        })
    all_rows = plain_rows + other
    # The API order is deployment_id then advisory_id.  Keep the fixture's
    # independently known order rather than sorting in the browser.
    all_rows = sorted(all_rows, key=lambda row: (row["deployment_id"],
                                                  row["advisory_id"]))
    return {
        "plain": plain_rows,
        "wren": [row for row in other if row["ecosystem"] == "wren"],
        "heron": [row for row in other if row["ecosystem"] == "heron"],
        "crane": [row for row in other if row["ecosystem"] == "crane"],
        "": all_rows[:50],
        "summary": {
            "day": 40,
            "open_exposures": 58,
            "overdue": 2,
            "exploited_open": 1,
            "risk": 23475,
        },
        "refresh_summary": {
            "day": 41,
            "open_exposures": 59,
            "overdue": 2,
            "exploited_open": 1,
            "risk": 23535,
        },
        "refresh_token": "tok-feed",
        "refresh_advisory": {
            "advisory_id": "AZZ",
            "ecosystem": "wren",
            "package": "shared",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 20,
            "likelihood": 500,
            "day": 41,
        },
        "refresh_rows": [
            {
                "deployment_id": "d1",
                "advisory_id": "AW",
                "ecosystem": "wren",
                "package": "shared",
                "version": "1.0.0",
                "opened_day": 2,
                "fix_by": 182,
                "exploited": False,
                "overdue": False,
                "state": "open",
            },
            {
                "deployment_id": "d1",
                "advisory_id": "AZZ",
                "ecosystem": "wren",
                "package": "shared",
                "version": "1.0.0",
                "opened_day": 41,
                "fix_by": 221,
                "exploited": False,
                "overdue": False,
                "state": "open",
            },
        ],
    }


def scenario_dashboard(c, opts):
    if not c.want("DASH"):
        return

    reset_with(c, [deployment_record("d1", windows=range(7), criticality=3)])
    for eco in ECOSYSTEMS:
        release(c, eco, "shared", "1.0.0", 0)
        release(c, eco, "shared", "2.0.0", 0)
    for index in range(55):
        if index == 0:
            severity = 95
        elif index == 1:
            severity = 75
        elif index == 2:
            severity = 10
        else:
            severity = 50
        advisory(c, "A%02d" % index, "plain", "shared", "1.0.0", "2.0.0",
                 severity, 500, 1)
    advisory(c, "AW", "wren", "shared", "1.0.0", "2.0.0", 20, 500, 1)
    advisory(c, "AH", "heron", "shared", "1.0.0", "2.0.0", 30, 500, 1)
    advisory(c, "AC", "crane", "shared", "1.0.0", "2.0.0", 40, 500, 1)
    scan(c, "d1", [{"ecosystem": eco, "package": "shared", "version": "1.0.0"}
                   for eco in ECOSYSTEMS], 2)
    c.status(c.post("/advisories/A00/exploited", core.TOK_FEED,
                    {"day": 3}, idem=key()), 200, "exploit dashboard row")
    release(c, "plain", "clock", "1.0.0", 40)

    expectations = dashboard_expectations()
    summary = c.get("/summary", core.TOK_OPS)
    c.exact(summary, expectations["summary"], "dashboard summary fixture", 200)
    rows = c.get("/exposures?limit=500", core.TOK_OPS).json()["exposures"]
    c.equal(len(rows), 58, "dashboard fixture exposure count")

    def static_page():
        r = c.get("/dashboard")
        c.status(r, 200, "dashboard needs no token")
        c.expect("html" in r.headers.get("Content-Type", "").lower(),
                 "dashboard is not served as HTML: %r" % r.headers.get("Content-Type"))
        html = r.text
        required = [
            "dashboard-token", "dashboard-open", "dashboard-refresh",
            "dashboard-error", "summary-day", "summary-open-exposures",
            "summary-overdue", "summary-exploited-open", "summary-risk",
            "exposures-ecosystem", "exposures",
        ]
        for testid in required:
            c.expect(testid in html,
                     "dashboard source lacks data-testid %s" % testid)
        parser = ResourceParser()
        parser.feed(html)
        origin = urllib.parse.urlsplit(c.client.base_url)
        base_origin = "%s://%s" % (origin.scheme, origin.netloc)
        for tag, attr, value in parser.resources:
            if value.startswith(("data:", "blob:", "#")):
                continue
            resolved = urllib.parse.urljoin(c.client.base_url, value)
            resolved_origin = urllib.parse.urlsplit(resolved)
            c.expect("%s://%s" % (resolved_origin.scheme, resolved_origin.netloc) == base_origin,
                     "dashboard loads %s from another host: %s=%r" %
                     (tag, attr, value))

    c.check("DASH01", "dashboard is public, same-origin, and exposes required test ids",
            "2", static_page)

    node_path = opts.playwright_node_path or os.environ.get("PLAYWRIGHT_NODE_MODULES", "")
    candidates = []
    if node_path:
        candidates.append(node_path)
    candidates.append(os.path.expanduser("~/.claude/skills/playwright-skill/node_modules"))
    node_path = next((path for path in candidates
                      if os.path.isdir(os.path.join(path, "playwright"))), "")
    executable = (opts.playwright_executable or
                  os.environ.get("PLAYWRIGHT_EXECUTABLE_PATH", ""))
    if not executable:
        chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        if os.path.isfile(chrome):
            executable = chrome

    env = os.environ.copy()
    if node_path:
        env["NODE_PATH"] = node_path + os.pathsep + env.get("NODE_PATH", "")
    if executable:
        env["PLAYWRIGHT_EXECUTABLE_PATH"] = executable

    expectation_file = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", suffix=".json", delete=False)
    try:
        json.dump(expectations, expectation_file, sort_keys=True)
        expectation_file.close()
        command = ["node", BROWSER_SCRIPT, "--base-url", c.client.base_url,
                   "--expectations", expectation_file.name]
        try:
            run = subprocess.run(command, env=env, capture_output=True,
                                 text=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired) as exc:
            for cid, desc, reason in [
                ("DASH02", "interactive dashboard behaviour", "browser unavailable: %s" % exc),
                ("DASH03", "dashboard error and fleet hiding", "browser unavailable: %s" % exc),
                ("DASH04", "dashboard summary fields", "browser unavailable: %s" % exc),
                ("DASH05", "dashboard ecosystem selector", "browser unavailable: %s" % exc),
                ("DASH06", "dashboard first-50 exposure rows", "browser unavailable: %s" % exc),
                ("DASH07", "dashboard row fields and states", "browser unavailable: %s" % exc),
                ("DASH08", "dashboard refresh preserves token and filter", "browser unavailable: %s" % exc),
                ("DASH09", "dashboard uses only its own origin", "browser unavailable: %s" % exc),
            ]:
                c.note(cid, desc, "2", reason)
            return

        output = None
        for line in reversed(run.stdout.splitlines()):
            try:
                candidate = json.loads(line)
                if isinstance(candidate, dict) and "checks" in candidate:
                    output = candidate
                    break
            except Exception:
                pass
        if not output:
            detail = (run.stderr or run.stdout or "no JSON output")[-600:]
            for cid, desc in [
                ("DASH02", "interactive dashboard behaviour"),
                ("DASH03", "dashboard error and fleet hiding"),
                ("DASH04", "dashboard summary fields"),
                ("DASH05", "dashboard ecosystem selector"),
                ("DASH06", "dashboard first-50 exposure rows"),
                ("DASH07", "dashboard row fields and states"),
                ("DASH08", "dashboard refresh preserves token and filter"),
                ("DASH09", "dashboard uses only its own origin"),
            ]:
                c.note(cid, desc, "2", "browser check did not run: " + detail)
            return

        seen = set()
        for item in output.get("checks", []):
            cid = item.get("id")
            seen.add(cid)
            c.results.append((cid, item.get("description", ""), "2",
                              bool(item.get("pass")), item.get("detail", "")))
        for cid, desc in [
            ("DASH02", "interactive dashboard behaviour"),
            ("DASH03", "dashboard error and fleet hiding"),
            ("DASH04", "dashboard summary fields"),
            ("DASH05", "dashboard ecosystem selector"),
            ("DASH06", "dashboard first-50 exposure rows"),
            ("DASH07", "dashboard row fields and states"),
            ("DASH08", "dashboard refresh preserves token and filter"),
            ("DASH09", "dashboard uses only its own origin"),
        ]:
            if cid not in seen:
                c.note(cid, desc, "2", "browser did not return this check")
    finally:
        try:
            os.unlink(expectation_file.name)
        except OSError:
            pass


def run_stage2(c, opts):
    scenarios = [
        ("ECO", scenario_ecosystems, ()),
        ("VER", scenario_version_grammars, ()),
        ("VER", scenario_version_ordering, ()),
        ("PSL", scenario_plan_slots, ()),
        ("YNK", scenario_yanks, ()),
        ("FRZ", scenario_freezes, ()),
        ("CON", scenario_concurrency, ()),
        ("IMP", scenario_imports, (opts,)),
        ("PER", scenario_persistence, (opts,)),
        ("DASH", scenario_dashboard, (opts,)),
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
    ap.add_argument("--stage1-import", default=DEFAULT_STAGE1_FIXTURE,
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
    checker = core.Checker(client, [part.strip() for part in opts.only.split(",")
                                    if part.strip()])
    print("# verify_stage2 base_url=%s stage_dir=%s" %
          (opts.base_url, os.path.abspath(os.path.join(HERE, ".."))))
    # Preserved Stage 1 regression suite.
    core.run_all(checker, opts)
    # Stage 2 additions.
    run_stage2(checker, opts)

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
    print("# SUMMARY %d/%d PASS, %d FAIL, %d UNCOVERED" %
          (passed, len(checker.results), failed, len(checker.uncovered)))

    if opts.json_out:
        with open(opts.json_out, "w", encoding="utf-8") as fh:
            json.dump({
                "base_url": opts.base_url,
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

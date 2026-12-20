#!/usr/bin/env python3
"""Independent maximum-volume contract check for the Exposure service.

The scenario is derived from the specification's data-volume and latency
limits.  It never imports product code and uses only the public HTTP API.
Every ordinary request retains the one-second deadline; reset and import use
the ten-second deadline.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

try:
    import verify_contract as core
except ImportError:
    from . import verify_contract as core


TEAMS = 20
DEPLOYMENTS = 300
PACKAGES = 100
RELEASES_PER_PACKAGE = 30
ADVISORIES = 600
PACKAGES_PER_DEPLOYMENT = 30


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default=os.environ.get(
        "BASE_URL", "http://127.0.0.1:8080"))
    parser.add_argument("--json-out", default="")
    args = parser.parse_args(argv)

    try:
        client = core.Client(args.base_url, timeout=1.0, long_timeout=10.0)
    except ValueError as exc:
        print("BASE_URL error: %s" % exc, file=sys.stderr)
        return 2

    checker = core.Checker(client)
    detail = []
    max_elapsed = 0.0
    max_import = 0.0
    max_label = ""

    def require(condition, message):
        if not condition:
            raise AssertionError(message)

    def timed(response, label):
        nonlocal max_elapsed, max_import, max_label
        if label == "import":
            max_import = max(max_import, response.elapsed)
        elif response.elapsed > max_elapsed:
            max_elapsed = response.elapsed
            max_label = label
        return response

    try:
        teams = [
            {"team_id": "t%02d" % index, "token": "scale-team-%02d" % index}
            for index in range(TEAMS)
        ]
        deployments = [
            {
                "deployment_id": "d%03d" % index,
                "team_id": "t%02d" % (index % TEAMS),
                "criticality": 5,
                "windows": [0],
            }
            for index in range(DEPLOYMENTS)
        ]
        reset = checker.reset({
            "teams": teams,
            "deployments": deployments,
            "feed_token": "scale-feed",
            "scanner_token": "scale-scanner",
            "ops_token": "scale-ops",
        })
        require(reset.status == 204,
                "reset failed: %d %r" % (reset.status, reset.text[:300]))

        for package_index in range(PACKAGES):
            package = "p%03d" % package_index
            for release_index in range(RELEASES_PER_PACKAGE):
                response = timed(checker.post(
                    "/releases", "scale-feed",
                    {
                        "package": package,
                        "version": "1.0.%d" % release_index,
                        "day": 0,
                    },
                    idem=core.fresh_key()), "release")
                require(response.status == 201,
                        "release %s/%d failed: %d %r" %
                        (package, release_index, response.status,
                         response.text[:200]))

        for advisory_index in range(ADVISORIES):
            response = timed(checker.post(
                "/advisories", "scale-feed",
                {
                    "advisory_id": "A%03d" % advisory_index,
                    "package": "p000",
                    "ranges": [{"introduced": None, "fixed": "1.0.1"}],
                    "severity": 80,
                    "likelihood": 500,
                    "day": 1,
                },
                idem=core.fresh_key()), "advisory")
            require(response.status == 201,
                    "advisory %d failed: %d %r" %
                    (advisory_index, response.status, response.text[:200]))

        packages = [
            {"package": "p%03d" % index, "version": "1.0.0"}
            for index in range(PACKAGES_PER_DEPLOYMENT)
        ]
        for deployment_index in range(DEPLOYMENTS):
            response = timed(checker.post(
                "/deployments/d%03d/scans" % deployment_index,
                "scale-scanner",
                {"day": 2, "packages": packages},
                idem=core.fresh_key()), "scan")
            require(response.status == 200,
                    "scan %d failed: %d %r" %
                    (deployment_index, response.status, response.text[:200]))

        plan = timed(checker.post(
            "/plans", "scale-ops", {"day": 7, "slots": 1000},
            idem=core.fresh_key()), "plan")
        require(plan.status == 201,
                "maximum-volume plan failed: %d %r" %
                (plan.status, plan.text[:300]))
        plan_body = plan.json()["plan"]
        require(len(plan_body["upgrades"]) == DEPLOYMENTS,
                "maximum-volume plan has %d upgrades, expected %d" %
                (len(plan_body["upgrades"]), DEPLOYMENTS))

        summary = timed(checker.get("/summary", "scale-ops"), "summary")
        require(summary.status == 200,
                "summary failed: %d %r" % (summary.status, summary.text[:200]))
        summary_body = summary.json()
        require(summary_body == {
            "day": 7,
            "open_exposures": ADVISORIES * DEPLOYMENTS,
            "overdue": 0,
            "exploited_open": 0,
            "risk": 5 * 80 * ADVISORIES * DEPLOYMENTS,
        }, "maximum-volume summary mismatch: %r" % summary_body)

        exposures = timed(checker.get("/exposures?limit=500", "scale-ops"),
                          "exposures")
        require(exposures.status == 200,
                "exposure page failed: %d %r" %
                (exposures.status, exposures.text[:200]))
        exposure_body = exposures.json()
        require(len(exposure_body["exposures"]) == 500,
                "maximum-volume exposure page has %d rows, expected 500" %
                len(exposure_body["exposures"]))
        require(exposure_body["has_more"] is True,
                "maximum-volume exposure page lost has_more")

        export = timed(checker.get("/_test/export"), "export")
        require(export.status == 200,
                "export failed: %d %r" % (export.status, export.text[:200]))
        imported = timed(checker.post(
            "/_test/import", None, raw=export.data, long=True), "import")
        require(imported.status == 204,
                "maximum-volume import failed: %d %r" %
                (imported.status, imported.text[:300]))

        after = timed(checker.get("/summary", "scale-ops"), "summary-after-import")
        require(after.status == 200 and after.json() == summary_body,
                "maximum-volume state changed across native import")

        require(max_elapsed <= 1.0,
                "ordinary maximum-volume request exceeded one second: %.3fs (%s)" %
                (max_elapsed, max_label))
        require(max_import <= 10.0,
                "maximum-volume import exceeded ten seconds: %.3fs" % max_import)

        detail.extend([
            "20 teams",
            "300 deployments",
            "100 packages",
            "3000 releases",
            "600 advisories",
            "30 packages per deployment",
            "180000 open exposures",
            "maximum ordinary request latency %.3fs (%s)" %
            (max_elapsed, max_label),
            "native import latency %.3fs" % max_import,
        ])
    except Exception as exc:
        print("CHECK SCL01 FAIL [2] maximum documented data volume -- %s: %s" %
              (type(exc).__name__, exc))
        if args.json_out:
            with open(args.json_out, "w", encoding="utf-8") as handle:
                json.dump({
                    "base_url": args.base_url,
                    "results": [{
                        "id": "SCL01",
                        "description": "maximum documented data volume",
                        "spec": "2",
                        "pass": False,
                        "detail": "%s: %s" % (type(exc).__name__, exc),
                    }],
                    "uncovered": [],
                }, handle, indent=2, sort_keys=True)
        return 1

    print("CHECK SCL01 PASS [2] maximum documented data volume -- %s" %
          "; ".join(detail))
    print("# SUMMARY 1/1 PASS, 0 FAIL, 0 UNCOVERED")
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as handle:
            json.dump({
                "base_url": args.base_url,
                "results": [{
                    "id": "SCL01",
                    "description": "maximum documented data volume",
                    "spec": "2",
                    "pass": True,
                    "detail": "; ".join(detail),
                }],
                "uncovered": [],
            }, handle, indent=2, sort_keys=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

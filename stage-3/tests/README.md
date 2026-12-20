# Independent Stage 3 contract checker

This directory contains an independent, specification-first checker for the
Exposure service at Stage 3. It does not import, read, or depend on product
source. The Stage 1 regression suite is preserved in `verify_contract.py`; the
Stage 2 additions and combined runner are in `verify_stage2.py`; the Stage 3
additions are in `verify_stage3.py`; the real-browser dashboard check is in
`verify_dashboard_browser.js`; the maximum-volume scenario is in
`verify_scale.py`.

## Run

```sh
cd /Users/elviszygmanta/Desktop/DarkFactory/band-work
export BASE_URL=http://127.0.0.1:8081
python3 result/stage-2/tests/verify_stage2.py \
  --json-out /private/var/folders/m1/q4b_cg8s3s76w_487cqdv06h0000gn/T/opencode/stage-2-contract.json
```

Focused runs use check-id prefixes:

```sh
python3 result/stage-2/tests/verify_stage2.py --only ECO,VER,PSL
python3 result/stage-2/tests/verify_stage2.py --only YNK,FRZ,IMP,PER
python3 result/stage-2/tests/verify_stage2.py --only DASH
```

`BASE_URL` is configurable and defaults to `$BASE_URL` or
`http://127.0.0.1:8080`. Ordinary requests retain the specification's **1
second** deadline; reset and import retain the **10 second** deadline. The
runner does not relax either limit. Exit status is zero only when every
executed check passes. Every `CHECK` line includes its specification section;
`UNCOVERED` lines are always printed.

For the closing restart run:

```sh
python3 result/stage-2/tests/verify_stage2.py \
  --restart-cmd 'docker restart exposure-stage-2-local' \
  --json-out /private/var/folders/m1/q4b_cg8s3s76w_487cqdv06h0000gn/T/opencode/stage-2-contract.json
```

The optional `--export-out` file receives the exact bytes returned by
`GET /_test/export`.

## Browser check

The dashboard is exercised in real Chrome/Chromium when Playwright is
available. On this machine the runner auto-detects:

- `~/.claude/skills/playwright-skill/node_modules` for the Playwright package;
- `/Applications/Google Chrome.app/Contents/MacOS/Google Chrome` for the
  browser.

Both can be overridden without changing the checker:

```sh
python3 result/stage-2/tests/verify_stage2.py \
  --playwright-node-path /path/to/node_modules \
  --playwright-executable /path/to/chrome
```

The browser check is not allowed to infer interaction from static HTML. If no
browser runtime is available, DASH02-DASH09 are explicitly reported as
`UNCOVERED`; DASH01 still proves only that the public page is same-origin and
contains the required test ids.

## Maximum-volume check

Run the independent scale scenario after the ordinary contract suite. It
resets the service, so it must not run in the middle of another scenario:

```sh
python3 result/stage-2/tests/verify_scale.py \
  --base-url http://127.0.0.1:8080 \
  --json-out /private/var/folders/m1/q4b_cg8s3s76w_487cqdv06h0000gn/T/opencode/stage-2-scale.json
```

It creates the documented maximum state (20 teams, 300 deployments, 100
packages, 3,000 releases, 600 advisories, 30 packages per deployment, and
180,000 open exposures), then checks the maximum-volume plan, summary,
exposure page, export, and native import. Ordinary requests must finish within
one second and import within ten seconds.

## Fixture isolation

Every scenario resets the service with an isolated fixture before it runs.
Scenario-specific deployments and identities use unique ids, and package
versions are unique unless the check deliberately exercises equivalent
spellings. Dashboard data is rebuilt from scratch, including 58 exposures, so
the first-50 rule is observable without relying on prior state.

`fixtures/stage1-final-export.json` is an authentic export from the closed
Stage 1 product (running `server.py` SHA-256
`00648f667af82d0bef655787d6b977ce7e256081c7d5cbd20f8820287484486d`).
Fixture SHA-256 is
`64ed823d4e80aecc418ad381eda382f37dbb29dad91898d767ae9e75e3294dc8`.
It contains a team, deployment, two releases, advisory, scan, plan, the
highest accepted day, and all five completed idempotency responses. It is
used to prove Stage 1 import compatibility, exact pre-export replay, and
continued quarter position.

## Coverage map

| Check | Stage 2 ledger | Specification coverage |
|---|---|---|
| Stage 1 `INF01-INF06` | C01 | Delivery, health, reset, 1 s/10 s deadlines, 50 concurrent reads |
| Stage 1 `AUTH01-AUTH05` | C01 | Authentication, permissions, team scope, check order |
| Stage 1 `VAL01-VAL05` | C01, V01, V03 | Plain grammar, names/ids, body validation, advisory bounds |
| Stage 1 `FEED01-FEED04` | C01, E02-E04 | Releases, advisories, exploit flag, ecosystem in records |
| Stage 1 `DEP01-DEP04` | C01, E01, E04-E05 | Scan replacement, release checks, package order, changes |
| Stage 1 `EXP01-EXP06` | C01, E03-E04, V02 | Exposure lifecycle, ranges, fix-by, flags, order, pagination |
| Stage 1 `PLN01-PLN05` | C01, P02, P03-P05 | Plan legality, windows, slot cap, one per day, no state change |
| Stage 1 `SUM01-SUM02` | C01, P05 | Effective criticality, risk, overdue, exploited count |
| Stage 1 `TOK01-TOK04` | C01 | Token selectors, rotation, token history |
| Stage 1 `IDE01-IDE07` | C01, Y03, F03 | Key validation, refusal/success replay, conflict, concurrency, caller scope |
| Stage 1 `XFR01-XFR06` | C01, U04 | Export/import, invalid-import atomicity, restart persistence |
| `ECO01` | E02 | Invalid ecosystem type/value on releases, advisories, and scan entries |
| `ECO02` | E02 | Omitted ecosystem defaults to `plain` |
| `ECO03` | E01, E03-E05 | `(ecosystem, package)` identity, same-name coexistence in all four ecosystems, deployment sorting, ecosystem fields |
| `ECO04` | E04, E06 | Exposure ecosystem fields, valid filter, invalid filter, pagination compatibility |
| `ECO05` | E04 | Plan-upgrade ecosystem field |
| `VER01` | V01, V04, V06, V08 | Exact Wren, Heron, and Crane grammar acceptance/rejection |
| `VER02` | V01 | 64-character limit (including a valid over-64 epoched Heron version); advisory bounds use the advisory ecosystem |
| `VER03` | V02 | Equivalent release identity, equivalent scan spelling, exact text preservation, exposure closure |
| `VER04` | V05, V07, V09, P03 | Wren/Heron/Crane ordering through oldest-closing-release selection |
| `PSL01` | P01-P02 | Same non-plain target shares one slot across deployments; distinct ecosystems consume slots |
| `PSL02` | P01-P02 | Each plain upgrade consumes its own slot |
| `PSL03` | P01-P03 | Distinct target versions consume distinct slots; highest-weight deterministic order is preserved |
| `PSL04` | P04 | A non-closing exposure on one deployment/package is passed over while its closing exposure is still upgraded; no padding |
| `PSL05` | P01-P03 | Equivalent target spellings share one slot |
| `YNK01` | Y01 | Feed-only permission, exact body validation, key requirement, unknown release |
| `YNK02` | Y02-Y03 | Success shape, original released text with accepted request day (R2-1), equivalent spelling, duplicate, exact idempotency replay and reuse conflict |
| `YNK03` | Y01-Y03 | Stale-time order and replay-before-stale behavior |
| `YNK04` | Y04 | Plans skip yanked releases; scans may report them |
| `YNK05` | Y03 | Yank key remains scoped to the caller after token rotation |
| `FRZ01` | F01-F03 | Owning team/ops permissions, 404 scope, exact validation, 201 record, idempotency, caller scope, and R2-2 body/idempotency-before-stale plus stale-before-state precedence |
| `FRZ02` | F04 | Inclusive boundaries, multiple freezes, frozen deployment omitted regardless of window |
| `CON01` | Y03, F03 | Twenty concurrent same-key yank and freeze requests each produce one effect and identical responses; duplicate/conflict behavior remains exact |
| `CON02` | C01 | Fifty concurrent writes mixing release and advisory endpoints all complete within one second and are durably recorded |
| `SCL01` | C01 | Maximum documented state volume (20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories, 30 packages per deployment, 180,000 exposures) with unchanged request deadlines and native round trip |
| `IMP01` | U01-U03 | Authentic Stage 1 import using its exported tokens, all packages plain, quarter continuation, every pre-export response replayed exactly |
| `IMP02` | U04 | Native Stage 2 round trip with ecosystems/yanks/freezes; foreign, malformed, tampered, and schema-invalid imports are atomic |
| `PER01` | Y03, F03, U04 | Stage 2 state, yanks, freezes, exports, and idempotency responses survive restart |
| `DASH01` | D01-D02 | Public page, required test ids, no cross-origin resource |
| `DASH02` | D03, D05, D18 | Real browser controls, pre-open invisibility, invalid-token error, no fleet with error |
| `DASH03` | D03-D05, D18 | Successful open shows fleet and hides error |
| `DASH04` | D06-D10 | Five summary fields are exact plain decimal integers |
| `DASH05` | D11 | Exactly the empty/all and four ecosystem option values |
| `DASH06` | D12 | Direct children are only the first 50 rows in API order |
| `DASH07` | D13-D17 | Exact row id, package, version, due, and state |
| `DASH08` | D04-D05, D11-D12, D18 | Refresh rereads, preserves token/filter, and failed refresh hides fleet |
| `DASH09` | D01 | Every browser network request stays on the service origin |
| `REQ01` | S3-requires | Release without `requires` shows `requires: []` |
| `REQ02` | S3-requires | Release persists `requires` exactly |
| `REQ03` | S3-requires | `requires` may name a package with no release yet |
| `REQ04` | S3-requires | Up to ten requirements accepted |
| `REQ05` | S3-requires | More than ten requirements rejected |
| `REQ06` | S3-requires | At most once per release: duplicate package rejected |
| `REQ07` | S3-requires | Requirement names release's own package rejected |
| `REQ08` | S3-requires | Requirement names a package of the same ecosystem |
| `VIA01` | S3-via | `via` lists top-level requirer for a held requirement |
| `VIA02` | S3-via | `via` follows a chain of requirements |
| `VIA03` | S3-via | `via` uses existence-based `requires` for edges/top-level (range only affects hold) |
| `VIA04` | S3-via | `via` is package-sorted with no repeats |
| `VIA05` | S3-via | `via` is ecosystem-scoped: same-named package in another ecosystem does not appear |
| `PL301` | S3-plan-rule-3 | Rule 3 allows an upgrade that keeps requirements holding |
| `PL302` | S3-plan-rule-3 | Rule 3 blocks an upgrade that breaks a requirement |
| `PL401` | S3-plan-rule-4 | Plan takes a rule-3-allowed set that closes an exposure |
| `PL402` | S3-plan-rule-4 | Rule 4 takes a multi-package rule-3-allowed closing set (spec example, slots=3) |
| `PL403` | S3-plan-rule-4 | Rule 4 with too few slots: empty plan, no padding (spec example, slots=2) |
| `PL404` | S3-plan-rule-4 | Rule 4 with extra slots: still exactly the closing set (spec example, slots=5) |
| `PL405` | S3-plan-rule-4 | Rule 3 is ecosystem-scoped: same-named package in another ecosystem does not block |
| `POL01` | S3-starting-policy | Starting policy picks oldest rule-3-allowed closing version |
| `POL02` | S3-starting-policy | Starting policy passes over an uncloseable exposure |
| `ASF01` | S3-as-of | `as_of=0` shows the fleet at the end of day 0 |
| `ASF02` | S3-as-of | `as_of=1` shows exposures open at the end of day 1 |
| `ASF03` | S3-as-of | Non-integer `as_of` is 422 `validation_failed` |
| `ASF04` | S3-as-of | `as_of` above the highest accepted day is 422 |
| `ASF05` | S3-as-of | `summary` day is `as_of` and counts are as of that day |
| `ASF06` | S3-as-of | Deployment `last_scan_day` is the latest scan up to `as_of` |
| `ASF07` | S3-as-of | `as_of` is validated after `limit` |
| `ASF08` | S3-as-of | Deployment `as_of` with no scan up to that day: `packages: []`, `last_scan_day: null` |
| `ASF09` | S3-as-of | `as_of` validated after `limit` and `after` (ordering) |
| `IM301` | S3-import | Stage-2 export import replays prior responses exactly |
| `IM302` | S3-import | `as_of` must be at least the highest imported day |
| `IM303` | S3-import | Import `as_of` floor survives container restart (requires `--restart-cmd`) |

## Beyond the shipped Stage 2 smoke sample

The shipped `test/stage_2/test_sample.py` is explicitly a happy-path sample.
It covers one package-identity flow, four example version comparisons, one
equivalent spelling, one invalid ecosystem, one grouped-slot plan, one yank,
one freeze creation, one dashboard summary/row, and one simulated quarter.
The independent checker adds the behavior that sample does not cover:

- invalid ecosystem types on advisories and scans, ecosystem-filter errors,
  and the exact ordering of same-name packages;
- complete grammar tables and ordering boundaries for Wren, Heron, and Crane,
  the 64-character limit, equivalence, and exact request-text preservation;
- plain-slot accounting, distinct targets/ecosystems, equivalent target
  groups, pass-over behavior, and no-padding rules;
- yank/freeze caller permissions, validation, error precedence, exact
  idempotency/refusal replay, caller scope, intervals, multiple freezes,
  concurrent same-key requests, and restart;
- authentic Stage 1 import, every pre-export response, continued quarter
  position, native Stage 2 round trip, and atomic invalid imports;
- dashboard invalid-token behavior, exact selector values, filtering, the
  first-50 boundary and order, every row field, refresh, and cross-origin
  requests;
- the complete continuing Stage 1 contract with unchanged deadlines;
- the maximum documented state volume and maximum-volume plan, summary,
  exposure, export, and import behavior with unchanged deadlines.

## Deliberately uncovered or harness-owned

The checker does not claim to prove non-HTTP behavior from API responses:

- startup-to-first-healthy within 60 seconds;
- enforced 2 vCPU / 3 GiB limits;
- an ungraceful kill with no shutdown hook;
- a full 180-day quarter history (maximum state volume itself is covered by
  `SCL01`);
- quarter loss, which has no API in the continuing specification;
- exact error-message wording;
- the shipped harness's own export-schema/internal checks;
- `as_of=0`/`as_of=1` may fail once mutations have advanced `highest_day`, because
  `import_highest_day` is elevated by mutation operations (see the Stage 3 verifier
  report for details);
- Stage-2 import `as_of` floor persistence across container restart (F6): the floor
  is an in-memory instance attribute (`import_highest_day`) that is never written to
  the DB and not loaded at startup; lost on `docker kill` + restart. Proving this
  requires `--restart-cmd` support in the checker, which `verify_stage3.py` does not
  yet implement. Covered by the Reviewer's DR-4 probe instead.
- Checker restart support: `verify_stage3.py` accepts `--restart-cmd` but no scenario
  uses it; restart-aware checks (import floor persistence, SIGKILL durability of
  stage-3 state) are owned by the Coordinator's isolated harness and the Reviewer's
  DR probes.

These remain visible as `UNCOVERED` or are owned by the Coordinator's isolated
container harness and Reviewer's exact-revision review. In particular, the
checker does **not** assume that the shipped harness covers any Stage 2
requirement: the ledger map above is the independent coverage record.

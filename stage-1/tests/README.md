# Independent Stage 1 contract checker

`verify_contract.py` is a standalone, stdlib-only checker written from
`starfield-buildathon-2026/challenges/exposure/spec/stage-1.md`. It does not
import, read or depend on the product implementation. Each scenario resets the
service with an isolated fixture before it runs, so scenarios are independent.

## Run

```sh
export BASE_URL=http://127.0.0.1:8080
python3 stage-1/tests/verify_contract.py
python3 stage-1/tests/verify_contract.py --only INF,AUTH --json-out /tmp/s1.json
python3 stage-1/tests/verify_contract.py \
  --export-out /tmp/s1-export.json \
  --restart-cmd 'docker restart <container-name>'
```

`BASE_URL` defaults to `$BASE_URL` or `http://127.0.0.1:8080`. Exit status is 0
only when every executed check passes. Every `CHECK` line carries a spec-section
reference; `UNCOVERED` lines are always printed even when everything passes.

## Coverage map

| Checks | Spec area |
|---|---|
| INF01–INF06 | §2 delivery, health (§4), reset (§4), timeouts, 50 in flight |
| AUTH01–AUTH05 | §5 callers, permissions, 404-vs-403, §4 check order |
| VAL01–VAL05 | §3 versions, ranges, names/ids; §4 body shape, unknown fields, malformed JSON; §7 severity/likelihood |
| FEED01–FEED04 | §6 releases, §7 advisories and exploited flag |
| DEP01–DEP04 | §8 scans, replacement, ordering, unknown_release, changes |
| EXP01–EXP06 | §1 rule 2, §3 range boundaries, §9 open/close/reopen, fix_by, flags, ordering, pagination (including nonexistence cursors) and filters |
| PLN01–PLN05 | §1 rules 3–4, §10 plan legality, full-slot rule, one plan per day, no state change, full plans have exactly `slots` closing upgrades |
| SUM01–SUM02 | §8 effective criticality, §11 weight, overdue and exploited counts |
| TOK01–TOK04 | §5 all four /tokens selectors, token rotation, token_taken history, selector validation |
| IDE01–IDE07 | §12 key presence/length, success and refusal replay, reuse conflict, replay before stale_time, caller-scoped keys, concurrency |
| XFR01–XFR06 | §13 unmodified export/import round trip, foreign/malformed/tampered/schema-invalid rejection with state preserved, §2/§12/§13 restart persistence |

## Deliberately not asserted

- The exact `message` text of an error (§4 leaves it as `<text>`).
- The export document schema (§13 says the format is the service's own).
- The §14 starting policy: it is explicitly not a requirement. Plans are
  checked for legality and the full-slot rule, not for matching that policy.
- Quarter loss (§11) has no API in Stage 1.
- CPU/memory caps and start-to-first-healthy need the container harness; the
  checker only measures observable request latency and offers a restart hook.

## Token selector decision (§5)

The §5 prose and worked example conflicted. The coordinator resolved it on
shared task #5: there are four mutually exclusive selectors — `team_id`,
`role`, `feed`, `scanner`. Every `/tokens` body carries exactly `token`, `day`
and one selector. The checker now asserts this strictly:

- team: `{"team_id":"t1","token":"...","day":12}`
- feed/scanner, either explicit form: `{"role":"feed",...}` or
  `{"feed":true,...}` (likewise `role:"scanner"` or `scanner:true`)
- the response echoes `{"token":{"<selector>":<value>,"day":<day>}}` and never
  repeats the new token
- `role` other than feed/scanner, false or non-boolean feed/scanner, multiple
  selectors, a missing selector, extra fields, a missing `token`/`day` or a
  negative `day` are all `422 validation_failed`

TOK03 exercises all four selectors; IDE07 asserts caller-scoped replay after a
scanner rotation using the `role` form. No ambiguity is left open in the checker.

## Additional review rulings applied (task #5)

- **AMB-2 (§13):** the round trip imports the exact bytes returned by
  `/_test/export` (`--export-out` also writes those bytes). XFR04/XFR05 reject
  a value-tampered export and an extra-field export with 422; every rejected
  import is followed by an equality check on deployment, exposures, summary
  and the raw export bytes (byte-for-byte unchanged).
- **AMB-3 (§9):** well-formed cursors that do not name an existing exposure
  (before the first pair, past the end, and a foreign-team pair) return 200
  with the exposures strictly after that sort pair — never 404 or 422.
- **AMB-4 (§1 rule 4 / §10):** PLN05 uses a four-deployment fixture to assert
  that a full plan has exactly `slots` upgrades and that they close exposures.
- **AMB-5 (§5):** covered by the token selector decision above.

# Stage 1 contract coverage

Source: `challenges/exposure/spec/stage-1.md` (verbatim in room task #4).
Checker: `python3 tests/verify_contract.py --base-url http://127.0.0.1:<port> [--container <name>]`

The checker starts from `POST /_test/reset`, builds its own fixtures, and prints one `PASS/FAIL <id>` line per row. The coordinator ticks the final column when the check is green against the implementer's committed revision.

| id | § | Requirement | How `verify_contract.py` checks it | green |
|---|---|---|---|---|
| S1 | §1 | Highest accepted day rises only with 200/201; stale day refused; state unchanged by refusal | `POST /releases` at day 5 succeeds; same-op day 4 returns `409 stale_time`; a later read proves the refused release was not stored | |
| S1-2 | §1 | What a deployment runs is what its latest scan reported; nothing else changes it | After scan sets pkg@1.0.0, a plan is created but deployment packages remain 1.0.0 until a new scan reports the upgrade | |
| S1-3 | §1 | Exposure exists exactly while deployment runs advisory's package at a version inside a range | Scan into range opens exposure; scan to a fixed version closes it; re-scan into range opens a new exposure (see S9-reopen) | |
| S1-4 | §1 | Plan upgrades only deployments whose windows include plan day | Two exposed deployments, only one has window containing plan day; plan upgrades only the window-matching one | |
| S1-5 | §1 | Plan upgrades only packages the deployment runs, only to a released newer version | Deployment runs libz@1.0.0; plan never proposes unrun package or non-released/older version; upgrade version is released and > current | |
| S1-6 | §1 | Plan makes at most `slots` upgrades and at most one per deployment and package | With slots=1 and two eligible exposures, plan contains exactly 1 upgrade; no deployment/package pair repeated | |
| S1-7 | §1 | Plan makes fewer than `slots` upgrades only when no further allowed upgrade would close an open exposure | With slots=5 but only 1 closable exposure, plan contains 1 upgrade | |
| S1-8 | §1 | Exposure fix_by set when exposure opens and never changes | Record fix_by on open; later criticality change and later day advance do not alter stored fix_by | |
| S2 | §2 | `GET /health` returns 200 when ready | `GET /health` -> 200 | |
| S2-2 | §2 | State survives container restart (kill, no graceful shutdown) incl. idempotency responses | Record a response, `docker restart --signal KILL <container>` (when `--container` given), then confirm state and an idempotent replay return the same body/status; skipped with WARN when no container name supplied | |
| S3 | §3 | Day is integer >=0; lower-than-highest accepted day -> `409 stale_time` | Day -1 / wrong type rejected as 422; lower day on state-changing op -> 409 stale_time | |
| S3-2 | §3 | Version is MAJOR.MINOR.PATCH (<=9 digits, no leading zero except 0), compared component-wise | Accepts `1.10.0` > `1.9.0` ordering via range logic; rejects `01.2.3`, `1.2`, `1.2.3.4`, `-1.0.0`, `1.02.3`, `a.b.c` as 422 | |
| S3-3 | §3 | Range: introduced/fixed null-or-version; v inside when >=introduced (or null) and <fixed (or null); if both versions introduced < fixed | Invalid range (introduced >= fixed, bad version) rejected 422; range matching exercised by exposure open/close checks | |
| S3-4 | §3 | Names/ids match required patterns; ordering is string character-by-character | Invalid package name / id rejected 422; exposure listing order verified as deployment_id then advisory_id string order | |
| S4 | §4 | `/_test/reset` replaces all state, returns 204; invalid body 422 and changes nothing | Reset returns 204; invalid reset body (bad field/type) returns 422; state before invalid reset remains intact | |
| S4-2 | §4 | Error shape is `{"error":{"code","message"}}` with documented status | Error responses checked for status and `error.code` (and object shape) | |
| S4-3 | §4 | Malformed body / missing field / wrong type / out-of-range -> 422 validation_failed | Malformed JSON, missing required field, wrong type, out-of-range severity/criticality/window/day exercised | |
| S4-4 | §4 | Request body/object with a field not named for it -> 422 validation_failed | Extra/unknown field in body rejected 422 | |
| S4-5 | §4 | Unknown id in path -> 404 not_found | GET unknown deployment/advisory returns 404 not_found | |
| S4-6 | §4 | Check order: token, permission, path ids, body, repeated key (§12), stale_time (§3), then state needed | Confirmed by: bad token on valid path -> 401; good-but-wrong token -> 403; team on other team's deployment -> 404 (before body); bad body with good auth/path -> 422; reused idempotency key with different body -> 409 before stale_time; stale day with fresh key -> 409 stale_time | |
| S5 | §5 | Auth required except /health and /_test/*; missing/unknown token -> 401 | No-auth request to protected endpoint -> 401; unknown bearer -> 401 | |
| S5-2 | §5 | Known token not allowed to make the call -> 403 forbidden | Team token on ops-only endpoint (e.g. POST /plans) -> 403; scanner on /advisories -> 403 | |
| S5-3 | §5 | Another team's deployment is 404 to a team, not 403 | Team t2 GET/scan context cannot read t1 deployment -> 404 not_found | |
| S5-4 | §5 | POST /tokens: ops gives new token; body names exactly one of role(feed|scanner) and team_id; unknown team 404; token already held -> 409 token_taken; answer does not repeat token | Rotate team token -> 200 `{"token":{"team_id","day"}}` (no token value); unknown team -> 404; reusing an ever-held token -> 409 token_taken | |
| S5-5 | §5 | After rotation old token is unknown and new one acts as caller; caller keeps idempotency keys across token change | Old token -> 401; new token works; an idempotency key used before rotation is still recognized after rotation (replay returns same response) | |
| S6 | §6 | POST /releases (feed) stores release; package exists once it has a release | Release returns 201 with release object; released package/version is usable by scans | |
| S6-2 | §6 | Releasing an already-released package/version -> 409 already_released | Duplicate release -> 409 already_released | |
| S7 | §7 | POST /advisories: 1-10 ranges, severity 0-100, likelihood 0-1000; package need not exist; accepted 201 with published_day/exploited_day:null | Advisory for unreleased package accepted 201; response shape matches spec; bad ranges/count/severity/likelihood rejected 422 | |
| S7-2 | §7 | Known advisory_id -> 409 already_exists | Re-post same advisory_id -> 409 already_exists | |
| S7-3 | §7 | POST /advisories/{id}/exploited sets exploited_day; already flagged -> 409 already_exploited | First flag -> 200 with exploited_day; second -> 409 already_exploited | |
| S7-4 | §7 | GET /advisories/{id} (ops) returns advisory | Returns stored advisory; unknown id -> 404 | |
| S8 | §8 | POST /deployments/{id}/scans replaces what deployment runs; empty list means runs nothing; duplicate package -> 422; unreleased package/version -> 409 unknown_release | Scan replaces packages; empty scan clears; duplicate package in one scan -> 422; unreleased -> 409 unknown_release | |
| S8-2 | §8 | GET /deployments/{id} returns deployment with packages in package order and last_scan_day (null before first scan) | Before scan last_scan_day null; after scan packages sorted by package name, last_scan_day set | |
| S8-3 | §8 | POST /deployments/{id}/changes (ops) requires day and >=1 of criticality/windows; updates record; affects future plans/weights; does not move fix_by of open exposure | Change updates criticality/windows; subsequent plan uses new windows; fix_by of an already-open exposure unchanged after change | |
| S9 | §9 | Exposure opens on day rule 2 starts to hold (via scan or advisory publication) and closes when it stops; reopen is a new exposure | Scan-first then advisory opens; advisory-first then scan opens; scan to fixed version closes; re-scan into range opens new exposure with new opened_day/fix_by | |
| S9-2 | §9 | Exposure fields: version, fix_by by severity band, exploited flag, overdue flag | Exposure object contains required fields; severity bands 90+/70-89/40-69/<40 map to +7/+30/+90/+180 | |
| S9-3 | §9 | GET /exposures: open exposures in deployment_id then advisory_id order; team sees only own; ops sees all; pagination after/limit; unknown/other-team deployment_id -> 404; bad limit/after -> 422 | Ordering checked; team filtered; ops sees all; after/limit paginates with has_more; bad after/limit -> 422; other-team/unknown deployment_id -> 404 | |
| S10 | §10 | POST /plans (ops): slots 0-1000; one plan per day -> 409 already_planned; follows rules 3-4 | Plan created 201; duplicate day -> 409 already_planned; plan respects slots/windows/one-per-deployment-package/released-newer/closes-exposure | |
| S10-2 | §10 | A plan changes nothing a deployment runs | After plan, deployment packages unchanged until scanner reports | |
| S11 | §11 | Weight = criticality * severity * (10 if exploited_day<=d else 1) * (5 if d>fix_by else 1); uses deployment criticality on day d | GET /summary risk equals hand-computed sum for constructed scenario (incl. exploited multiplier, overdue multiplier, criticality after change) | |
| S11-2 | §11 | GET /summary returns day/open_exposures/overdue/exploited_open/risk as of highest accepted day | Summary fields match expected counts/sums; overdue counts exposures with highest accepted day > fix_by | |
| S12 | §12 | Idempotency-Key required (1-200 chars) on listed POSTs; missing/invalid -> 422 | Missing Idempotency-Key on POST /releases -> 422; empty/too-long key -> 422 | |
| S12-2 | §12 | Same key + same body returns first response (status+body), changes nothing; includes refusals | Replay of successful release returns same 201/body and no duplicate; replay of a refusal returns same refusal | |
| S12-3 | §12 | Same key with different body or different path -> 409 idempotency_key_reuse | Different body same key -> 409; same key different path -> 409 | |
| S12-4 | §12 | Keys scoped to caller, not token; repeat recognised before stale_time | After token rotation, replay with old key (used before rotation) recognized; stale-day retry of earlier request returns original response (not stale_time) | |
| S12-5 | §12 | Repeat recognised after container restart | (with --container) replay same key+body after kill-restart returns identical status/body | |
| S13 | §13 | GET /_test/export returns JSON document; POST /_test/import restores state (tokens/teams/deployments/releases/advisories/scans/changes/new tokens/exposures/plans/highest accepted day/idempotency responses) and returns 204; service behaves as exporter would have | Export, reset to empty, import, then verify a previously-created resource, an idempotency replay, and highest-day/stale behavior match pre-export | |
| S13-2 | §13 | Import of a document the service did not produce -> 422 validation_failed and changes nothing | Import garbage/foreign JSON -> 422; existing state unchanged | |

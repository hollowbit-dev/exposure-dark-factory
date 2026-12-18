#!/usr/bin/env python3
"""Exposure Stage 1 HTTP service.

The service deliberately uses only Python's standard library.  A single SQLite
connection, protected by a process-wide lock, makes each request's read/modify/
write cycle atomic.  FULL synchronous commits happen before a response is sent.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import signal
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit


ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")
EXPORT_DOMAIN = b"exposure-stage-1-export-integrity-v1"
EXPORT_FORMAT = "exposure-stage-1-export"

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS teams (
    team_id TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS callers (
    caller_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    team_id TEXT,
    token TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS token_history (
    token TEXT PRIMARY KEY,
    caller_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS deployments (
    deployment_id TEXT PRIMARY KEY,
    team_id TEXT NOT NULL,
    criticality INTEGER NOT NULL,
    windows TEXT NOT NULL,
    packages TEXT NOT NULL,
    last_scan_day INTEGER
);
CREATE TABLE IF NOT EXISTS releases (
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    day INTEGER NOT NULL,
    major INTEGER NOT NULL,
    minor INTEGER NOT NULL,
    patch INTEGER NOT NULL,
    PRIMARY KEY (package, version)
);
CREATE TABLE IF NOT EXISTS advisories (
    advisory_id TEXT PRIMARY KEY,
    package TEXT NOT NULL,
    ranges TEXT NOT NULL,
    severity INTEGER NOT NULL,
    likelihood INTEGER NOT NULL,
    published_day INTEGER NOT NULL,
    exploited_day INTEGER
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL,
    day INTEGER NOT NULL,
    packages TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL,
    day INTEGER NOT NULL,
    criticality INTEGER,
    windows TEXT
);
CREATE TABLE IF NOT EXISTS exposures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    opened_day INTEGER NOT NULL,
    fix_by INTEGER NOT NULL,
    closed_day INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS exposures_open_pair
    ON exposures(deployment_id, advisory_id) WHERE closed_day IS NULL;
CREATE INDEX IF NOT EXISTS exposures_open_order
    ON exposures(closed_day, deployment_id, advisory_id);
CREATE TABLE IF NOT EXISTS plans (
    day INTEGER PRIMARY KEY,
    slots INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS plan_upgrades (
    plan_day INTEGER NOT NULL,
    position INTEGER NOT NULL,
    deployment_id TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    PRIMARY KEY (plan_day, position)
);
CREATE TABLE IF NOT EXISTS idempotency (
    caller_id TEXT NOT NULL,
    key TEXT NOT NULL,
    path TEXT NOT NULL,
    body TEXT NOT NULL,
    status INTEGER NOT NULL,
    response TEXT NOT NULL,
    PRIMARY KEY (caller_id, key)
);
"""

EXPORT_TABLES = {
    "meta": ("key", "value"),
    "teams": ("team_id",),
    "callers": ("caller_id", "kind", "team_id", "token"),
    "token_history": ("token", "caller_id"),
    "deployments": (
        "deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"
    ),
    "releases": ("package", "version", "day", "major", "minor", "patch"),
    "advisories": (
        "advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"
    ),
    "scans": ("id", "deployment_id", "day", "packages"),
    "changes": ("id", "deployment_id", "day", "criticality", "windows"),
    "exposures": (
        "id", "deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by", "closed_day"
    ),
    "plans": ("day", "slots"),
    "plan_upgrades": ("plan_day", "position", "deployment_id", "package", "version"),
    "idempotency": ("caller_id", "key", "path", "body", "status", "response"),
}


def json_text(value: Any) -> str:
    # ASCII escaping also keeps arbitrary JSON token strings (including escaped
    # surrogate code points) serializable throughout export and replay.
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def version_parts(version: str) -> tuple[int, int, int]:
    match = VERSION_RE.fullmatch(version)
    if not match:
        raise ValidationError("invalid version")
    return tuple(int(part) for part in match.groups())


def in_ranges(version: str, ranges: list[dict[str, str | None]]) -> bool:
    parts = version_parts(version)
    for item in ranges:
        introduced = item["introduced"]
        fixed = item["fixed"]
        if introduced is not None and parts < version_parts(introduced):
            continue
        if fixed is not None and parts >= version_parts(fixed):
            continue
        return True
    return False


def fix_by_for(opened_day: int, severity: int) -> int:
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


class APIError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def body(self) -> dict[str, Any]:
        return {"error": {"code": self.code, "message": self.message}}


class ValidationError(APIError):
    def __init__(self, message: str = "validation failed"):
        super().__init__(422, "validation_failed", message)


def require(condition: bool, message: str = "validation failed") -> None:
    if not condition:
        raise ValidationError(message)


def is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def object_fields(
    body: Any, required: set[str], optional: set[str] | None = None
) -> dict[str, Any]:
    require(isinstance(body, dict), "body must be an object")
    optional = optional or set()
    require(required <= set(body), "missing field")
    require(set(body) <= required | optional, "unknown field")
    return body


def valid_day(value: Any) -> int:
    require(is_int(value) and value >= 0, "day must be a non-negative integer")
    return value


def valid_id(value: Any, label: str = "id") -> str:
    require(isinstance(value, str) and ID_RE.fullmatch(value) is not None, f"invalid {label}")
    return value


def valid_package(value: Any) -> str:
    require(isinstance(value, str) and PACKAGE_RE.fullmatch(value) is not None, "invalid package")
    return value


def valid_version(value: Any) -> str:
    require(isinstance(value, str), "invalid version")
    version_parts(value)
    return value


def valid_windows(value: Any) -> list[int]:
    require(isinstance(value, list) and len(value) > 0, "invalid windows")
    require(all(is_int(item) and 0 <= item <= 6 for item in value), "invalid windows")
    require(len(set(value)) == len(value), "duplicate window")
    return value


def valid_criticality(value: Any) -> int:
    require(is_int(value) and 1 <= value <= 5, "invalid criticality")
    return value


def valid_token(value: Any) -> str:
    require(isinstance(value, str) and len(value) > 0, "invalid token")
    return value


class ExposureService:
    def __init__(self, database_path: str):
        self.database_path = database_path
        parent = os.path.dirname(database_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(database_path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA busy_timeout=30000")
        self.db.executescript(SCHEMA)
        self.db.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('highest_day', '0')")

    def close(self) -> None:
        with self.lock:
            self.db.close()

    def begin(self) -> None:
        self.db.execute("BEGIN IMMEDIATE")

    def commit(self) -> None:
        self.db.execute("COMMIT")

    def rollback(self) -> None:
        if self.db.in_transaction:
            self.db.execute("ROLLBACK")

    def highest_day(self) -> int:
        row = self.db.execute("SELECT value FROM meta WHERE key='highest_day'").fetchone()
        return int(row["value"])

    def caller_for_token(self, authorization: str | None) -> sqlite3.Row:
        if authorization is None or not authorization.startswith("Bearer "):
            raise APIError(401, "unauthenticated", "missing or unknown token")
        token = authorization[7:]
        if not token:
            raise APIError(401, "unauthenticated", "missing or unknown token")
        row = self.db.execute("SELECT * FROM callers WHERE token=?", (token,)).fetchone()
        if row is None:
            raise APIError(401, "unauthenticated", "missing or unknown token")
        return row

    @staticmethod
    def authorize(caller: sqlite3.Row, *allowed: str) -> None:
        if caller["kind"] not in allowed:
            raise APIError(403, "forbidden", "caller may not perform this operation")

    def deployment_row(self, deployment_id: str) -> sqlite3.Row:
        row = self.db.execute(
            "SELECT * FROM deployments WHERE deployment_id=?", (deployment_id,)
        ).fetchone()
        if row is None:
            raise APIError(404, "not_found", "unknown deployment")
        return row

    def advisory_row(self, advisory_id: str) -> sqlite3.Row:
        row = self.db.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
        if row is None:
            raise APIError(404, "not_found", "unknown advisory")
        return row

    @staticmethod
    def deployment_json(row: sqlite3.Row) -> dict[str, Any]:
        packages = json.loads(row["packages"])
        packages.sort(key=lambda item: item["package"])
        return {
            "deployment_id": row["deployment_id"],
            "team_id": row["team_id"],
            "criticality": row["criticality"],
            "windows": json.loads(row["windows"]),
            "packages": packages,
            "last_scan_day": row["last_scan_day"],
        }

    @staticmethod
    def advisory_json(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "advisory_id": row["advisory_id"],
            "package": row["package"],
            "ranges": json.loads(row["ranges"]),
            "severity": row["severity"],
            "likelihood": row["likelihood"],
            "published_day": row["published_day"],
            "exploited_day": row["exploited_day"],
        }

    def mutate(
        self,
        caller: sqlite3.Row,
        path: str,
        body: dict[str, Any],
        key: str,
        operation: Callable[[], tuple[int, dict[str, Any]]],
    ) -> tuple[int, str]:
        body_text = json_text(body)
        # The service lock makes this lookup atomic with respect to every other
        # mutation. Replays are read-only: do not make them queue a write
        # transaction behind the first request's durable commit.
        previous = self.db.execute(
            "SELECT * FROM idempotency WHERE caller_id=? AND key=?", (caller["caller_id"], key)
        ).fetchone()
        if previous is not None:
            if previous["path"] != path or previous["body"] != body_text:
                raise APIError(409, "idempotency_key_reuse", "key was used for another request")
            return previous["status"], previous["response"]

        self.begin()
        try:
            day = body["day"]
            try:
                if day < self.highest_day():
                    raise APIError(409, "stale_time", "request day is older than the highest accepted day")
                status, response_body = operation()
                response_text = json_text(response_body)
            except APIError as error:
                # Body/auth/path validation happens before this method.  Errors
                # reaching this block are stale-time or state refusals and are
                # therefore completed responses for idempotent replay.
                status = error.status
                response_text = json_text(error.body())

            self.db.execute(
                "INSERT INTO idempotency(caller_id,key,path,body,status,response) VALUES (?,?,?,?,?,?)",
                (caller["caller_id"], key, path, body_text, status, response_text),
            )
            if status in (200, 201) and day > self.highest_day():
                self.db.execute(
                    "INSERT INTO meta(key,value) VALUES ('highest_day',?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (str(day),),
                )
            self.commit()
            return status, response_text
        except Exception:
            self.rollback()
            raise

    # ---- Reset and state transfer -------------------------------------------------

    def reset(self, body: Any) -> None:
        fields = object_fields(body, {"teams", "deployments", "feed_token", "scanner_token", "ops_token"})
        require(isinstance(fields["teams"], list), "teams must be a list")
        require(isinstance(fields["deployments"], list), "deployments must be a list")
        feed_token = valid_token(fields["feed_token"])
        scanner_token = valid_token(fields["scanner_token"])
        ops_token = valid_token(fields["ops_token"])

        teams: list[tuple[str, str]] = []
        team_ids: set[str] = set()
        all_ids: set[str] = set()
        tokens: set[str] = set()
        for item in fields["teams"]:
            item = object_fields(item, {"team_id", "token"})
            team_id = valid_id(item["team_id"], "team_id")
            token = valid_token(item["token"])
            require(team_id not in all_ids, "duplicate id")
            require(token not in tokens, "duplicate token")
            all_ids.add(team_id)
            team_ids.add(team_id)
            tokens.add(token)
            teams.append((team_id, token))

        for token in (feed_token, scanner_token, ops_token):
            require(token not in tokens, "duplicate token")
            tokens.add(token)

        deployments: list[tuple[str, str, int, str]] = []
        for item in fields["deployments"]:
            item = object_fields(item, {"deployment_id", "team_id", "criticality", "windows"})
            deployment_id = valid_id(item["deployment_id"], "deployment_id")
            team_id = valid_id(item["team_id"], "team_id")
            criticality = valid_criticality(item["criticality"])
            windows = valid_windows(item["windows"])
            require(deployment_id not in all_ids, "duplicate id")
            require(team_id in team_ids, "unknown team")
            all_ids.add(deployment_id)
            deployments.append((deployment_id, team_id, criticality, json_text(windows)))

        self.begin()
        try:
            self.clear_state()
            self.db.executemany("INSERT INTO teams(team_id) VALUES (?)", [(item[0],) for item in teams])
            for deployment_id, team_id, criticality, windows in deployments:
                self.db.execute(
                    "INSERT INTO deployments(deployment_id,team_id,criticality,windows,packages,last_scan_day) "
                    "VALUES (?,?,?,?, '[]', NULL)",
                    (deployment_id, team_id, criticality, windows),
                )
            callers = [("feed", "feed", None, feed_token), ("scanner", "scanner", None, scanner_token),
                       ("ops", "ops", None, ops_token)]
            callers.extend((f"team:{team_id}", "team", team_id, token) for team_id, token in teams)
            self.db.executemany(
                "INSERT INTO callers(caller_id,kind,team_id,token) VALUES (?,?,?,?)", callers
            )
            self.db.executemany(
                "INSERT INTO token_history(token,caller_id) VALUES (?,?)",
                [(row[3], row[0]) for row in callers],
            )
            self.db.execute("INSERT INTO meta(key,value) VALUES ('highest_day','0')")
            self.commit()
        except Exception:
            self.rollback()
            raise

    def clear_state(self) -> None:
        for table in (
            "idempotency", "plan_upgrades", "plans", "exposures", "changes", "scans", "advisories",
            "releases", "deployments", "token_history", "callers", "teams", "meta",
        ):
            self.db.execute(f"DELETE FROM {table}")
        self.db.execute("DELETE FROM sqlite_sequence")

    def export_document(self) -> dict[str, Any]:
        state: dict[str, Any] = {}
        for table, columns in EXPORT_TABLES.items():
            order = ", ".join(columns)
            rows = self.db.execute(f"SELECT {order} FROM {table} ORDER BY {order}").fetchall()
            state[table] = [{column: row[column] for column in columns} for row in rows]
        digest = hmac.new(EXPORT_DOMAIN, json_text(state).encode("utf-8"), hashlib.sha256).hexdigest()
        return {"format": EXPORT_FORMAT, "version": 1, "state": state, "sha256": digest}

    @staticmethod
    def validate_export_document(document: Any) -> dict[str, Any]:
        require(isinstance(document, dict), "invalid export document")
        require(set(document) == {"format", "version", "state", "sha256"}, "invalid export document")
        require(document["format"] == EXPORT_FORMAT, "foreign export document")
        require(document["version"] == 1 and is_int(document["version"]), "invalid export version")
        require(isinstance(document["sha256"], str), "invalid export integrity")
        state = document["state"]
        require(isinstance(state, dict) and set(state) == set(EXPORT_TABLES), "invalid export state")
        expected = hmac.new(EXPORT_DOMAIN, json_text(state).encode("utf-8"), hashlib.sha256).hexdigest()
        require(hmac.compare_digest(document["sha256"], expected), "export integrity check failed")
        for table, columns in EXPORT_TABLES.items():
            rows = state[table]
            require(isinstance(rows, list), "invalid export table")
            for row in rows:
                require(isinstance(row, dict) and set(row) == set(columns), "invalid export row")
        return state

    @staticmethod
    def validate_export_state(state: dict[str, Any]) -> None:
        """Validate the complete service schema, not merely its HMAC.

        The integrity tag detects ordinary foreign or edited documents.  These
        checks additionally ensure that even a document carrying a recomputed
        tag cannot introduce malformed or inconsistent service state.
        """
        def integer(row: dict[str, Any], column: str, nullable: bool = False) -> None:
            value = row[column]
            require((nullable and value is None) or is_int(value), f"invalid {column}")

        def string(row: dict[str, Any], column: str, nullable: bool = False) -> None:
            value = row[column]
            require((nullable and value is None) or isinstance(value, str), f"invalid {column}")

        def decoded(text: Any) -> Any:
            require(isinstance(text, str), "invalid serialized state")
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                raise ValidationError("invalid serialized state") from None

        meta = state["meta"]
        require(len(meta) == 1 and set(meta[0]) == {"key", "value"}, "invalid metadata")
        require(meta[0]["key"] == "highest_day", "invalid metadata")
        require(isinstance(meta[0]["value"], str) and meta[0]["value"].isdigit(), "invalid highest day")
        valid_day(int(meta[0]["value"]))

        team_ids: set[str] = set()
        for row in state["teams"]:
            valid_id(row["team_id"], "team_id")
            require(row["team_id"] not in team_ids, "duplicate team")
            team_ids.add(row["team_id"])

        caller_ids: set[str] = set()
        current_tokens: set[str] = set()
        for row in state["callers"]:
            for column in ("caller_id", "kind", "token"):
                string(row, column)
            string(row, "team_id", nullable=True)
            valid_token(row["token"])
            require(row["caller_id"] not in caller_ids and row["token"] not in current_tokens,
                    "duplicate caller or token")
            caller_ids.add(row["caller_id"])
            current_tokens.add(row["token"])
            if row["kind"] in ("feed", "scanner", "ops"):
                require(row["caller_id"] == row["kind"] and row["team_id"] is None, "invalid caller")
            else:
                require(row["kind"] == "team" and row["team_id"] in team_ids, "invalid team caller")
                require(row["caller_id"] == f"team:{row['team_id']}", "invalid team caller")
        require({"feed", "scanner", "ops"} <= caller_ids, "missing service callers")

        historical_tokens: set[str] = set()
        for row in state["token_history"]:
            string(row, "token")
            string(row, "caller_id")
            valid_token(row["token"])
            require(row["caller_id"] in caller_ids, "unknown token caller")
            require(row["token"] not in historical_tokens, "duplicate historical token")
            historical_tokens.add(row["token"])
        require(current_tokens <= historical_tokens, "current token missing from history")

        releases: set[tuple[str, str]] = set()
        for row in state["releases"]:
            valid_package(row["package"])
            valid_version(row["version"])
            valid_day(row["day"])
            require((row["major"], row["minor"], row["patch"]) == version_parts(row["version"]),
                    "invalid release components")
            pair = (row["package"], row["version"])
            require(pair not in releases, "duplicate release")
            releases.add(pair)

        deployment_ids: set[str] = set()
        for row in state["deployments"]:
            valid_id(row["deployment_id"], "deployment_id")
            require(row["deployment_id"] not in deployment_ids and row["team_id"] in team_ids,
                    "invalid deployment")
            deployment_ids.add(row["deployment_id"])
            valid_criticality(row["criticality"])
            valid_windows(decoded(row["windows"]))
            integer(row, "last_scan_day", nullable=True)
            if row["last_scan_day"] is not None:
                valid_day(row["last_scan_day"])
            packages = decoded(row["packages"])
            require(isinstance(packages, list), "invalid deployment packages")
            seen: set[str] = set()
            for item in packages:
                object_fields(item, {"package", "version"})
                valid_package(item["package"])
                valid_version(item["version"])
                require(item["package"] not in seen and (item["package"], item["version"]) in releases,
                        "invalid deployment package")
                seen.add(item["package"])

        advisories: dict[str, dict[str, Any]] = {}
        for row in state["advisories"]:
            advisory_id = valid_id(row["advisory_id"], "advisory_id")
            require(advisory_id not in advisories, "duplicate advisory")
            valid_package(row["package"])
            valid_day(row["published_day"])
            integer(row, "exploited_day", nullable=True)
            if row["exploited_day"] is not None:
                valid_day(row["exploited_day"])
            require(is_int(row["severity"]) and 0 <= row["severity"] <= 100, "invalid severity")
            require(is_int(row["likelihood"]) and 0 <= row["likelihood"] <= 1000, "invalid likelihood")
            ranges = decoded(row["ranges"])
            require(isinstance(ranges, list) and 1 <= len(ranges) <= 10, "invalid ranges")
            for item in ranges:
                object_fields(item, {"introduced", "fixed"})
                if item["introduced"] is not None:
                    valid_version(item["introduced"])
                if item["fixed"] is not None:
                    valid_version(item["fixed"])
                if item["introduced"] is not None and item["fixed"] is not None:
                    require(version_parts(item["introduced"]) < version_parts(item["fixed"]), "invalid range")
            advisories[advisory_id] = row

        scan_ids: set[int] = set()
        for row in state["scans"]:
            integer(row, "id")
            require(row["id"] > 0 and row["id"] not in scan_ids, "invalid scan id")
            scan_ids.add(row["id"])
            require(row["deployment_id"] in deployment_ids, "unknown scanned deployment")
            valid_day(row["day"])
            packages = decoded(row["packages"])
            require(isinstance(packages, list), "invalid scan packages")
            seen = set()
            for item in packages:
                object_fields(item, {"package", "version"})
                require((item["package"], item["version"]) in releases, "unknown scanned release")
                require(item["package"] not in seen, "duplicate scanned package")
                seen.add(item["package"])

        change_ids: set[int] = set()
        for row in state["changes"]:
            integer(row, "id")
            require(row["id"] > 0 and row["id"] not in change_ids, "invalid change id")
            change_ids.add(row["id"])
            require(row["deployment_id"] in deployment_ids, "unknown changed deployment")
            valid_day(row["day"])
            integer(row, "criticality", nullable=True)
            string(row, "windows", nullable=True)
            require(row["criticality"] is not None or row["windows"] is not None, "empty change")
            if row["criticality"] is not None:
                valid_criticality(row["criticality"])
            if row["windows"] is not None:
                valid_windows(decoded(row["windows"]))

        exposure_ids: set[int] = set()
        open_pairs: set[tuple[str, str]] = set()
        for row in state["exposures"]:
            integer(row, "id")
            require(row["id"] > 0 and row["id"] not in exposure_ids, "invalid exposure id")
            exposure_ids.add(row["id"])
            require(row["deployment_id"] in deployment_ids and row["advisory_id"] in advisories,
                    "unknown exposure member")
            advisory = advisories[row["advisory_id"]]
            require(row["package"] == advisory["package"], "wrong exposure package")
            valid_version(row["version"])
            valid_day(row["opened_day"])
            valid_day(row["fix_by"])
            require(row["fix_by"] == fix_by_for(row["opened_day"], advisory["severity"]), "invalid fix_by")
            integer(row, "closed_day", nullable=True)
            if row["closed_day"] is not None:
                valid_day(row["closed_day"])
                require(row["closed_day"] >= row["opened_day"], "invalid exposure closing day")
            else:
                pair = (row["deployment_id"], row["advisory_id"])
                require(pair not in open_pairs, "duplicate open exposure")
                open_pairs.add(pair)

        plan_days: set[int] = set()
        for row in state["plans"]:
            valid_day(row["day"])
            require(is_int(row["slots"]) and 0 <= row["slots"] <= 1000, "invalid plan slots")
            require(row["day"] not in plan_days, "duplicate plan")
            plan_days.add(row["day"])
        upgrades_by_day: dict[int, list[dict[str, Any]]] = {}
        for row in state["plan_upgrades"]:
            require(row["plan_day"] in plan_days and row["deployment_id"] in deployment_ids,
                    "invalid plan upgrade")
            integer(row, "position")
            require(row["position"] >= 0, "invalid upgrade position")
            valid_package(row["package"])
            valid_version(row["version"])
            require((row["package"], row["version"]) in releases, "unknown upgrade release")
            upgrades_by_day.setdefault(row["plan_day"], []).append(row)
        for day, upgrades in upgrades_by_day.items():
            positions = [row["position"] for row in upgrades]
            require(len(set(positions)) == len(positions), "duplicate upgrade position")
            require(sorted(positions) == list(range(len(upgrades))), "non-contiguous upgrade positions")

        idempotency_keys: set[tuple[str, str]] = set()
        for row in state["idempotency"]:
            require(row["caller_id"] in caller_ids, "unknown idempotency caller")
            for column in ("key", "path", "body", "response"):
                string(row, column)
            require(1 <= len(row["key"]) <= 200 and row["path"].startswith("/"), "invalid idempotency record")
            require(is_int(row["status"]) and 200 <= row["status"] <= 599, "invalid replay status")
            decoded(row["body"])
            decoded(row["response"])
            pair = (row["caller_id"], row["key"])
            require(pair not in idempotency_keys, "duplicate idempotency key")
            idempotency_keys.add(pair)

    def import_document(self, document: Any) -> None:
        state = self.validate_export_document(document)
        self.validate_export_state(state)
        self.begin()
        try:
            self.clear_state()
            for table, columns in EXPORT_TABLES.items():
                rows = state[table]
                if not rows:
                    continue
                placeholders = ",".join("?" for _ in columns)
                sql = f"INSERT INTO {table}({','.join(columns)}) VALUES ({placeholders})"
                self.db.executemany(sql, [[row[column] for column in columns] for row in rows])
            self.commit()
        except Exception:
            self.rollback()
            raise ValidationError("invalid export state")

    # ---- Feed ---------------------------------------------------------------------

    def release(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        package = body["package"]
        version = body["version"]
        day = body["day"]
        exists = self.db.execute(
            "SELECT 1 FROM releases WHERE package=? AND version=?", (package, version)
        ).fetchone()
        if exists:
            raise APIError(409, "already_released", "package version is already released")
        major, minor, patch = version_parts(version)
        self.db.execute(
            "INSERT INTO releases(package,version,day,major,minor,patch) VALUES (?,?,?,?,?,?)",
            (package, version, day, major, minor, patch),
        )
        return 201, {"release": {"package": package, "version": version, "day": day}}

    def advisory(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        advisory_id = body["advisory_id"]
        if self.db.execute("SELECT 1 FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone():
            raise APIError(409, "already_exists", "advisory already exists")
        self.db.execute(
            "INSERT INTO advisories(advisory_id,package,ranges,severity,likelihood,published_day,exploited_day) "
            "VALUES (?,?,?,?,?,?,NULL)",
            (
                advisory_id, body["package"], json_text(body["ranges"]), body["severity"],
                body["likelihood"], body["day"],
            ),
        )
        for deployment in self.db.execute("SELECT * FROM deployments").fetchall():
            packages = {item["package"]: item["version"] for item in json.loads(deployment["packages"])}
            version = packages.get(body["package"])
            if version is not None and in_ranges(version, body["ranges"]):
                self.open_exposure(deployment["deployment_id"], advisory_id, body["package"], version,
                                   body["day"], body["severity"])
        row = self.advisory_row(advisory_id)
        return 201, {"advisory": self.advisory_json(row)}

    def exploited(self, advisory_id: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        row = self.advisory_row(advisory_id)
        if row["exploited_day"] is not None:
            raise APIError(409, "already_exploited", "advisory is already flagged exploited")
        self.db.execute(
            "UPDATE advisories SET exploited_day=? WHERE advisory_id=?", (body["day"], advisory_id)
        )
        return 200, {"advisory": self.advisory_json(self.advisory_row(advisory_id))}

    # ---- Deployments and exposures ------------------------------------------------

    def open_exposure(
        self, deployment_id: str, advisory_id: str, package: str, version: str, day: int, severity: int
    ) -> None:
        self.db.execute(
            "INSERT INTO exposures(deployment_id,advisory_id,package,version,opened_day,fix_by,closed_day) "
            "VALUES (?,?,?,?,?,?,NULL)",
            (deployment_id, advisory_id, package, version, day, fix_by_for(day, severity)),
        )

    def scan(self, deployment_id: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        self.deployment_row(deployment_id)
        packages = body["packages"]
        for item in packages:
            released = self.db.execute(
                "SELECT 1 FROM releases WHERE package=? AND version=?", (item["package"], item["version"])
            ).fetchone()
            if released is None:
                raise APIError(409, "unknown_release", "scan names an unknown package release")

        day = body["day"]
        package_map = {item["package"]: item["version"] for item in packages}
        advisories = {
            row["advisory_id"]: row
            for row in self.db.execute("SELECT * FROM advisories").fetchall()
        }
        open_rows = self.db.execute(
            "SELECT * FROM exposures WHERE deployment_id=? AND closed_day IS NULL", (deployment_id,)
        ).fetchall()
        still_open: set[str] = set()
        for exposure in open_rows:
            advisory = advisories[exposure["advisory_id"]]
            version = package_map.get(advisory["package"])
            if version is not None and in_ranges(version, json.loads(advisory["ranges"])):
                self.db.execute("UPDATE exposures SET version=? WHERE id=?", (version, exposure["id"]))
                still_open.add(exposure["advisory_id"])
            else:
                self.db.execute("UPDATE exposures SET closed_day=? WHERE id=?", (day, exposure["id"]))

        for advisory_id, advisory in advisories.items():
            if advisory_id in still_open:
                continue
            version = package_map.get(advisory["package"])
            if version is not None and in_ranges(version, json.loads(advisory["ranges"])):
                self.open_exposure(deployment_id, advisory_id, advisory["package"], version,
                                   day, advisory["severity"])

        packages_text = json_text(packages)
        self.db.execute(
            "UPDATE deployments SET packages=?,last_scan_day=? WHERE deployment_id=?",
            (packages_text, day, deployment_id),
        )
        self.db.execute(
            "INSERT INTO scans(deployment_id,day,packages) VALUES (?,?,?)",
            (deployment_id, day, packages_text),
        )
        return 200, {"deployment": self.deployment_json(self.deployment_row(deployment_id))}

    def change(self, deployment_id: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        self.deployment_row(deployment_id)
        if "criticality" in body:
            self.db.execute(
                "UPDATE deployments SET criticality=? WHERE deployment_id=?",
                (body["criticality"], deployment_id),
            )
        if "windows" in body:
            self.db.execute(
                "UPDATE deployments SET windows=? WHERE deployment_id=?",
                (json_text(body["windows"]), deployment_id),
            )
        self.db.execute(
            "INSERT INTO changes(deployment_id,day,criticality,windows) VALUES (?,?,?,?)",
            (
                deployment_id, body["day"], body.get("criticality"),
                json_text(body["windows"]) if "windows" in body else None,
            ),
        )
        return 200, {"deployment": self.deployment_json(self.deployment_row(deployment_id))}

    def exposure_json(self, row: sqlite3.Row, day: int, exploited_day: int | None) -> dict[str, Any]:
        return {
            "deployment_id": row["deployment_id"],
            "advisory_id": row["advisory_id"],
            "package": row["package"],
            "version": row["version"],
            "opened_day": row["opened_day"],
            "fix_by": row["fix_by"],
            "exploited": exploited_day is not None,
            "overdue": day > row["fix_by"],
        }

    def list_exposures(self, caller: sqlite3.Row, query: dict[str, list[str]]) -> dict[str, Any]:
        require(set(query) <= {"deployment_id", "limit", "after"}, "unknown query parameter")
        require(all(len(values) == 1 for values in query.values()), "duplicate query parameter")
        limit = 100
        if "limit" in query:
            text = query["limit"][0]
            require(text.isdigit(), "invalid limit")
            limit = int(text)
            require(1 <= limit <= 500, "invalid limit")
        after: tuple[str, str] | None = None
        if "after" in query:
            pieces = query["after"][0].split("/")
            require(len(pieces) == 2, "invalid after cursor")
            after = (valid_id(pieces[0], "deployment_id"), valid_id(pieces[1], "advisory_id"))

        deployment_id = query.get("deployment_id", [None])[0]
        if deployment_id is not None:
            deployment = self.deployment_row(deployment_id)
            if caller["kind"] == "team" and deployment["team_id"] != caller["team_id"]:
                raise APIError(404, "not_found", "unknown deployment")

        sql = (
            "SELECT e.*,a.exploited_day FROM exposures e "
            "JOIN advisories a ON a.advisory_id=e.advisory_id "
            "WHERE e.closed_day IS NULL"
        )
        parameters: list[Any] = []
        if caller["kind"] == "team":
            sql += " AND e.deployment_id IN (SELECT deployment_id FROM deployments WHERE team_id=?)"
            parameters.append(caller["team_id"])
        if deployment_id is not None:
            sql += " AND e.deployment_id=?"
            parameters.append(deployment_id)
        sql += " ORDER BY e.deployment_id,e.advisory_id"
        rows = self.db.execute(sql, parameters).fetchall()
        if after is not None:
            rows = [row for row in rows if (row["deployment_id"], row["advisory_id"]) > after]
        day = self.highest_day()
        selected = rows[:limit]
        return {
            "exposures": [self.exposure_json(row, day, row["exploited_day"]) for row in selected],
            "has_more": len(rows) > limit,
        }

    # ---- Tokens, plans, summary ---------------------------------------------------

    def rotate_token(self, body: dict[str, Any], selector: str) -> tuple[int, dict[str, Any]]:
        token = body["token"]
        if self.db.execute("SELECT 1 FROM token_history WHERE token=?", (token,)).fetchone():
            raise APIError(409, "token_taken", "token is already in use or was used before")
        if selector == "team_id":
            team_id = body["team_id"]
            if not self.db.execute("SELECT 1 FROM teams WHERE team_id=?", (team_id,)).fetchone():
                raise APIError(404, "not_found", "unknown team")
            caller_id = f"team:{team_id}"
        else:
            caller_id = body["role"] if selector == "role" else selector
        self.db.execute("UPDATE callers SET token=? WHERE caller_id=?", (token, caller_id))
        self.db.execute("INSERT INTO token_history(token,caller_id) VALUES (?,?)", (token, caller_id))
        response_selector = {selector: body[selector]}
        return 200, {"token": {**response_selector, "day": body["day"]}}

    def plan(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        day = body["day"]
        slots = body["slots"]
        if self.db.execute("SELECT 1 FROM plans WHERE day=?", (day,)).fetchone():
            raise APIError(409, "already_planned", "a plan already exists for this day")

        advisories = {
            row["advisory_id"]: row for row in self.db.execute("SELECT * FROM advisories").fetchall()
        }
        deployments = {
            row["deployment_id"]: row for row in self.db.execute("SELECT * FROM deployments").fetchall()
        }
        releases_by_package: dict[str, list[sqlite3.Row]] = {}
        for row in self.db.execute("SELECT * FROM releases ORDER BY package,major,minor,patch").fetchall():
            releases_by_package.setdefault(row["package"], []).append(row)

        candidates: list[tuple[int, str, str, str]] = []
        exposures = self.db.execute("SELECT * FROM exposures WHERE closed_day IS NULL").fetchall()
        for exposure in exposures:
            deployment = deployments[exposure["deployment_id"]]
            if day % 7 not in json.loads(deployment["windows"]):
                continue
            advisory = advisories[exposure["advisory_id"]]
            current = exposure["version"]
            current_parts = version_parts(current)
            ranges = json.loads(advisory["ranges"])
            target = None
            for release in releases_by_package.get(exposure["package"], []):
                release_parts = (release["major"], release["minor"], release["patch"])
                if release_parts > current_parts and not in_ranges(release["version"], ranges):
                    target = release["version"]
                    break
            if target is None:
                continue
            exploited_factor = 10 if advisory["exploited_day"] is not None and advisory["exploited_day"] <= day else 1
            overdue_factor = 5 if day > exposure["fix_by"] else 1
            weight = deployment["criticality"] * advisory["severity"] * exploited_factor * overdue_factor
            candidates.append((weight, exposure["deployment_id"], exposure["advisory_id"], target))
        candidates.sort(key=lambda item: (-item[0], item[1], item[2]))

        upgrades: list[dict[str, str]] = []
        used: set[tuple[str, str]] = set()
        for _weight, deployment_id, advisory_id, target in candidates:
            if len(upgrades) >= slots:
                break
            package = advisories[advisory_id]["package"]
            pair = (deployment_id, package)
            if pair in used:
                continue
            used.add(pair)
            upgrades.append({"deployment_id": deployment_id, "package": package, "version": target})

        self.db.execute("INSERT INTO plans(day,slots) VALUES (?,?)", (day, slots))
        for position, upgrade in enumerate(upgrades):
            self.db.execute(
                "INSERT INTO plan_upgrades(plan_day,position,deployment_id,package,version) VALUES (?,?,?,?,?)",
                (day, position, upgrade["deployment_id"], upgrade["package"], upgrade["version"]),
            )
        return 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}

    def summary(self) -> dict[str, Any]:
        day = self.highest_day()
        rows = self.db.execute(
            "SELECT e.fix_by,a.severity,a.exploited_day,d.criticality FROM exposures e "
            "JOIN advisories a ON a.advisory_id=e.advisory_id "
            "JOIN deployments d ON d.deployment_id=e.deployment_id WHERE e.closed_day IS NULL"
        ).fetchall()
        overdue = 0
        exploited_open = 0
        risk = 0
        for row in rows:
            is_overdue = day > row["fix_by"]
            is_exploited = row["exploited_day"] is not None
            overdue += int(is_overdue)
            exploited_open += int(is_exploited)
            exploited_factor = 10 if row["exploited_day"] is not None and row["exploited_day"] <= day else 1
            risk += row["criticality"] * row["severity"] * exploited_factor * (5 if is_overdue else 1)
        return {
            "day": day,
            "open_exposures": len(rows),
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
        }


class ExposureHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    # The contract permits 50 simultaneous requests. The stdlib default of 5
    # can drop or delay a legitimate connection burst before handlers start.
    request_queue_size = 128

    def __init__(self, address: tuple[str, int], service: ExposureService):
        self.service = service
        super().__init__(address, ExposureHandler)


class ExposureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Exposure/1.0"

    @property
    def service(self) -> ExposureService:
        return self.server.service  # type: ignore[attr-defined]

    def log_message(self, _format: str, *_args: Any) -> None:
        return

    def send_json(self, status: int, body: Any) -> None:
        self.send_raw_json(status, json_text(body))

    def send_raw_json(self, status: int, text: str) -> None:
        payload = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def send_empty(self, status: int) -> None:
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def read_raw_body(self) -> bytes:
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1:
            raise ValidationError("a single Content-Length is required")
        try:
            length = int(lengths[0])
        except ValueError:
            raise ValidationError("invalid Content-Length") from None
        require(length >= 0, "invalid Content-Length")
        require(length <= 64 * 1024 * 1024, "request body is too large")
        return self.rfile.read(length)

    @staticmethod
    def parse_body(raw: bytes) -> Any:
        try:
            text = raw.decode("utf-8")
            return json.loads(text)
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValidationError("malformed JSON") from None

    def idempotency_key(self) -> str:
        values = self.headers.get_all("Idempotency-Key") or []
        require(len(values) == 1 and 1 <= len(values[0]) <= 200, "invalid Idempotency-Key")
        return values[0]

    def do_GET(self) -> None:
        try:
            parsed = urlsplit(self.path)
            path = parsed.path
            if path == "/health":
                self.send_json(200, {"status": "ok"})
                return
            # Serialize inside the lock, but never hold it while writing to a
            # potentially slow client socket.
            with self.service.lock:
                if path == "/_test/export":
                    require(not parsed.query, "query is not allowed")
                    response = json_text(self.service.export_document())
                else:
                    authorization = self.headers.get("Authorization")
                    caller = self.service.caller_for_token(authorization)
                    if path == "/summary":
                        self.service.authorize(caller, "ops")
                        require(not parsed.query, "query is not allowed")
                        response = json_text(self.service.summary())
                    elif path == "/exposures":
                        self.service.authorize(caller, "team", "ops")
                        query = parse_qs(parsed.query, keep_blank_values=True)
                        response = json_text(self.service.list_exposures(caller, query))
                    else:
                        match = re.fullmatch(r"/deployments/([^/]+)", path)
                        if match:
                            self.service.authorize(caller, "team", "ops")
                            require(not parsed.query, "query is not allowed")
                            row = self.service.deployment_row(match.group(1))
                            if caller["kind"] == "team" and row["team_id"] != caller["team_id"]:
                                raise APIError(404, "not_found", "unknown deployment")
                            response = json_text({"deployment": self.service.deployment_json(row)})
                        else:
                            match = re.fullmatch(r"/advisories/([^/]+)", path)
                            if not match:
                                raise APIError(404, "not_found", "unknown route")
                            self.service.authorize(caller, "ops")
                            require(not parsed.query, "query is not allowed")
                            response = json_text({"advisory": self.service.advisory_json(
                                self.service.advisory_row(match.group(1)))})
            self.send_raw_json(200, response)
        except APIError as error:
            self.send_json(error.status, error.body())
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:
            self.send_json(500, {"error": {"code": "internal_error", "message": "internal error"}})

    def do_POST(self) -> None:
        try:
            parsed = urlsplit(self.path)
            path = parsed.path
            if path in ("/_test/reset", "/_test/import"):
                raw = self.read_raw_body()
                require(not parsed.query, "query is not allowed")
                with self.service.lock:
                    body = self.parse_body(raw)
                    if path == "/_test/reset":
                        self.service.reset(body)
                    else:
                        self.service.import_document(body)
                self.send_empty(204)
                return

            route = self.match_post_route(path)
            if route is None:
                raise APIError(404, "not_found", "unknown route")
            operation_name, path_id = route
            with self.service.lock:
                caller = self.service.caller_for_token(self.headers.get("Authorization"))
                allowed = {
                    "release": "feed", "advisory": "feed", "exploited": "feed", "scan": "scanner",
                    "change": "ops", "tokens": "ops", "plan": "ops",
                }[operation_name]
                self.service.authorize(caller, allowed)
                if operation_name == "exploited":
                    self.service.advisory_row(path_id)
                elif operation_name in ("scan", "change"):
                    self.service.deployment_row(path_id)

                # Body validation deliberately follows authentication, permission
                # and path-id checks (Stage 1 section 4).
                raw = self.read_raw_body()
                require(not parsed.query, "query is not allowed")
                body = self.parse_body(raw)
                body, selector = self.validate_mutation(operation_name, body)
                key = self.idempotency_key()
                operation_path = path
                if operation_name == "release":
                    operation = lambda: self.service.release(body)
                elif operation_name == "advisory":
                    operation = lambda: self.service.advisory(body)
                elif operation_name == "exploited":
                    operation = lambda: self.service.exploited(path_id, body)
                elif operation_name == "scan":
                    operation = lambda: self.service.scan(path_id, body)
                elif operation_name == "change":
                    operation = lambda: self.service.change(path_id, body)
                elif operation_name == "tokens":
                    operation = lambda: self.service.rotate_token(body, selector)
                else:
                    operation = lambda: self.service.plan(body)
                status, response = self.service.mutate(caller, operation_path, body, key, operation)
            self.send_raw_json(status, response)
        except APIError as error:
            # An auth/path failure can happen before the request body is read.
            # Closing that connection prevents unread bytes being parsed as a
            # subsequent request on the same connection.
            self.close_connection = True
            self.send_json(error.status, error.body())
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:
            self.close_connection = True
            self.send_json(500, {"error": {"code": "internal_error", "message": "internal error"}})

    @staticmethod
    def match_post_route(path: str) -> tuple[str, str] | None:
        fixed = {
            "/releases": "release", "/advisories": "advisory", "/tokens": "tokens", "/plans": "plan",
        }
        if path in fixed:
            return fixed[path], ""
        match = re.fullmatch(r"/advisories/([^/]+)/exploited", path)
        if match:
            return "exploited", match.group(1)
        match = re.fullmatch(r"/deployments/([^/]+)/scans", path)
        if match:
            return "scan", match.group(1)
        match = re.fullmatch(r"/deployments/([^/]+)/changes", path)
        if match:
            return "change", match.group(1)
        return None

    @staticmethod
    def validate_mutation(operation: str, body: Any) -> tuple[dict[str, Any], str]:
        if operation == "release":
            body = object_fields(body, {"package", "version", "day"})
            valid_package(body["package"])
            valid_version(body["version"])
            valid_day(body["day"])
        elif operation == "advisory":
            body = object_fields(
                body, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}
            )
            valid_id(body["advisory_id"], "advisory_id")
            valid_package(body["package"])
            valid_day(body["day"])
            require(is_int(body["severity"]) and 0 <= body["severity"] <= 100, "invalid severity")
            require(is_int(body["likelihood"]) and 0 <= body["likelihood"] <= 1000, "invalid likelihood")
            ranges = body["ranges"]
            require(isinstance(ranges, list) and 1 <= len(ranges) <= 10, "invalid ranges")
            for item in ranges:
                object_fields(item, {"introduced", "fixed"})
                if item["introduced"] is not None:
                    valid_version(item["introduced"])
                if item["fixed"] is not None:
                    valid_version(item["fixed"])
                if item["introduced"] is not None and item["fixed"] is not None:
                    require(version_parts(item["introduced"]) < version_parts(item["fixed"]), "invalid range")
        elif operation == "exploited":
            body = object_fields(body, {"day"})
            valid_day(body["day"])
        elif operation == "scan":
            body = object_fields(body, {"day", "packages"})
            valid_day(body["day"])
            require(isinstance(body["packages"], list), "packages must be a list")
            seen: set[str] = set()
            for item in body["packages"]:
                object_fields(item, {"package", "version"})
                package = valid_package(item["package"])
                valid_version(item["version"])
                require(package not in seen, "duplicate package")
                seen.add(package)
        elif operation == "change":
            body = object_fields(body, {"day"}, {"criticality", "windows"})
            valid_day(body["day"])
            require("criticality" in body or "windows" in body, "a change is required")
            if "criticality" in body:
                valid_criticality(body["criticality"])
            if "windows" in body:
                valid_windows(body["windows"])
        elif operation == "plan":
            body = object_fields(body, {"day", "slots"})
            valid_day(body["day"])
            require(is_int(body["slots"]) and 0 <= body["slots"] <= 1000, "invalid slots")
        elif operation == "tokens":
            require(isinstance(body, dict), "body must be an object")
            selectors = [name for name in ("team_id", "role", "feed", "scanner") if name in body]
            require(len(selectors) == 1, "exactly one caller selector is required")
            selector = selectors[0]
            object_fields(body, {"token", "day", selector})
            valid_token(body["token"])
            valid_day(body["day"])
            if selector == "team_id":
                valid_id(body["team_id"], "team_id")
            elif selector == "role":
                require(body["role"] in ("feed", "scanner"), "invalid caller role")
            else:
                require(isinstance(body[selector], bool) and body[selector] is True, "invalid caller selector")
            return body, selector
        else:
            raise APIError(404, "not_found", "unknown route")
        return body, ""


def main() -> None:
    port_text = os.environ.get("PORT", "8080")
    try:
        port = int(port_text)
    except ValueError:
        raise SystemExit("PORT must be an integer") from None
    database = os.environ.get("EXPOSURE_DB", "/data/exposure.db")
    service = ExposureService(database)
    server = ExposureHTTPServer(("0.0.0.0", port), service)

    def stop(_signum: int, _frame: Any) -> None:
        # shutdown() must run on another thread when serve_forever owns this one.
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        server.serve_forever(poll_interval=0.1)
    finally:
        server.server_close()
        service.close()


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Exposure Stage 2 HTTP service and self-contained operations dashboard.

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
from functools import cmp_to_key, lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import combinations, product
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit


ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ECOSYSTEMS = ("plain", "wren", "heron", "crane")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
VERSION_RE = re.compile(rf"^({NUMBER})\.({NUMBER})\.({NUMBER})$")
WREN_RE = re.compile(
    rf"^({NUMBER})\.({NUMBER})\.({NUMBER})"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
HERON_RE = re.compile(
    rf"^(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})"
    rf"(?:(a|b|rc)({NUMBER})|\.(post|dev)({NUMBER}))?$"
)
CRANE_RE = re.compile(
    rf"^(?:({NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?$"
)
EXPORT_DOMAIN = b"exposure-stage-2-export-integrity-v1"
EXPORT_FORMAT = "exposure-stage-2-export"
STAGE1_EXPORT_DOMAIN = b"exposure-stage-1-export-integrity-v1"
STAGE1_EXPORT_FORMAT = "exposure-stage-1-export"

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS import_floor (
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
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    day INTEGER NOT NULL,
    identity TEXT NOT NULL,
    requires TEXT NOT NULL,
    PRIMARY KEY (ecosystem, package, version)
);
CREATE UNIQUE INDEX IF NOT EXISTS releases_equivalent
    ON releases(ecosystem, package, identity);
CREATE TABLE IF NOT EXISTS advisories (
    advisory_id TEXT PRIMARY KEY,
    ecosystem TEXT NOT NULL,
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
    ecosystem TEXT NOT NULL,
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
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    PRIMARY KEY (plan_day, position)
);
CREATE TABLE IF NOT EXISTS yanks (
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    identity TEXT NOT NULL,
    version TEXT NOT NULL,
    day INTEGER NOT NULL,
    PRIMARY KEY (ecosystem, package, identity)
);
CREATE TABLE IF NOT EXISTS freezes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL,
    from_day INTEGER NOT NULL,
    until_day INTEGER NOT NULL,
    day INTEGER NOT NULL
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

STAGE1_EXPORT_TABLES = {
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

EXPORT_TABLES = {
    "meta": ("key", "value"),
    "teams": ("team_id",),
    "callers": ("caller_id", "kind", "team_id", "token"),
    "token_history": ("token", "caller_id"),
    "deployments": (
        "deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"
    ),
    "releases": ("ecosystem", "package", "version", "day", "identity", "requires"),
    "advisories": (
        "advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood",
        "published_day", "exploited_day"
    ),
    "scans": ("id", "deployment_id", "day", "packages"),
    "changes": ("id", "deployment_id", "day", "criticality", "windows"),
    "exposures": (
        "id", "deployment_id", "advisory_id", "ecosystem", "package", "version",
        "opened_day", "fix_by", "closed_day"
    ),
    "plans": ("day", "slots"),
    "plan_upgrades": ("plan_day", "position", "deployment_id", "ecosystem", "package", "version"),
    "yanks": ("ecosystem", "package", "identity", "version", "day"),
    "freezes": ("id", "deployment_id", "from_day", "until_day", "day"),
    "idempotency": ("caller_id", "key", "path", "body", "status", "response"),
}


def json_text(value: Any) -> str:
    # ASCII escaping also keeps arbitrary JSON token strings (including escaped
    # surrogate code points) serializable throughout export and replay.
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def crane_runs(part: str) -> tuple[str | int, ...]:
    """Split a crane part into non-digit/digit runs, normalizing digits."""
    runs: list[str | int] = []
    position = 0
    while position < len(part):
        start = position
        while position < len(part) and not part[position].isdigit():
            position += 1
        runs.append(part[start:position])
        start = position
        while position < len(part) and part[position].isdigit():
            position += 1
        runs.append(int(part[start:position] or "0"))
    return tuple(runs)


def compare_crane_runs(left: str, right: str) -> int:
    def character_key(character: str | None) -> tuple[int, str]:
        if character == "~":
            return 0, ""
        if character is None:
            return 1, ""
        if character.isalpha():
            return 2, character
        if character == ".":
            return 3, ""
        return 4, ""  # '+'

    for position in range(max(len(left), len(right))):
        a = left[position] if position < len(left) else None
        b = right[position] if position < len(right) else None
        a_key = character_key(a)
        b_key = character_key(b)
        if a_key != b_key:
            return -1 if a_key < b_key else 1
    return 0


def compare_crane_parts(left: str, right: str) -> int:
    a = crane_runs(left)
    b = crane_runs(right)
    for position in range(max(len(a), len(b))):
        default: str | int = "" if position % 2 == 0 else 0
        a_run = a[position] if position < len(a) else default
        b_run = b[position] if position < len(b) else default
        if position % 2 == 0:
            result = compare_crane_runs(str(a_run), str(b_run))
        else:
            result = (int(a_run) > int(b_run)) - (int(a_run) < int(b_run))
        if result:
            return result
    return 0


@lru_cache(maxsize=16384)
def parsed_version(ecosystem: str, version: str) -> tuple[Any, str]:
    """Return the comparison key and equivalence identity for valid text."""
    if ecosystem == "plain":
        match = VERSION_RE.fullmatch(version)
        require(match is not None, "invalid plain version")
        key = tuple(int(part) for part in match.groups())
        return key, json_text(key)

    if ecosystem == "wren":
        match = WREN_RE.fullmatch(version)
        require(match is not None, "invalid wren version")
        core = tuple(int(part) for part in match.group(1, 2, 3))
        prerelease = match.group(4)
        identifiers: list[tuple[int, Any]] = []
        if prerelease is not None:
            for identifier in prerelease.split("."):
                if identifier.isdigit():
                    require(re.fullmatch(NUMBER, identifier) is not None, "invalid numeric pre-release")
                    identifiers.append((1, int(identifier)))
                else:
                    identifiers.append((0, identifier))
        # A release is newer than a pre-release. Numeric identifiers are newer
        # than alphanumeric ones; tuple prefix ordering handles equal prefixes.
        key = (core, 1 if prerelease is None else 0, tuple(identifiers))
        identity = json_text((core, tuple(identifiers) if prerelease is not None else None))
        return key, identity

    if ecosystem == "heron":
        match = HERON_RE.fullmatch(version)
        require(match is not None, "invalid heron version")
        epoch = int(match.group(1) or "0")
        release = [int(part) for part in match.group(2).split(".")]
        release.extend([0] * (5 - len(release)))
        if match.group(3) is not None:
            suffix = match.group(3)
            suffix_number = int(match.group(4))
        elif match.group(5) is not None:
            suffix = match.group(5)
            suffix_number = int(match.group(6))
        else:
            suffix = "none"
            suffix_number = 0
        rank = {"dev": 0, "a": 1, "b": 2, "rc": 3, "none": 4, "post": 5}[suffix]
        key = (epoch, tuple(release), rank, suffix_number)
        return key, json_text(key)

    if ecosystem == "crane":
        match = CRANE_RE.fullmatch(version)
        require(match is not None, "invalid crane version")
        upstream = match.group(2)
        revision = match.group(3) or "0"
        for part in (upstream, revision):
            for digits in re.findall(r"[0-9]+", part):
                require(len(digits) <= 9, "crane digit run is too long")
        key = (int(match.group(1) or "0"), upstream, revision)
        identity = json_text((key[0], crane_runs(upstream), crane_runs(revision)))
        return key, identity

    raise ValidationError("invalid ecosystem")


def version_parts(version: str) -> tuple[int, int, int]:
    return parsed_version("plain", version)[0]


def compare_versions(ecosystem: str, left: str, right: str) -> int:
    if ecosystem == "crane":
        a = parsed_version(ecosystem, left)[0]
        b = parsed_version(ecosystem, right)[0]
        if a[0] != b[0]:
            return -1 if a[0] < b[0] else 1
        result = compare_crane_parts(a[1], b[1])
        if result:
            return result
        return compare_crane_parts(a[2], b[2])
    a = parsed_version(ecosystem, left)[0]
    b = parsed_version(ecosystem, right)[0]
    return (a > b) - (a < b)


def version_identity(ecosystem: str, version: str) -> str:
    return parsed_version(ecosystem, version)[1]


def in_ranges(ecosystem: str, version: str, ranges: list[dict[str, str | None]]) -> bool:
    for item in ranges:
        introduced = item["introduced"]
        fixed = item["fixed"]
        if introduced is not None and compare_versions(ecosystem, version, introduced) < 0:
            continue
        if fixed is not None and compare_versions(ecosystem, version, fixed) >= 0:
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


def valid_ecosystem(value: Any) -> str:
    require(isinstance(value, str) and value in ECOSYSTEMS, "invalid ecosystem")
    return value


def valid_version(value: Any, ecosystem: str = "plain") -> str:
    require(isinstance(value, str) and len(value) <= 64, "invalid version")
    parsed_version(ecosystem, value)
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
        self.db.execute("INSERT OR IGNORE INTO import_floor(key, value) VALUES ('day', '0')")
        # Floor for as_of after a stage-2 import: as_of must be >= this value.
        # Persisted in import_floor (kept out of the exported state so that
        # export/import stays byte-identical) so it survives container restarts (F6).
        row = self.db.execute("SELECT value FROM import_floor WHERE key='day'").fetchone()
        self.import_highest_day = int(row["value"]) if row else 0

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

    def valid_as_of(self, value: Any) -> int:
        """Validate as_of query parameter: integer from import_highest_day to highest_day."""
        require(is_int(value) and value >= 0, "as_of must be a non-negative integer")
        highest = self.highest_day()
        require(value <= highest, "as_of must not exceed the highest accepted day")
        require(value >= self.import_highest_day,
                "as_of must be at least the highest day of the imported document")
        return value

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

    def deployment_json(self, row: sqlite3.Row, as_of: int | None = None) -> dict[str, Any]:
        day = as_of if as_of is not None else self.highest_day()
        state = self._deployment_state_at_day(row["deployment_id"], day)
        packages = self._packages_at_day(row["deployment_id"], day, historical=as_of is not None)
        last_scan_day = self._latest_scan_day(row["deployment_id"], day)
        for item in packages:
            item.setdefault("ecosystem", "plain")
        packages.sort(key=lambda item: (item["ecosystem"], item["package"]))
        return {
            "deployment_id": row["deployment_id"],
            "team_id": row["team_id"],
            "criticality": state["criticality"],
            "windows": state["windows"],
            "packages": packages,
            "last_scan_day": last_scan_day,
        }

    @staticmethod
    def advisory_json(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "advisory_id": row["advisory_id"],
            "ecosystem": row["ecosystem"],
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

        self.import_highest_day = 0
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
            self.db.execute("INSERT INTO import_floor(key,value) VALUES ('day','0')")
            self.commit()
        except Exception:
            self.rollback()
            raise

    def clear_state(self) -> None:
        for table in (
            "idempotency", "plan_upgrades", "plans", "exposures", "changes", "scans", "yanks",
            "advisories", "releases", "freezes", "deployments", "token_history", "callers", "teams", "meta",
            "import_floor",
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
        require(document["version"] == 1 and is_int(document["version"]), "invalid export version")
        require(isinstance(document["sha256"], str), "invalid export integrity")
        legacy = document["format"] == STAGE1_EXPORT_FORMAT
        require(legacy or document["format"] == EXPORT_FORMAT, "foreign export document")
        tables = STAGE1_EXPORT_TABLES if legacy else EXPORT_TABLES
        domain = STAGE1_EXPORT_DOMAIN if legacy else EXPORT_DOMAIN
        state = document["state"]
        require(isinstance(state, dict) and set(state) == set(tables), "invalid export state")
        expected = hmac.new(domain, json_text(state).encode("utf-8"), hashlib.sha256).hexdigest()
        require(hmac.compare_digest(document["sha256"], expected), "export integrity check failed")
        for table, columns in tables.items():
            rows = state[table]
            require(isinstance(rows, list), "invalid export table")
            for row in rows:
                require(isinstance(row, dict), "invalid export row")
                if table == "releases":
                    require(set(columns) - {"requires"} <= set(row),
                            "invalid export release row")
                    row.setdefault("requires", json_text([]))
                else:
                    require(set(row) == set(columns), "invalid export row")
        if not legacy:
            return state

        def plain_packages(text: str) -> str:
            require(isinstance(text, str), "invalid legacy packages")
            try:
                packages = json.loads(text)
            except json.JSONDecodeError:
                raise ValidationError("invalid legacy packages") from None
            require(isinstance(packages, list) and all(isinstance(item, dict) for item in packages),
                    "invalid legacy packages")
            return json_text([{**item, "ecosystem": "plain"} for item in packages])

        upgraded: dict[str, Any] = {
            table: [dict(row) for row in state[table]]
            for table in ("meta", "teams", "callers", "token_history", "changes", "plans", "idempotency")
        }
        upgraded["deployments"] = [
            {**row, "packages": plain_packages(row["packages"])} for row in state["deployments"]
        ]
        def legacy_release(row: dict[str, Any]) -> dict[str, Any]:
            valid_version(row["version"], "plain")
            require(
                (row["major"], row["minor"], row["patch"]) == version_parts(row["version"]),
                "invalid legacy release components",
            )
            return {
                "ecosystem": "plain", "package": row["package"], "version": row["version"],
                "day": row["day"], "identity": version_identity("plain", row["version"]),
                "requires": json_text([]),
            }

        upgraded["releases"] = [legacy_release(row) for row in state["releases"]]
        upgraded["advisories"] = [
            {"advisory_id": row["advisory_id"], "ecosystem": "plain", **{
                key: row[key] for key in (
                    "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"
                )
            }}
            for row in state["advisories"]
        ]
        upgraded["scans"] = [
            {**row, "packages": plain_packages(row["packages"])} for row in state["scans"]
        ]
        upgraded["exposures"] = [
            {**row, "ecosystem": "plain"} for row in state["exposures"]
        ]
        upgraded["plan_upgrades"] = [
            {**row, "ecosystem": "plain"} for row in state["plan_upgrades"]
        ]
        upgraded["yanks"] = []
        upgraded["freezes"] = []
        return upgraded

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
        require(isinstance(meta, list) and 1 <= len(meta) <= 2, "invalid metadata")
        keys = {row["key"] for row in meta}
        require("highest_day" in keys, "invalid metadata")
        require(keys <= {"highest_day", "import_highest_day"}, "invalid metadata")
        for row in meta:
            require(set(row) == {"key", "value"}, "invalid metadata")
            require(isinstance(row["value"], str) and row["value"].isdigit(),
                    "invalid metadata value")
        highest = [row for row in meta if row["key"] == "highest_day"][0]
        valid_day(int(highest["value"]))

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

        releases: set[tuple[str, str, str]] = set()
        release_texts: set[tuple[str, str, str]] = set()
        for row in state["releases"]:
            ecosystem = valid_ecosystem(row["ecosystem"])
            valid_package(row["package"])
            valid_version(row["version"], ecosystem)
            valid_day(row["day"])
            require(row["identity"] == version_identity(ecosystem, row["version"]),
                    "invalid release identity")
            identity = (ecosystem, row["package"], row["identity"])
            text = (ecosystem, row["package"], row["version"])
            require(identity not in releases and text not in release_texts, "duplicate release")
            releases.add(identity)
            release_texts.add(text)
            requires_raw = row.get("requires")
            if requires_raw is None:
                requires_raw = json_text([])
            require(isinstance(requires_raw, str), "invalid release requires")
            try:
                requires = json.loads(requires_raw)
            except json.JSONDecodeError:
                raise ValidationError("invalid release requires")
            require(isinstance(requires, list) and len(requires) <= 10,
                    "invalid release requires")
            seen_req_packages: set[str] = set()
            for req in requires:
                require(isinstance(req, dict) and set(req) == {"package", "range"},
                        "invalid requirement")
                req_package = valid_package(req["package"])
                require(req_package != row["package"], "a release cannot require itself")
                require(req_package not in seen_req_packages, "duplicate required package")
                seen_req_packages.add(req_package)
                rng = req["range"]
                require(isinstance(rng, dict) and set(rng) <= {"introduced", "fixed"},
                        "invalid requirement range")
                introduced = rng.get("introduced")
                fixed = rng.get("fixed")
                if introduced is not None:
                    valid_version(introduced, ecosystem)
                if fixed is not None:
                    valid_version(fixed, ecosystem)
                if introduced is not None and fixed is not None:
                    require(compare_versions(ecosystem, introduced, fixed) < 0,
                            "invalid requirement range")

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
            seen: set[tuple[str, str]] = set()
            for item in packages:
                object_fields(item, {"package", "version"}, {"ecosystem"})
                ecosystem = valid_ecosystem(item.get("ecosystem", "plain"))
                valid_package(item["package"])
                valid_version(item["version"], ecosystem)
                identity = (ecosystem, item["package"], version_identity(ecosystem, item["version"]))
                pair = (ecosystem, item["package"])
                require(pair not in seen and identity in releases, "invalid deployment package")
                seen.add(pair)

        advisories: dict[str, dict[str, Any]] = {}
        for row in state["advisories"]:
            advisory_id = valid_id(row["advisory_id"], "advisory_id")
            require(advisory_id not in advisories, "duplicate advisory")
            ecosystem = valid_ecosystem(row["ecosystem"])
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
                    valid_version(item["introduced"], ecosystem)
                if item["fixed"] is not None:
                    valid_version(item["fixed"], ecosystem)
                if item["introduced"] is not None and item["fixed"] is not None:
                    require(compare_versions(ecosystem, item["introduced"], item["fixed"]) < 0,
                            "invalid range")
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
                object_fields(item, {"package", "version"}, {"ecosystem"})
                ecosystem = valid_ecosystem(item.get("ecosystem", "plain"))
                valid_package(item["package"])
                valid_version(item["version"], ecosystem)
                identity = (ecosystem, item["package"], version_identity(ecosystem, item["version"]))
                pair = (ecosystem, item["package"])
                require(identity in releases, "unknown scanned release")
                require(pair not in seen, "duplicate scanned package")
                seen.add(pair)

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
            ecosystem = valid_ecosystem(row["ecosystem"])
            require(row["package"] == advisory["package"] and ecosystem == advisory["ecosystem"],
                    "wrong exposure package")
            valid_version(row["version"], ecosystem)
            require((ecosystem, row["package"], version_identity(ecosystem, row["version"])) in releases,
                    "unknown exposure release")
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
            ecosystem = valid_ecosystem(row["ecosystem"])
            valid_package(row["package"])
            valid_version(row["version"], ecosystem)
            identity = (ecosystem, row["package"], version_identity(ecosystem, row["version"]))
            require(identity in releases, "unknown upgrade release")
            upgrades_by_day.setdefault(row["plan_day"], []).append(row)
        for day, upgrades in upgrades_by_day.items():
            positions = [row["position"] for row in upgrades]
            require(len(set(positions)) == len(positions), "duplicate upgrade position")
            require(sorted(positions) == list(range(len(upgrades))), "non-contiguous upgrade positions")
            used_packages: set[tuple[str, str, str]] = set()
            for row in upgrades:
                pair = (row["deployment_id"], row["ecosystem"], row["package"])
                require(pair not in used_packages, "duplicate deployment package upgrade")
                used_packages.add(pair)

        yanked: set[tuple[str, str, str]] = set()
        for row in state["yanks"]:
            ecosystem = valid_ecosystem(row["ecosystem"])
            valid_package(row["package"])
            valid_version(row["version"], ecosystem)
            valid_day(row["day"])
            identity = (ecosystem, row["package"], row["identity"])
            require(row["identity"] == version_identity(ecosystem, row["version"]),
                    "invalid yank identity")
            require(identity in releases and identity not in yanked, "invalid yank")
            yanked.add(identity)

        freeze_ids: set[int] = set()
        for row in state["freezes"]:
            integer(row, "id")
            require(row["id"] > 0 and row["id"] not in freeze_ids, "invalid freeze id")
            freeze_ids.add(row["id"])
            require(row["deployment_id"] in deployment_ids, "unknown frozen deployment")
            for column in ("day", "from_day", "until_day"):
                valid_day(row[column])
            require(row["from_day"] >= row["day"] and row["until_day"] >= row["from_day"],
                    "invalid freeze interval")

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
            # After a stage-2 import, as_of must be at least the document's highest day.
            # Persist the floor in import_floor so it survives container restarts (F6).
            # import_floor is kept out of the exported state so export/import stays
            # byte-identical.
            meta = {row["key"]: row["value"] for row in state["meta"]}
            self.import_highest_day = int(meta.get("highest_day", "0"))
            self.db.execute(
                "INSERT OR REPLACE INTO import_floor(key, value) VALUES ('day', ?)",
                (str(self.import_highest_day),),
            )
            self.commit()
        except Exception:
            self.rollback()
            raise ValidationError("invalid export state")

    # ---- Feed ---------------------------------------------------------------------

    def release(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        ecosystem = body.get("ecosystem", "plain")
        package = body["package"]
        version = body["version"]
        day = body["day"]
        identity = version_identity(ecosystem, version)
        exists = self.db.execute(
            "SELECT 1 FROM releases WHERE ecosystem=? AND package=? AND identity=?",
            (ecosystem, package, identity),
        ).fetchone()
        if exists:
            raise APIError(409, "already_released", "package version is already released")
        requires = json_text(body.get("requires", []))
        self.db.execute(
            "INSERT INTO releases(ecosystem,package,version,day,identity,requires) "
            "VALUES (?,?,?,?,?,?)",
            (ecosystem, package, version, day, identity, requires),
        )
        return 201, {"release": {
            "ecosystem": ecosystem, "package": package, "version": version, "day": day,
            "requires": body.get("requires", []),
        }}

    def advisory(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        advisory_id = body["advisory_id"]
        ecosystem = body.get("ecosystem", "plain")
        if self.db.execute("SELECT 1 FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone():
            raise APIError(409, "already_exists", "advisory already exists")
        self.db.execute(
            "INSERT INTO advisories(advisory_id,ecosystem,package,ranges,severity,likelihood,published_day,exploited_day) "
            "VALUES (?,?,?,?,?,?,?,NULL)",
            (
                advisory_id, ecosystem, body["package"], json_text(body["ranges"]), body["severity"],
                body["likelihood"], body["day"],
            ),
        )
        for deployment in self.db.execute("SELECT * FROM deployments").fetchall():
            packages = {
                (item.get("ecosystem", "plain"), item["package"]): item["version"]
                for item in json.loads(deployment["packages"])
            }
            version = packages.get((ecosystem, body["package"]))
            if version is not None and in_ranges(ecosystem, version, body["ranges"]):
                self.open_exposure(
                    deployment["deployment_id"], advisory_id, ecosystem, body["package"], version,
                    body["day"], body["severity"],
                )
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

    def yank(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        ecosystem = body.get("ecosystem", "plain")
        package = body["package"]
        identity = version_identity(ecosystem, body["version"])
        release = self.db.execute(
            "SELECT * FROM releases WHERE ecosystem=? AND package=? AND identity=?",
            (ecosystem, package, identity),
        ).fetchone()
        if release is None:
            raise APIError(409, "unknown_release", "yank names an unknown package release")
        if self.db.execute(
            "SELECT 1 FROM yanks WHERE ecosystem=? AND package=? AND identity=?",
            (ecosystem, package, identity),
        ).fetchone():
            raise APIError(409, "already_yanked", "package release is already yanked")
        self.db.execute(
            "INSERT INTO yanks(ecosystem,package,identity,version,day) VALUES (?,?,?,?,?)",
            (ecosystem, package, identity, release["version"], body["day"]),
        )
        return 200, {"yank": {
            "ecosystem": ecosystem, "package": package,
            "version": release["version"], "day": body["day"],
        }}

    # ---- Deployments and exposures ------------------------------------------------

    def open_exposure(
        self, deployment_id: str, advisory_id: str, ecosystem: str, package: str,
        version: str, day: int, severity: int,
    ) -> None:
        self.db.execute(
            "INSERT INTO exposures(deployment_id,advisory_id,ecosystem,package,version,opened_day,fix_by,closed_day) "
            "VALUES (?,?,?,?,?,?,?,NULL)",
            (deployment_id, advisory_id, ecosystem, package, version, day, fix_by_for(day, severity)),
        )

    def scan(self, deployment_id: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        self.deployment_row(deployment_id)
        packages = body["packages"]
        for item in packages:
            ecosystem = item.get("ecosystem", "plain")
            released = self.db.execute(
                "SELECT 1 FROM releases WHERE ecosystem=? AND package=? AND identity=?",
                (ecosystem, item["package"], version_identity(ecosystem, item["version"])),
            ).fetchone()
            if released is None:
                raise APIError(409, "unknown_release", "scan names an unknown package release")

        day = body["day"]
        package_map = {
            (item.get("ecosystem", "plain"), item["package"]): item["version"] for item in packages
        }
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
            ecosystem = advisory["ecosystem"]
            version = package_map.get((ecosystem, advisory["package"]))
            if version is not None and in_ranges(ecosystem, version, json.loads(advisory["ranges"])):
                self.db.execute("UPDATE exposures SET version=? WHERE id=?", (version, exposure["id"]))
                still_open.add(exposure["advisory_id"])
            else:
                self.db.execute("UPDATE exposures SET closed_day=? WHERE id=?", (day, exposure["id"]))

        for advisory_id, advisory in advisories.items():
            if advisory_id in still_open:
                continue
            ecosystem = advisory["ecosystem"]
            version = package_map.get((ecosystem, advisory["package"]))
            if version is not None and in_ranges(ecosystem, version, json.loads(advisory["ranges"])):
                self.open_exposure(
                    deployment_id, advisory_id, ecosystem, advisory["package"], version,
                    day, advisory["severity"],
                )

        stored_packages = [
            {"ecosystem": item.get("ecosystem", "plain"), "package": item["package"],
             "version": item["version"]}
            for item in packages
        ]
        packages_text = json_text(stored_packages)
        self.db.execute(
            "UPDATE deployments SET packages=?,last_scan_day=? WHERE deployment_id=?",
            (packages_text, day, deployment_id),
        )
        self.db.execute(
            "INSERT INTO scans(deployment_id,day,packages) VALUES (?,?,?)",
            (deployment_id, day, packages_text),
        )
        return 200, {"deployment": self.deployment_json(self.deployment_row(deployment_id), day)}

    def change(self, deployment_id: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        self.deployment_row(deployment_id)
        self.db.execute(
            "INSERT INTO changes(deployment_id,day,criticality,windows) VALUES (?,?,?,?)",
            (
                deployment_id, body["day"], body.get("criticality"),
                json_text(body["windows"]) if "windows" in body else None,
            ),
        )
        # The change's own day becomes the new high-water mark on success, so the
        # response must show state at the change's day (including this change),
        # not at the still-stale highest_day read before the commit.
        return 200, {"deployment": self.deployment_json(self.deployment_row(deployment_id), body["day"])}

    def freeze(self, caller: sqlite3.Row, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        deployment = self.deployment_row(body["deployment_id"])
        if caller["kind"] == "team" and deployment["team_id"] != caller["team_id"]:
            raise APIError(404, "not_found", "unknown deployment")
        self.db.execute(
            "INSERT INTO freezes(deployment_id,from_day,until_day,day) VALUES (?,?,?,?)",
            (body["deployment_id"], body["from"], body["until"], body["day"]),
        )
        return 201, {"freeze": {
            "deployment_id": body["deployment_id"], "from": body["from"],
            "until": body["until"], "day": body["day"],
        }}

    # ---- Dependencies / top-level packages ----------------------------------------

    @staticmethod
    def compute_via(deployment_packages: list[dict[str, str]],
                    releases_by_key: dict[tuple[str, str, str], sqlite3.Row],
                    exposure_package: str, exposure_ecosystem: str = "plain") -> list[str]:
        """Compute the `via` list for an exposure.

        `via` is the top-level packages (in package order, no repeats) from which
        the exposure's package can be reached by following requirements between
        packages the deployment runs, including the package itself when top-level.
        """
        # Packages the deployment runs: (ecosystem, package) -> version
        running: dict[tuple[str, str], str] = {}
        for item in deployment_packages:
            ecosystem = item.get("ecosystem", "plain")
            running[(ecosystem, item["package"])] = item["version"]

        # Requirement graph: (ecosystem, package) -> set of required (ecosystem, package) keys
        graph: dict[tuple[str, str], set[tuple[str, str]]] = {key: set() for key in running}
        required_by: dict[tuple[str, str], set[tuple[str, str]]] = {key: set() for key in running}

        for (ecosystem, package), version in running.items():
            identity = version_identity(ecosystem, version)
            release = releases_by_key.get((ecosystem, package, identity))
            if release is None:
                continue
            try:
                requires = json.loads(release["requires"])
            except (KeyError, TypeError, json.JSONDecodeError):
                requires = []
            for req in requires:
                req_package = req["package"]
                req_key = (ecosystem, req_package)  # same ecosystem
                req_version = running.get(req_key)
                if req_version is None:
                    continue  # required package not running on this deployment
                # A requirement exists by the release listing the package (existence);
                # whether it holds (range) is a separate concern and does not gate the edge.
                graph[(ecosystem, package)].add(req_key)
                required_by[req_key].add((ecosystem, package))

        # Top-level packages: no other running package requires them.
        # Sorted by package name (spec: "in package order").
        top_level_keys = sorted(
            (key for key in running if not required_by[key]),
            key=lambda key: key[1],
        )

        # via: top-level packages that can reach the exposure's package (matched by name)
        via: list[str] = []
        seen: set[str] = set()
        for top in top_level_keys:
            if top[1] in seen:
                continue
            visited: set[tuple[str, str]] = set()
            stack = [top]
            found = False
            while stack:
                current = stack.pop()
                if current == (exposure_ecosystem, exposure_package):
                    found = True
                    break
                if current in visited:
                    continue
                visited.add(current)
                stack.extend(n for n in graph.get(current, set()) if n not in visited)
            if found:
                via.append(top[1])
                seen.add(top[1])

        return via

    # ---- Historical state helpers for as_of --------------------------------------

    def _packages_at_day(self, deployment_id: str, day: int,
                         historical: bool = False) -> list[dict[str, str]]:
        """Packages running on a deployment at end of given day, from latest scan <= day.

        When `historical` is set (an explicit `as_of` query) and no scan exists up to
        that day, the deployment reported nothing, so an empty list is returned (the
        current package list must not be leaked into a historical view, F4).  For the
        current state (`as_of` not given) the caller's current package list is the
        fallback, matching pre-stage-3 behaviour.
        """
        scan = self.db.execute(
            "SELECT packages FROM scans WHERE deployment_id=? AND day<=? ORDER BY day DESC LIMIT 1",
            (deployment_id, day),
        ).fetchone()
        if scan is not None:
            return json.loads(scan["packages"])
        if historical:
            # No scan up to this day: the deployment reported nothing historically.
            return []
        row = self.deployment_row(deployment_id)
        return json.loads(row["packages"])

    def _deployment_state_at_day(self, deployment_id: str, day: int) -> dict[str, Any]:
        """Deployment criticality/windows as of end of given day."""
        row = self.deployment_row(deployment_id)
        criticality = row["criticality"]
        windows = json.loads(row["windows"])
        changes = self.db.execute(
            "SELECT criticality, windows FROM changes WHERE deployment_id=? AND day<=? ORDER BY day",
            (deployment_id, day),
        ).fetchall()
        for change in changes:
            if change["criticality"] is not None:
                criticality = change["criticality"]
            if change["windows"] is not None:
                windows = json.loads(change["windows"])
        return {"criticality": criticality, "windows": windows}

    def _latest_scan_day(self, deployment_id: str, day: int) -> int | None:
        """Latest scan day <= given day, or None."""
        row = self.db.execute(
            "SELECT day FROM scans WHERE deployment_id=? AND day<=? ORDER BY day DESC LIMIT 1",
            (deployment_id, day),
        ).fetchone()
        return row["day"] if row else None

    def exposure_json(self, row: sqlite3.Row, day: int, exploited_day: int | None,
                      deployment_packages: list[dict[str, str]],
                      releases_by_key: dict[tuple[str, str, str], sqlite3.Row]) -> dict[str, Any]:
        # Version as of the given day: from packages running on the deployment then.
        version = row["version"]
        for item in deployment_packages:
            if item.get("ecosystem", "plain") == row["ecosystem"] \
                    and item["package"] == row["package"]:
                version = item["version"]
                break
        return {
            "deployment_id": row["deployment_id"],
            "advisory_id": row["advisory_id"],
            "ecosystem": row["ecosystem"],
            "package": row["package"],
            "version": version,
            "opened_day": row["opened_day"],
            "fix_by": row["fix_by"],
            "exploited": exploited_day is not None and exploited_day <= day,
            "overdue": day > row["fix_by"],
            "via": self.compute_via(deployment_packages, releases_by_key, row["package"],
                                    row["ecosystem"]),
        }

    def list_exposures(self, caller: sqlite3.Row, query: dict[str, list[str]],
                       as_of_raw: str | None = None) -> dict[str, Any]:
        require(set(query) <= {"deployment_id", "limit", "after", "ecosystem", "as_of"},
                "unknown query parameter")
        require(all(len(values) == 1 for values in query.values()), "duplicate query parameter")
        limit = 100
        if "limit" in query:
            text = query["limit"][0]
            require(text.isdigit(), "invalid limit")
            limit = int(text)
            require(1 <= limit <= 500, "invalid limit")
        ecosystem = None
        if "ecosystem" in query:
            ecosystem = valid_ecosystem(query["ecosystem"][0])
        after: tuple[str, str] | None = None
        if "after" in query:
            pieces = query["after"][0].split("/")
            require(len(pieces) == 2, "invalid after cursor")
            after = (valid_id(pieces[0], "deployment_id"), valid_id(pieces[1], "advisory_id"))
        # as_of is validated after limit and after.
        as_of: int | None = None
        if as_of_raw is not None:
            require(as_of_raw.isdigit(), "invalid as_of")
            as_of = self.valid_as_of(int(as_of_raw))

        deployment_id = query.get("deployment_id", [None])[0]
        if deployment_id is not None:
            deployment = self.deployment_row(deployment_id)
            if caller["kind"] == "team" and deployment["team_id"] != caller["team_id"]:
                raise APIError(404, "not_found", "unknown deployment")

        if as_of is not None:
            sql = (
                "SELECT e.*,a.exploited_day FROM exposures e "
                "JOIN advisories a ON a.advisory_id=e.advisory_id "
                "WHERE e.opened_day<=? AND (e.closed_day IS NULL OR e.closed_day>?)"
            )
            parameters: list[Any] = [as_of, as_of]
            if caller["kind"] == "team":
                sql += " AND e.deployment_id IN (SELECT deployment_id FROM deployments WHERE team_id=?)"
                parameters.append(caller["team_id"])
            if deployment_id is not None:
                sql += " AND e.deployment_id=?"
                parameters.append(deployment_id)
            if ecosystem is not None:
                sql += " AND e.ecosystem=?"
                parameters.append(ecosystem)
            sql += " ORDER BY e.deployment_id,e.advisory_id"
            rows = self.db.execute(sql, parameters).fetchall()
        else:
            sql = (
                "SELECT e.*,a.exploited_day FROM exposures e "
                "JOIN advisories a ON a.advisory_id=e.advisory_id "
                "WHERE e.closed_day IS NULL"
            )
            parameters = []
            if caller["kind"] == "team":
                sql += " AND e.deployment_id IN (SELECT deployment_id FROM deployments WHERE team_id=?)"
                parameters.append(caller["team_id"])
            if deployment_id is not None:
                sql += " AND e.deployment_id=?"
                parameters.append(deployment_id)
            if ecosystem is not None:
                sql += " AND e.ecosystem=?"
                parameters.append(ecosystem)
            sql += " ORDER BY e.deployment_id,e.advisory_id"
            rows = self.db.execute(sql, parameters).fetchall()
        if after is not None:
            rows = [row for row in rows if (row["deployment_id"], row["advisory_id"]) > after]
        day = as_of if as_of is not None else self.highest_day()
        selected = rows[:limit]
        # Historical packages and releases for via/version computation.
        deployment_packages_by_id: dict[str, list[dict[str, str]]] = {}
        for drow in self.db.execute("SELECT deployment_id, packages FROM deployments").fetchall():
            if as_of is not None:
                deployment_packages_by_id[drow["deployment_id"]] = self._packages_at_day(
                    drow["deployment_id"], as_of, historical=True)
            else:
                deployment_packages_by_id[drow["deployment_id"]] = json.loads(drow["packages"])
        releases_by_key: dict[tuple[str, str, str], sqlite3.Row] = {}
        for rrow in self.db.execute("SELECT * FROM releases").fetchall():
            releases_by_key[(rrow["ecosystem"], rrow["package"], rrow["identity"])] = rrow
        return {
            "exposures": [
                self.exposure_json(
                    row, day, row["exploited_day"],
                    deployment_packages_by_id.get(row["deployment_id"], []),
                    releases_by_key,
                )
                for row in selected
            ],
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

    # ---- Rule 3 helpers -----------------------------------------------------------

    def _running_packages(self, deployment_id: str, upgrades: list[dict[str, str]],
                          deployments: dict) -> dict[tuple[str, str], str]:
        """Packages running on a deployment after applying planned upgrades."""
        base = json.loads(deployments[deployment_id]["packages"])
        running: dict[tuple[str, str], str] = {}
        for item in base:
            ecosystem = item.get("ecosystem", "plain")
            running[(ecosystem, item["package"])] = item["version"]
        for up in upgrades:
            running[(up["ecosystem"], up["package"])] = up["version"]
        return running

    def _rule3_allows(self, deployment_id: str, upgrades: list[dict[str, str]],
                      deployments: dict, releases_by_key: dict) -> bool:
        """Check rule 3: after upgrades together, every requirement of/on an upgraded
        package holds on this deployment."""
        running = self._running_packages(deployment_id, upgrades, deployments)
        upgraded = {(up["ecosystem"], up["package"]) for up in upgrades}
        for (ecosystem, package) in upgraded:
            version = running[(ecosystem, package)]
            identity = version_identity(ecosystem, version)
            release = releases_by_key.get((ecosystem, package, identity))
            if release is None:
                continue
            try:
                requires = json.loads(release["requires"])
            except (KeyError, TypeError, json.JSONDecodeError):
                requires = []
            # Every requirement OF this upgraded package holds.
            for req in requires:
                req_key = (ecosystem, req["package"])  # same ecosystem
                if req_key not in running:
                    return False
                req_version = running[req_key]
                rng = req["range"]
                introduced = rng.get("introduced")
                fixed = rng.get("fixed")
                if introduced is not None and compare_versions(ecosystem, req_version, introduced) < 0:
                    return False
                if fixed is not None and compare_versions(ecosystem, req_version, fixed) >= 0:
                    return False
            # Every requirement ON this upgraded package holds.
            for (r_ecosystem, r_package), r_version in running.items():
                if (r_ecosystem, r_package) == (ecosystem, package):
                    continue
                r_identity = version_identity(r_ecosystem, r_version)
                r_release = releases_by_key.get((r_ecosystem, r_package, r_identity))
                if r_release is None:
                    continue
                try:
                    r_requires = json.loads(r_release["requires"])
                except (KeyError, TypeError, json.JSONDecodeError):
                    r_requires = []
                for req in r_requires:
                    if req["package"] != package or r_ecosystem != ecosystem:
                        continue
                    rng = req["range"]
                    introduced = rng.get("introduced")
                    fixed = rng.get("fixed")
                    if introduced is not None and compare_versions(ecosystem, version, introduced) < 0:
                        return False
                    if fixed is not None and compare_versions(ecosystem, version, fixed) >= 0:
                        return False
        return True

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
        frozen = {
            row["deployment_id"] for row in self.db.execute(
                "SELECT DISTINCT deployment_id FROM freezes WHERE from_day<=? AND until_day>=?", (day, day)
            ).fetchall()
        }
        yanked = {
            (row["ecosystem"], row["package"], row["identity"])
            for row in self.db.execute("SELECT * FROM yanks").fetchall()
        }
        releases_by_package: dict[tuple[str, str], list[sqlite3.Row]] = {}
        releases_by_key: dict[tuple[str, str, str], sqlite3.Row] = {}
        for row in self.db.execute("SELECT * FROM releases").fetchall():
            releases_by_key[(row["ecosystem"], row["package"], row["identity"])] = row
            if (row["ecosystem"], row["package"], row["identity"]) not in yanked:
                releases_by_package.setdefault((row["ecosystem"], row["package"]), []).append(row)
        for releases in releases_by_package.values():
            ecosystem = releases[0]["ecosystem"]
            releases.sort(key=cmp_to_key(
                lambda a, b: compare_versions(ecosystem, a["version"], b["version"])
            ))

        def exposure_weight(exposure_row: sqlite3.Row) -> int:
            advisory = advisories[exposure_row["advisory_id"]]
            deployment = deployments[exposure_row["deployment_id"]]
            exploited_factor = 10 if advisory["exploited_day"] is not None \
                and advisory["exploited_day"] <= day else 1
            overdue_factor = 5 if day > exposure_row["fix_by"] else 1
            return deployment["criticality"] * advisory["severity"] * exploited_factor * overdue_factor

        def open_exposures_sorted() -> list[sqlite3.Row]:
            rows = self.db.execute("SELECT * FROM exposures WHERE closed_day IS NULL").fetchall()
            rows.sort(key=lambda r: (-exposure_weight(r), r["deployment_id"], r["advisory_id"]))
            return rows

        def cheapest_rule3_allowed(deployment_id: str, ecosystem: str, package: str,
                                   current: str, ranges: list,
                                   planned: list[dict[str, str]]) -> sqlite3.Row | None:
            """Oldest release > current, not in advisory range, that rule 3 allows to add."""
            for release in releases_by_package.get((ecosystem, package), []):
                if compare_versions(ecosystem, release["version"], current) <= 0:
                    continue
                if in_ranges(ecosystem, release["version"], ranges):
                    continue
                trial = planned + [{"deployment_id": deployment_id, "ecosystem": ecosystem,
                                    "package": package, "version": release["version"]}]
                if self._rule3_allows(deployment_id, trial, deployments, releases_by_key):
                    return release
            return None

        def upgrade_cost(ecosystem: str, group: tuple[str, str, str],
                         groups: set) -> int:
            return 1 if ecosystem == "plain" or group not in groups else 0

        upgrades: list[dict[str, str]] = []
        used: set[tuple[str, str, str]] = set()
        groups: set[tuple[str, str, str]] = set()
        used_slots = 0

        def add_upgrade(deployment_id: str, ecosystem: str, package: str,
                        release: sqlite3.Row) -> bool:
            nonlocal used_slots
            pair = (deployment_id, ecosystem, package)
            if pair in used:
                return False
            trial = upgrades + [{"deployment_id": deployment_id, "ecosystem": ecosystem,
                                 "package": package, "version": release["version"]}]
            if not self._rule3_allows(deployment_id, trial, deployments, releases_by_key):
                return False
            group = (ecosystem, package, release["identity"])
            cost = upgrade_cost(ecosystem, group, groups)
            if used_slots + cost > slots:
                return False
            used.add(pair)
            used_slots += cost
            if ecosystem != "plain":
                groups.add(group)
            upgrades.append({
                "deployment_id": deployment_id, "ecosystem": ecosystem,
                "package": package, "version": release["version"],
            })
            return True

        # Starting policy: walk, add when rule 3 allows; when stuck, try sets; repeat.
        def try_single_upgrade_walk() -> bool:
            """Walk exposures by weight; add first rule-3-allowed upgrade for each
            (deployment, ecosystem, package) pair. Returns True if any added."""
            added_any = False
            for er in open_exposures_sorted():
                deployment_id = er["deployment_id"]
                deployment = deployments[deployment_id]
                if deployment_id in frozen or day % 7 not in json.loads(deployment["windows"]):
                    continue
                advisory = advisories[er["advisory_id"]]
                ecosystem = advisory["ecosystem"]
                package = advisory["package"]
                pair = (deployment_id, ecosystem, package)
                if pair in used:
                    continue
                current = er["version"]
                ranges = json.loads(advisory["ranges"])
                release = cheapest_rule3_allowed(deployment_id, ecosystem, package, current,
                                                 ranges, upgrades)
                if release is None:
                    continue
                if add_upgrade(deployment_id, ecosystem, package, release):
                    added_any = True
            return added_any

        def req_satisfied(ecosystem: str, version: str, rng: dict) -> bool:
            introduced = rng.get("introduced")
            fixed = rng.get("fixed")
            if introduced is not None and compare_versions(ecosystem, version, introduced) < 0:
                return False
            if fixed is not None and compare_versions(ecosystem, version, fixed) >= 0:
                return False
            return True

        def release_req_on(release: sqlite3.Row, package: str,
                           ecosystem: str) -> dict | None:
            """Range this release requires on `package` (same ecosystem), or None."""
            try:
                requires = json.loads(release["requires"])
            except (KeyError, TypeError, json.JSONDecodeError):
                return None
            for req in requires:
                if req["package"] == package:
                    return req["range"]
            return None

        def upgrade_package_to(deployment_id: str, ecosystem: str, package: str,
                               current_version: str, ok_fn,
                               in_set_pairs: set[tuple[str, str]]) -> dict | None:
            """Oldest release above `current_version` that `ok_fn` accepts and that is not
            already scheduled in this set or earlier in the plan."""
            for release in releases_by_package.get((ecosystem, package), []):
                if compare_versions(ecosystem, release["version"], current_version) <= 0:
                    continue
                if not ok_fn(release["version"], release):
                    continue
                pair = (deployment_id, ecosystem, package)
                if pair in in_set_pairs or pair in used:
                    continue
                return {"deployment_id": deployment_id, "ecosystem": ecosystem,
                        "package": package, "version": release["version"]}
            return None

        def repair_rule3(deployment_id: str, trial: list[dict[str, str]],
                         in_set_pairs: set[tuple[str, str]]) -> dict | None:
            """Find one upgrade resolving the first rule-3 violation of `trial` on the
            deployment, or None if it cannot be repaired by upgrading a package."""
            running = self._running_packages(deployment_id, trial, deployments)
            upgraded = {(up["ecosystem"], up["package"]) for up in trial}
            for (ecosystem, package) in sorted(upgraded):
                version = running[(ecosystem, package)]
                identity = version_identity(ecosystem, version)
                release = releases_by_key.get((ecosystem, package, identity))
                if release is None:
                    continue
                try:
                    requires = json.loads(release["requires"])
                except (KeyError, TypeError, json.JSONDecodeError):
                    requires = []
                # Requirement OF this upgraded package that does not hold: upgrade the
                # required package to a version inside the requirement's range.
                for req in requires:
                    req_key = (ecosystem, req["package"])
                    if req_key not in running:
                        return None
                    req_version = running[req_key]
                    rng = req["range"]
                    if not req_satisfied(ecosystem, req_version, rng):
                        def ok(v: str, rel: sqlite3.Row, _rng=rng) -> bool:
                            return req_satisfied(ecosystem, v, _rng)
                        return upgrade_package_to(deployment_id, ecosystem, req["package"],
                                                  req_version, ok, in_set_pairs)
                # Requirement ON this upgraded package that does not hold: upgrade the
                # requirer to a release whose requirement on the upgraded package is
                # satisfied by its new version (or that no longer requires it).
                for (r_ecosystem, r_package) in sorted(
                        (k for k in running if k != (ecosystem, package))):
                    r_version = running[(r_ecosystem, r_package)]
                    r_identity = version_identity(r_ecosystem, r_version)
                    r_release = releases_by_key.get((r_ecosystem, r_package, r_identity))
                    if r_release is None:
                        continue
                    try:
                        r_requires = json.loads(r_release["requires"])
                    except (KeyError, TypeError, json.JSONDecodeError):
                        r_requires = []
                    for req in r_requires:
                        if req["package"] != package or r_ecosystem != ecosystem:
                            continue
                        rng = req["range"]
                        if not req_satisfied(ecosystem, version, rng):
                            def ok(v: str, rel: sqlite3.Row, _rng=rng) -> bool:
                                r = release_req_on(rel, package, ecosystem)
                                if r is None:
                                    return True
                                return req_satisfied(ecosystem, version, r)
                            return upgrade_package_to(deployment_id, r_ecosystem, r_package,
                                                      r_version, ok, in_set_pairs)
            return None

        def try_deployment_set() -> bool:
            """First exposure where a rule-3-allowed set on its deployment closes it.
            Add such a set with fewest upgrades. Returns True if any added."""
            nonlocal used_slots
            remaining = slots - used_slots
            if remaining <= 0:
                return False
            for er in open_exposures_sorted():
                deployment_id = er["deployment_id"]
                deployment = deployments[deployment_id]
                if deployment_id in frozen or day % 7 not in json.loads(deployment["windows"]):
                    continue
                advisory = advisories[er["advisory_id"]]
                ecosystem = advisory["ecosystem"]
                package = advisory["package"]
                pair = (deployment_id, ecosystem, package)
                if pair in used:
                    continue
                current = er["version"]
                ranges = json.loads(advisory["ranges"])
                candidate_releases = [
                    r for r in releases_by_package.get((ecosystem, package), [])
                    if compare_versions(ecosystem, r["version"], current) > 0
                    and not in_ranges(ecosystem, r["version"], ranges)
                ]
                best_trial: list[dict[str, str]] | None = None
                best_cost: int | None = None
                for release in candidate_releases:
                    trial = [{"deployment_id": deployment_id, "ecosystem": ecosystem,
                              "package": package, "version": release["version"]}]
                    in_set_pairs = {pair}
                    trial_groups = set()
                    g0 = (ecosystem, package, release["identity"])
                    cost = upgrade_cost(ecosystem, g0, groups | trial_groups)
                    trial_groups.add(g0)
                    solved = False
                    for _ in range(remaining + 1):
                        if self._rule3_allows(deployment_id, trial, deployments, releases_by_key):
                            solved = True
                            break
                        fix = repair_rule3(deployment_id, trial, in_set_pairs)
                        if fix is None:
                            break
                        g = (fix["ecosystem"], fix["package"],
                             version_identity(fix["ecosystem"], fix["version"]))
                        c = upgrade_cost(fix["ecosystem"], g, groups | trial_groups)
                        if cost + c > remaining:
                            break
                        trial_groups.add(g)
                        cost += c
                        trial.append(fix)
                        in_set_pairs.add((fix["ecosystem"], fix["package"]))
                    if solved and cost <= remaining:
                        if best_cost is None or cost < best_cost:
                            best_cost = cost
                            best_trial = trial
                if best_trial is None:
                    continue
                for up in best_trial:
                    g = (up["ecosystem"], up["package"],
                         version_identity(up["ecosystem"], up["version"]))
                    c = upgrade_cost(up["ecosystem"], g, groups)
                    used.add((up["deployment_id"], up["ecosystem"], up["package"]))
                    used_slots += c
                    if up["ecosystem"] != "plain":
                        groups.add(g)
                    upgrades.append(up)
                return True
            return False

        while True:
            added = try_single_upgrade_walk()
            if not added:
                added = try_deployment_set()
            if not added:
                break

        self.db.execute("INSERT INTO plans(day,slots) VALUES (?,?)", (day, slots))
        for position, upgrade in enumerate(upgrades):
            self.db.execute(
                "INSERT INTO plan_upgrades(plan_day,position,deployment_id,ecosystem,package,version) "
                "VALUES (?,?,?,?,?,?)",
                (
                    day, position, upgrade["deployment_id"], upgrade["ecosystem"],
                    upgrade["package"], upgrade["version"],
                ),
            )
        return 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}

    def summary(self, as_of: int | None = None) -> dict[str, Any]:
        day = as_of if as_of is not None else self.highest_day()
        if as_of is not None:
            rows = self.db.execute(
                "SELECT e.fix_by,a.severity,a.exploited_day,e.deployment_id FROM exposures e "
                "JOIN advisories a ON a.advisory_id=e.advisory_id "
                "WHERE e.opened_day<=? AND (e.closed_day IS NULL OR e.closed_day>?)",
                (day, day),
            ).fetchall()
        else:
            rows = self.db.execute(
                "SELECT e.fix_by,a.severity,a.exploited_day,e.deployment_id FROM exposures e "
                "JOIN advisories a ON a.advisory_id=e.advisory_id WHERE e.closed_day IS NULL"
            ).fetchall()
        # Deployment criticality as of the summary day: changes up to that day apply.
        criticality_by_deployment: dict[str, int] = {}
        for row in rows:
            dep = row["deployment_id"]
            if dep not in criticality_by_deployment:
                criticality_by_deployment[dep] = self._deployment_state_at_day(dep, day)[
                    "criticality"
                ]
        overdue = 0
        exploited_open = 0
        risk = 0
        for row in rows:
            is_overdue = day > row["fix_by"]
            is_exploited = row["exploited_day"] is not None and row["exploited_day"] <= day
            overdue += int(is_overdue)
            exploited_open += int(is_exploited)
            exploited_factor = 10 if row["exploited_day"] is not None and row["exploited_day"] <= day else 1
            risk += criticality_by_deployment[row["deployment_id"]] * row["severity"] * exploited_factor * (5 if is_overdue else 1)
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

    def send_html(self, status: int, text: str) -> None:
        payload = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
            "connect-src 'self'; img-src 'self' data:; font-src 'self'",
        )
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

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
            if path == "/dashboard":
                require(not parsed.query, "query is not allowed")
                dashboard_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html")
                with open(dashboard_path, encoding="utf-8") as dashboard_file:
                    self.send_html(200, dashboard_file.read())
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
                        query = parse_qs(parsed.query, keep_blank_values=True)
                        require(all(len(values) == 1 for values in query.values()),
                                "duplicate query parameter")
                        require(set(query) <= {"as_of"}, "unknown query parameter")
                        as_of = None
                        if "as_of" in query:
                            text = query["as_of"][0]
                            require(text.isdigit(), "invalid as_of")
                            as_of = self.service.valid_as_of(int(text))
                        response = json_text(self.service.summary(as_of))
                    elif path == "/exposures":
                        self.service.authorize(caller, "team", "ops")
                        query = parse_qs(parsed.query, keep_blank_values=True)
                        as_of_raw = query.get("as_of", [None])[0]
                        response = json_text(self.service.list_exposures(caller, query, as_of_raw))
                    else:
                        match = re.fullmatch(r"/deployments/([^/]+)", path)
                        if match:
                            self.service.authorize(caller, "team", "ops")
                            query = parse_qs(parsed.query, keep_blank_values=True)
                            require(all(len(values) == 1 for values in query.values()),
                                    "duplicate query parameter")
                            require(set(query) <= {"as_of"}, "unknown query parameter")
                            as_of = None
                            if "as_of" in query:
                                text = query["as_of"][0]
                                require(text.isdigit(), "invalid as_of")
                                as_of = self.service.valid_as_of(int(text))
                            row = self.service.deployment_row(match.group(1))
                            if caller["kind"] == "team" and row["team_id"] != caller["team_id"]:
                                raise APIError(404, "not_found", "unknown deployment")
                            response = json_text({"deployment": self.service.deployment_json(row, as_of)})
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
                    "release": "feed", "advisory": "feed", "exploited": "feed", "yank": "feed",
                    "scan": "scanner", "change": "ops", "tokens": "ops", "plan": "ops",
                }
                if operation_name == "freeze":
                    self.service.authorize(caller, "team", "ops")
                else:
                    self.service.authorize(caller, allowed[operation_name])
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
                elif operation_name == "yank":
                    operation = lambda: self.service.yank(body)
                elif operation_name == "freeze":
                    operation = lambda: self.service.freeze(caller, body)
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
            "/yanks": "yank", "/freezes": "freeze",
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
            body = object_fields(body, {"package", "version", "day"}, {"ecosystem", "requires"})
            ecosystem = valid_ecosystem(body.get("ecosystem", "plain"))
            valid_package(body["package"])
            valid_version(body["version"], ecosystem)
            valid_day(body["day"])
            requires = body.get("requires", [])
            require(isinstance(requires, list) and len(requires) <= 10, "invalid requires")
            seen_packages: set[str] = set()
            for item in requires:
                object_fields(item, {"package", "range"}, set())
                req_package = valid_package(item["package"])
                require(req_package != body["package"], "a release cannot require itself")
                require(req_package not in seen_packages, "duplicate required package")
                seen_packages.add(req_package)
                rng = item["range"]
                require(isinstance(rng, dict) and set(rng) <= {"introduced", "fixed"},
                        "invalid requirement range")
                introduced = rng.get("introduced")
                fixed = rng.get("fixed")
                if introduced is not None:
                    valid_version(introduced, ecosystem)
                if fixed is not None:
                    valid_version(fixed, ecosystem)
                if introduced is not None and fixed is not None:
                    require(compare_versions(ecosystem, introduced, fixed) < 0,
                            "invalid requirement range")
        elif operation == "advisory":
            body = object_fields(
                body, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
                {"ecosystem"},
            )
            ecosystem = valid_ecosystem(body.get("ecosystem", "plain"))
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
                    valid_version(item["introduced"], ecosystem)
                if item["fixed"] is not None:
                    valid_version(item["fixed"], ecosystem)
                if item["introduced"] is not None and item["fixed"] is not None:
                    require(compare_versions(ecosystem, item["introduced"], item["fixed"]) < 0,
                            "invalid range")
        elif operation == "exploited":
            body = object_fields(body, {"day"})
            valid_day(body["day"])
        elif operation == "scan":
            body = object_fields(body, {"day", "packages"})
            valid_day(body["day"])
            require(isinstance(body["packages"], list), "packages must be a list")
            seen: set[tuple[str, str]] = set()
            for item in body["packages"]:
                object_fields(item, {"package", "version"}, {"ecosystem"})
                ecosystem = valid_ecosystem(item.get("ecosystem", "plain"))
                package = valid_package(item["package"])
                valid_version(item["version"], ecosystem)
                pair = (ecosystem, package)
                require(pair not in seen, "duplicate package")
                seen.add(pair)
        elif operation == "yank":
            body = object_fields(body, {"package", "version", "day"}, {"ecosystem"})
            ecosystem = valid_ecosystem(body.get("ecosystem", "plain"))
            valid_package(body["package"])
            valid_version(body["version"], ecosystem)
            valid_day(body["day"])
        elif operation == "freeze":
            body = object_fields(body, {"deployment_id", "from", "until", "day"})
            valid_id(body["deployment_id"], "deployment_id")
            valid_day(body["day"])
            valid_day(body["from"])
            valid_day(body["until"])
            require(body["from"] >= body["day"] and body["until"] >= body["from"],
                    "invalid freeze interval")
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

import os
import json
import sqlite3
import hashlib
import re
from typing import Optional, List, Dict, Any
from fastapi import FastAPI, Header, Request, HTTPException, Response, status
from fastapi.responses import JSONResponse

DB_PATH = os.environ.get("DB_PATH", "db.sqlite")

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
    cursor.execute("CREATE TABLE IF NOT EXISTS tokens (token TEXT PRIMARY KEY, role TEXT, team_id TEXT)")
    cursor.execute("CREATE TABLE IF NOT EXISTS teams (team_id TEXT PRIMARY KEY)")
    cursor.execute("CREATE TABLE IF NOT EXISTS deployments (deployment_id TEXT PRIMARY KEY, team_id TEXT, criticality INTEGER, windows TEXT, last_scan_day INTEGER)")
    cursor.execute("CREATE TABLE IF NOT EXISTS deployment_packages (deployment_id TEXT, package TEXT, version TEXT, PRIMARY KEY(deployment_id, package))")
    cursor.execute("CREATE TABLE IF NOT EXISTS releases (package TEXT, version TEXT, day INTEGER, PRIMARY KEY(package, version))")
    cursor.execute("CREATE TABLE IF NOT EXISTS advisories (advisory_id TEXT PRIMARY KEY, package TEXT, ranges TEXT, severity INTEGER, likelihood INTEGER, published_day INTEGER, exploited_day INTEGER)")
    cursor.execute("CREATE TABLE IF NOT EXISTS scans (deployment_id TEXT, day INTEGER, packages TEXT)")
    cursor.execute("CREATE TABLE IF NOT EXISTS plans (day INTEGER PRIMARY KEY, slots INTEGER, upgrades TEXT)")
    cursor.execute("CREATE TABLE IF NOT EXISTS idempotency (token TEXT, ikey TEXT, path TEXT, body_hash TEXT, status_code INTEGER, response_body TEXT, PRIMARY KEY(token, ikey))")
    cursor.execute("CREATE TABLE IF NOT EXISTS deployment_history (deployment_id TEXT, day INTEGER, criticality INTEGER, windows TEXT, packages TEXT)")
    conn.commit()
    cursor.execute("SELECT value FROM meta WHERE key = 'max_accepted_day'")
    if not cursor.fetchone():
        cursor.execute("INSERT INTO meta (key, value) VALUES ('max_accepted_day', '0')")
        conn.commit()
    conn.close()

init_db()

app = FastAPI()

VERSION_REGEX = re.compile(r"^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$")
PACKAGE_REGEX = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_REGEX = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")

def validate_version(v: str) -> str:
    if not isinstance(v, str) or not VERSION_REGEX.match(v):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": f"Invalid version: {v}"}})
    return v

def validate_package(p: str) -> str:
    if not isinstance(p, str) or not PACKAGE_REGEX.match(p):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": f"Invalid package: {p}"}})
    return p

def validate_id(i: str) -> str:
    if not isinstance(i, str) or not ID_REGEX.match(i):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": f"Invalid ID: {i}"}})
    return i

def parse_version(v: str) -> tuple:
    return tuple(int(x) for x in v.split("."))

def version_compare(v1: str, v2: str) -> int:
    t1 = parse_version(v1)
    t2 = parse_version(v2)
    if t1 < t2: return -1
    if t1 > t2: return 1
    return 0

def version_in_range(v: str, ranges: List[Dict[str, Any]]) -> bool:
    for r in ranges:
        intro = r.get("introduced")
        fixed = r.get("fixed")
        match = True
        if intro is not None:
            if version_compare(v, intro) < 0:
                match = False
        if fixed is not None:
            if version_compare(v, fixed) >= 0:
                match = False
        if match:
            return True
    return False

def get_max_accepted_day() -> int:
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT value FROM meta WHERE key = 'max_accepted_day'")
    val = int(cur.fetchone()["value"])
    conn.close()
    return val

def set_max_accepted_day(day: int):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("UPDATE meta SET value = ? WHERE key = 'max_accepted_day'", (str(day),))
    conn.commit()
    conn.close()

def authenticate(authorization: Optional[str] = Header(None)) -> Dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail={"error": {"code": "unauthenticated", "message": "Missing or invalid authorization header"}})
    token = authorization.split(" ")[1]
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM tokens WHERE token = ?", (token,))
    row = cur.fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=401, detail={"error": {"code": "unauthenticated", "message": "Unknown token"}})
    return dict(row)

def check_stale_time(req_day: Optional[int]):
    if req_day is not None:
        max_day = get_max_accepted_day()
        if req_day < max_day:
            raise HTTPException(status_code=409, detail={"error": {"code": "stale_time", "message": f"Day {req_day} is stale (max accepted {max_day})"}})

def update_max_day_if_needed(req_day: Optional[int], status_code: int):
    if req_day is not None and status_code in (200, 201):
        max_day = get_max_accepted_day()
        if req_day > max_day:
            set_max_accepted_day(req_day)

def check_idempotency(token: str, ikey: Optional[str], path: str, body: dict) -> Optional[Response]:
    if not ikey or not (1 <= len(ikey) <= 200):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing or invalid Idempotency-Key header"}})
    body_str = json.dumps(body, sort_keys=True)
    body_hash = hashlib.sha256(body_str.encode()).hexdigest()

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM idempotency WHERE token = ? AND ikey = ?", (token, ikey))
    row = cur.fetchone()
    conn.close()

    if row:
        if row["path"] != path or row["body_hash"] != body_hash:
            raise HTTPException(status_code=409, detail={"error": {"code": "idempotency_key_reuse", "message": "Idempotency key reused with different request"}})
        content = json.loads(row["response_body"])
        return JSONResponse(status_code=row["status_code"], content=content)
    return None

def save_idempotency(token: str, ikey: str, path: str, body: dict, status_code: int, content: dict):
    if not ikey:
        return
    body_str = json.dumps(body, sort_keys=True)
    body_hash = hashlib.sha256(body_str.encode()).hexdigest()
    conn = get_db()
    cur = conn.cursor()
    cur.execute("INSERT OR REPLACE INTO idempotency (token, ikey, path, body_hash, status_code, response_body) VALUES (?, ?, ?, ?, ?, ?)",
                (token, ikey, path, body_hash, status_code, json.dumps(content)))
    conn.commit()
    conn.close()

@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/_test/reset")
async def test_reset(request: Request):
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})
    
    teams = body.get("teams")
    deployments = body.get("deployments")
    feed_token = body.get("feed_token")
    scanner_token = body.get("scanner_token")
    ops_token = body.get("ops_token")

    if not isinstance(teams, list) or not isinstance(deployments, list) or not feed_token or not scanner_token or not ops_token:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing required reset fields"}})

    conn = get_db()
    cur = conn.cursor()
    cur.execute("DELETE FROM tokens")
    cur.execute("DELETE FROM teams")
    cur.execute("DELETE FROM deployments")
    cur.execute("DELETE FROM deployment_packages")
    cur.execute("DELETE FROM releases")
    cur.execute("DELETE FROM advisories")
    cur.execute("DELETE FROM scans")
    cur.execute("DELETE FROM plans")
    cur.execute("DELETE FROM idempotency")
    cur.execute("DELETE FROM deployment_history")
    cur.execute("UPDATE meta SET value = '0' WHERE key = 'max_accepted_day'")

    cur.execute("INSERT INTO tokens (token, role, team_id) VALUES (?, 'feed', NULL)", (feed_token,))
    cur.execute("INSERT INTO tokens (token, role, team_id) VALUES (?, 'scanner', NULL)", (scanner_token,))
    cur.execute("INSERT INTO tokens (token, role, team_id) VALUES (?, 'ops', NULL)", (ops_token,))

    for t in teams:
        tid = t.get("team_id")
        ttoken = t.get("token")
        if not tid or not ttoken:
            conn.rollback()
            conn.close()
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid team in reset"}})
        validate_id(tid)
        cur.execute("INSERT OR IGNORE INTO teams (team_id) VALUES (?)", (tid,))
        cur.execute("INSERT INTO tokens (token, role, team_id) VALUES (?, 'team', ?)", (ttoken, tid))

    for d in deployments:
        did = d.get("deployment_id")
        tid = d.get("team_id")
        crit = d.get("criticality")
        wins = d.get("windows")
        if not did or not tid or crit is None or not isinstance(wins, list):
            conn.rollback()
            conn.close()
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid deployment in reset"}})
        validate_id(did)
        validate_id(tid)
        if not (1 <= crit <= 5):
            conn.rollback()
            conn.close()
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid criticality"}})
        cur.execute("INSERT INTO deployments (deployment_id, team_id, criticality, windows, last_scan_day) VALUES (?, ?, ?, ?, NULL)",
                    (did, tid, crit, json.dumps(wins)))

    conn.commit()
    conn.close()
    return Response(status_code=204)

@app.get("/_test/export")
def test_export():
    conn = get_db()
    cur = conn.cursor()
    data = {
        "meta": [dict(row) for row in cur.execute("SELECT * FROM meta")],
        "tokens": [dict(row) for row in cur.execute("SELECT * FROM tokens")],
        "teams": [dict(row) for row in cur.execute("SELECT * FROM teams")],
        "deployments": [dict(row) for row in cur.execute("SELECT * FROM deployments")],
        "deployment_packages": [dict(row) for row in cur.execute("SELECT * FROM deployment_packages")],
        "releases": [dict(row) for row in cur.execute("SELECT * FROM releases")],
        "advisories": [dict(row) for row in cur.execute("SELECT * FROM advisories")],
        "scans": [dict(row) for row in cur.execute("SELECT * FROM scans")],
        "plans": [dict(row) for row in cur.execute("SELECT * FROM plans")],
        "idempotency": [dict(row) for row in cur.execute("SELECT * FROM idempotency")],
        "deployment_history": [dict(row) for row in cur.execute("SELECT * FROM deployment_history")]
    }
    conn.close()
    return data

@app.post("/_test/import")
async def test_import(request: Request):
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})
    
    if not isinstance(body, dict) or "meta" not in body or "tokens" not in body:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid export format"}})

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM meta")
        cur.execute("DELETE FROM tokens")
        cur.execute("DELETE FROM teams")
        cur.execute("DELETE FROM deployments")
        cur.execute("DELETE FROM deployment_packages")
        cur.execute("DELETE FROM releases")
        cur.execute("DELETE FROM advisories")
        cur.execute("DELETE FROM scans")
        cur.execute("DELETE FROM plans")
        cur.execute("DELETE FROM idempotency")
        cur.execute("DELETE FROM deployment_history")

        for row in body.get("meta", []):
            cur.execute("INSERT INTO meta (key, value) VALUES (?, ?)", (row["key"], row["value"]))
        for row in body.get("tokens", []):
            cur.execute("INSERT INTO tokens (token, role, team_id) VALUES (?, ?, ?)", (row["token"], row["role"], row["team_id"]))
        for row in body.get("teams", []):
            cur.execute("INSERT INTO teams (team_id) VALUES (?)", (row["team_id"],))
        for row in body.get("deployments", []):
            cur.execute("INSERT INTO deployments (deployment_id, team_id, criticality, windows, last_scan_day) VALUES (?, ?, ?, ?, ?)",
                        (row["deployment_id"], row["team_id"], row["criticality"], row["windows"], row["last_scan_day"]))
        for row in body.get("deployment_packages", []):
            cur.execute("INSERT INTO deployment_packages (deployment_id, package, version) VALUES (?, ?, ?)",
                        (row["deployment_id"], row["package"], row["version"]))
        for row in body.get("releases", []):
            cur.execute("INSERT INTO releases (package, version, day) VALUES (?, ?, ?)",
                        (row["package"], row["version"], row["day"]))
        for row in body.get("advisories", []):
            cur.execute("INSERT INTO advisories (advisory_id, package, ranges, severity, likelihood, published_day, exploited_day) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (row["advisory_id"], row["package"], row["ranges"], row["severity"], row["likelihood"], row["published_day"], row["exploited_day"]))
        for row in body.get("scans", []):
            cur.execute("INSERT INTO scans (deployment_id, day, packages) VALUES (?, ?, ?)",
                        (row["deployment_id"], row["day"], row["packages"]))
        for row in body.get("plans", []):
            cur.execute("INSERT INTO plans (day, slots, upgrades) VALUES (?, ?, ?)",
                        (row["day"], row["slots"], row["upgrades"]))
        for row in body.get("idempotency", []):
            cur.execute("INSERT INTO idempotency (token, ikey, path, body_hash, status_code, response_body) VALUES (?, ?, ?, ?, ?, ?)",
                        (row["token"], row["ikey"], row["path"], row["body_hash"], row["status_code"], row["response_body"]))
        for row in body.get("deployment_history", []):
            cur.execute("INSERT INTO deployment_history (deployment_id, day, criticality, windows, packages) VALUES (?, ?, ?, ?, ?)",
                        (row["deployment_id"], row["day"], row["criticality"], row["windows"], row["packages"]))
        conn.commit()
    except Exception as exc:
        conn.rollback()
        conn.close()
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": f"Import failed: {exc}"}})
    conn.close()
    return Response(status_code=204)

@app.post("/tokens")
async def post_tokens(request: Request, authorization: Optional[str] = Header(None), idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")):
    caller = authenticate(authorization)
    if caller["role"] != "ops":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Only ops can create tokens"}})
    
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})

    cached = check_idempotency(caller["token"], idempotency_key, "/tokens", body)
    if cached: return cached

    day = body.get("day")
    team_id = body.get("team_id")
    role = body.get("role")
    feed = body.get("feed")
    scanner = body.get("scanner")
    new_token = body.get("token")

    if day is None or not new_token:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing day or token"}})
    
    check_stale_time(day)

    has_team = team_id is not None
    has_role = role is not None or feed is not None or scanner is not None

    if (has_team and has_role) or (not has_team and not has_role):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid token body fields"}})

    if has_team:
        target_role = "team"
        validate_id(team_id)
    else:
        target_role = role or ("feed" if feed is not None else "scanner")
        team_id = None

    conn = get_db()
    cur = conn.cursor()
    if target_role == "team":
        cur.execute("SELECT * FROM teams WHERE team_id = ?", (team_id,))
        if not cur.fetchone():
            conn.close()
            raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Unknown team"}})

    cur.execute("SELECT * FROM tokens WHERE token = ?", (new_token,))
    if cur.fetchone():
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "token_taken", "message": "Token already taken"}})

    if target_role == "team":
        cur.execute("SELECT token FROM tokens WHERE role = 'team' AND team_id = ?", (team_id,))
    else:
        cur.execute("SELECT token FROM tokens WHERE role = ?", (target_role,))
    old_row = cur.fetchone()

    if old_row:
        cur.execute("DELETE FROM tokens WHERE token = ?", (old_row["token"],))
    
    cur.execute("INSERT INTO tokens (token, role, team_id) VALUES (?, ?, ?)", (new_token, target_role, team_id))
    conn.commit()
    conn.close()

    if target_role == "team":
        resp = {"token": {"team_id": team_id, "day": day}}
    else:
        resp = {"token": {"day": day}}

    update_max_day_if_needed(day, 200)
    save_idempotency(caller["token"], idempotency_key, "/tokens", body, 200, resp)
    return resp

@app.post("/releases")
async def post_releases(request: Request, authorization: Optional[str] = Header(None), idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")):
    caller = authenticate(authorization)
    if caller["role"] != "feed":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Only feed can release"}})

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})

    cached = check_idempotency(caller["token"], idempotency_key, "/releases", body)
    if cached: return cached

    pkg = body.get("package")
    ver = body.get("version")
    day = body.get("day")

    if pkg is None or ver is None or day is None:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing fields"}})

    validate_package(pkg)
    validate_version(ver)
    check_stale_time(day)

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM releases WHERE package = ? AND version = ?", (pkg, ver))
    if cur.fetchone():
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "already_released", "message": "Version already released"}})

    cur.execute("INSERT INTO releases (package, version, day) VALUES (?, ?, ?)", (pkg, ver, day))
    conn.commit()
    conn.close()

    resp = {"release": {"package": pkg, "version": ver, "day": day}}
    update_max_day_if_needed(day, 201)
    save_idempotency(caller["token"], idempotency_key, "/releases", body, 201, resp)
    return JSONResponse(status_code=201, content=resp)

@app.post("/advisories")
async def post_advisories(request: Request, authorization: Optional[str] = Header(None), idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")):
    caller = authenticate(authorization)
    if caller["role"] != "feed":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Only feed can publish advisories"}})

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})

    cached = check_idempotency(caller["token"], idempotency_key, "/advisories", body)
    if cached: return cached

    aid = body.get("advisory_id")
    pkg = body.get("package")
    ranges = body.get("ranges")
    severity = body.get("severity")
    likelihood = body.get("likelihood")
    day = body.get("day")

    if aid is None or pkg is None or ranges is None or severity is None or likelihood is None or day is None:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing advisory fields"}})

    validate_id(aid)
    validate_package(pkg)
    check_stale_time(day)

    if not isinstance(ranges, list) or not (1 <= len(ranges) <= 10):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid ranges"}})
    
    formatted_ranges = []
    for r in ranges:
        intro = r.get("introduced")
        fixed = r.get("fixed")
        if intro is not None: validate_version(intro)
        if fixed is not None: validate_version(fixed)
        if intro is not None and fixed is not None and version_compare(intro, fixed) >= 0:
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "introduced >= fixed"}})
        formatted_ranges.append({"introduced": intro, "fixed": fixed})

    if not (0 <= severity <= 100) or not (0 <= likelihood <= 1000):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Severity or likelihood out of range"}})

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM advisories WHERE advisory_id = ?", (aid,))
    if cur.fetchone():
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "already_exists", "message": "Advisory already exists"}})

    cur.execute("INSERT INTO advisories (advisory_id, package, ranges, severity, likelihood, published_day, exploited_day) VALUES (?, ?, ?, ?, ?, ?, NULL)",
                (aid, pkg, json.dumps(formatted_ranges), severity, likelihood, day))
    conn.commit()
    conn.close()

    resp = {
        "advisory": {
            "advisory_id": aid,
            "package": pkg,
            "ranges": formatted_ranges,
            "severity": severity,
            "likelihood": likelihood,
            "published_day": day,
            "exploited_day": None
        }
    }
    update_max_day_if_needed(day, 201)
    save_idempotency(caller["token"], idempotency_key, "/advisories", body, 201, resp)
    return JSONResponse(status_code=201, content=resp)

@app.post("/advisories/{advisory_id}/exploited")
async def post_advisory_exploited(advisory_id: str, request: Request, authorization: Optional[str] = Header(None), idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")):
    caller = authenticate(authorization)
    if caller["role"] != "feed":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Only feed can flag exploited"}})

    validate_id(advisory_id)

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})

    path_str = f"/advisories/{advisory_id}/exploited"
    cached = check_idempotency(caller["token"], idempotency_key, path_str, body)
    if cached: return cached

    day = body.get("day")
    if day is None:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing day"}})

    check_stale_time(day)

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM advisories WHERE advisory_id = ?", (advisory_id,))
    adv = cur.fetchone()
    if not adv:
        conn.close()
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Advisory not found"}})

    if adv["exploited_day"] is not None:
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "already_exploited", "message": "Advisory already exploited"}})

    cur.execute("UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?", (day, advisory_id))
    conn.commit()

    cur.execute("SELECT * FROM advisories WHERE advisory_id = ?", (advisory_id,))
    adv = cur.fetchone()
    conn.close()

    resp = {
        "advisory": {
            "advisory_id": adv["advisory_id"],
            "package": adv["package"],
            "ranges": json.loads(adv["ranges"]),
            "severity": adv["severity"],
            "likelihood": adv["likelihood"],
            "published_day": adv["published_day"],
            "exploited_day": adv["exploited_day"]
        }
    }
    update_max_day_if_needed(day, 200)
    save_idempotency(caller["token"], idempotency_key, path_str, body, 200, resp)
    return resp

@app.get("/advisories/{advisory_id}")
def get_advisory(advisory_id: str, authorization: Optional[str] = Header(None)):
    caller = authenticate(authorization)
    if caller["role"] != "ops":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Only ops can read advisory details"}})
    validate_id(advisory_id)
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM advisories WHERE advisory_id = ?", (advisory_id,))
    adv = cur.fetchone()
    conn.close()
    if not adv:
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Advisory not found"}})
    return {
        "advisory": {
            "advisory_id": adv["advisory_id"],
            "package": adv["package"],
            "ranges": json.loads(adv["ranges"]),
            "severity": adv["severity"],
            "likelihood": adv["likelihood"],
            "published_day": adv["published_day"],
            "exploited_day": adv["exploited_day"]
        }
    }

@app.post("/deployments/{deployment_id}/scans")
async def post_scan(deployment_id: str, request: Request, authorization: Optional[str] = Header(None), idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")):
    caller = authenticate(authorization)
    if caller["role"] != "scanner":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Only scanner can report scans"}})

    validate_id(deployment_id)

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})

    path_str = f"/deployments/{deployment_id}/scans"
    cached = check_idempotency(caller["token"], idempotency_key, path_str, body)
    if cached: return cached

    day = body.get("day")
    packages = body.get("packages")

    if day is None or not isinstance(packages, list):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing scan fields"}})

    check_stale_time(day)

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM deployments WHERE deployment_id = ?", (deployment_id,))
    dep = cur.fetchone()
    if not dep:
        conn.close()
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})

    seen_pkgs = set()
    parsed_pkgs = []
    for p in packages:
        pkg = p.get("package")
        ver = p.get("version")
        if not pkg or not ver:
            conn.close()
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid package/version in scan"}})
        validate_package(pkg)
        validate_version(ver)
        if pkg in seen_pkgs:
            conn.close()
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Duplicate package in scan"}})
        seen_pkgs.add(pkg)

        cur.execute("SELECT * FROM releases WHERE package = ? AND version = ?", (pkg, ver))
        if not cur.fetchone():
            conn.close()
            raise HTTPException(status_code=409, detail={"error": {"code": "unknown_release", "message": f"Release {pkg} {ver} not found"}})
        parsed_pkgs.append((pkg, ver))

    cur.execute("INSERT INTO scans (deployment_id, day, packages) VALUES (?, ?, ?)", (deployment_id, day, json.dumps(packages)))

    cur.execute("DELETE FROM deployment_packages WHERE deployment_id = ?", (deployment_id,))
    for pkg, ver in sorted(parsed_pkgs):
        cur.execute("INSERT INTO deployment_packages (deployment_id, package, version) VALUES (?, ?, ?)", (deployment_id, pkg, ver))
    
    cur.execute("UPDATE deployments SET last_scan_day = ? WHERE deployment_id = ?", (day, deployment_id))
    conn.commit()

    cur.execute("SELECT * FROM deployments WHERE deployment_id = ?", (deployment_id,))
    dep = cur.fetchone()
    cur.execute("SELECT package, version FROM deployment_packages WHERE deployment_id = ? ORDER BY package", (deployment_id,))
    pkgs_rows = cur.fetchall()
    conn.close()

    resp = {
        "deployment": {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": json.loads(dep["windows"]),
            "packages": [{"package": r["package"], "version": r["version"]} for r in pkgs_rows],
            "last_scan_day": dep["last_scan_day"]
        }
    }
    update_max_day_if_needed(day, 200)
    save_idempotency(caller["token"], idempotency_key, path_str, body, 200, resp)
    return resp

@app.get("/deployments/{deployment_id}")
def get_deployment(deployment_id: str, authorization: Optional[str] = Header(None)):
    caller = authenticate(authorization)
    validate_id(deployment_id)
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM deployments WHERE deployment_id = ?", (deployment_id,))
    dep = cur.fetchone()
    if not dep:
        conn.close()
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})

    if caller["role"] == "team":
        if caller["team_id"] != dep["team_id"]:
            conn.close()
            raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})
    elif caller["role"] not in ("ops", "team"):
        conn.close()
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Forbidden"}})

    cur.execute("SELECT package, version FROM deployment_packages WHERE deployment_id = ? ORDER BY package", (deployment_id,))
    pkgs_rows = cur.fetchall()
    conn.close()

    return {
        "deployment": {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": json.loads(dep["windows"]),
            "packages": [{"package": r["package"], "version": r["version"]} for r in pkgs_rows],
            "last_scan_day": dep["last_scan_day"]
        }
    }

@app.post("/deployments/{deployment_id}/changes")
async def post_deployment_changes(deployment_id: str, request: Request, authorization: Optional[str] = Header(None), idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")):
    caller = authenticate(authorization)
    if caller["role"] != "ops":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Only ops can change deployments"}})

    validate_id(deployment_id)

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})

    path_str = f"/deployments/{deployment_id}/changes"
    cached = check_idempotency(caller["token"], idempotency_key, path_str, body)
    if cached: return cached

    day = body.get("day")
    crit = body.get("criticality")
    wins = body.get("windows")

    if day is None or (crit is None and wins is None):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing change fields"}})

    check_stale_time(day)
    if crit is not None and not (1 <= crit <= 5):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid criticality"}})
    if wins is not None and (not isinstance(wins, list) or not wins):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid windows"}})

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM deployments WHERE deployment_id = ?", (deployment_id,))
    dep = cur.fetchone()
    if not dep:
        conn.close()
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})

    new_crit = crit if crit is not None else dep["criticality"]
    new_wins = json.dumps(wins) if wins is not None else dep["windows"]

    cur.execute("UPDATE deployments SET criticality = ?, windows = ? WHERE deployment_id = ?", (new_crit, new_wins, deployment_id))
    conn.commit()

    cur.execute("SELECT * FROM deployments WHERE deployment_id = ?", (deployment_id,))
    dep = cur.fetchone()
    cur.execute("SELECT package, version FROM deployment_packages WHERE deployment_id = ? ORDER BY package", (deployment_id,))
    pkgs_rows = cur.fetchall()
    conn.close()

    resp = {
        "deployment": {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": json.loads(dep["windows"]),
            "packages": [{"package": r["package"], "version": r["version"]} for r in pkgs_rows],
            "last_scan_day": dep["last_scan_day"]
        }
    }
    update_max_day_if_needed(day, 200)
    save_idempotency(caller["token"], idempotency_key, path_str, body, 200, resp)
    return resp

def compute_open_exposures(as_of_day: int, team_filter: Optional[str] = None, deployment_filter: Optional[str] = None) -> List[Dict[str, Any]]:
    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT * FROM advisories WHERE published_day <= ?", (as_of_day,))
    advisories = {a["advisory_id"]: dict(a) for a in cur.fetchall()}
    for aid, a in advisories.items():
        a["ranges"] = json.loads(a["ranges"])

    cur.execute("SELECT * FROM deployments")
    deployments = {d["deployment_id"]: dict(d) for d in cur.fetchall()}
    for did, d in deployments.items():
        d["windows"] = json.loads(d["windows"])

    cur.execute("SELECT deployment_id, package, version FROM deployment_packages")
    dep_pkgs = {}
    for row in cur.fetchall():
        dep_pkgs.setdefault(row["deployment_id"], {})[row["package"]] = row["version"]

    conn.close()

    exposures = []
    for did, dep in deployments.items():
        if deployment_filter and did != deployment_filter:
            continue
        if team_filter and dep["team_id"] != team_filter:
            continue
        
        current_pkgs = dep_pkgs.get(did, {})
        for aid, adv in advisories.items():
            pkg = adv["package"]
            if pkg in current_pkgs:
                ver = current_pkgs[pkg]
                if version_in_range(ver, adv["ranges"]):
                    conn = get_db()
                    cur = conn.cursor()
                    cur.execute("SELECT day, packages FROM scans WHERE deployment_id = ? ORDER BY day ASC", (did,))
                    s_rows = cur.fetchall()
                    conn.close()
                    
                    first_vulnerable_scan_day = None
                    running_before_pub = False
                    for s in s_rows:
                        s_pkgs = {p["package"]: p["version"] for p in json.loads(s["packages"])}
                        if pkg in s_pkgs and version_in_range(s_pkgs[pkg], adv["ranges"]):
                            if s["day"] <= adv["published_day"]:
                                running_before_pub = True
                            if first_vulnerable_scan_day is None:
                                first_vulnerable_scan_day = s["day"]

                    if running_before_pub or first_vulnerable_scan_day is None or first_vulnerable_scan_day <= adv["published_day"]:
                        actual_opened_day = adv["published_day"]
                    else:
                        actual_opened_day = first_vulnerable_scan_day
                    
                    sev = adv["severity"]
                    fix_duration = 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180
                    fix_by = actual_opened_day + fix_duration

                    exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= as_of_day
                    overdue = as_of_day > fix_by

                    exposures.append({
                        "deployment_id": did,
                        "advisory_id": aid,
                        "package": pkg,
                        "version": ver,
                        "opened_day": actual_opened_day,
                        "fix_by": fix_by,
                        "exploited": exploited,
                        "overdue": overdue,
                        "criticality": dep["criticality"],
                        "severity": sev,
                        "exploited_day": adv["exploited_day"]
                    })

    exposures.sort(key=lambda x: (x["deployment_id"], x["advisory_id"]))
    return exposures

@app.get("/exposures")
def get_exposures(
    authorization: Optional[str] = Header(None),
    deployment_id: Optional[str] = None,
    limit: int = 100,
    after: Optional[str] = None
):
    caller = authenticate(authorization)
    max_day = get_max_accepted_day()

    team_filter = None
    if caller["role"] == "team":
        team_filter = caller["team_id"]
    elif caller["role"] not in ("ops", "team"):
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Forbidden"}})

    if deployment_id is not None:
        validate_id(deployment_id)
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT team_id FROM deployments WHERE deployment_id = ?", (deployment_id,))
        dep = cur.fetchone()
        conn.close()
        if not dep:
            raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})
        if caller["role"] == "team" and dep["team_id"] != caller["team_id"]:
            raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})
        team_filter = None

    if not (1 <= limit <= 500):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid limit"}})

    if after is not None:
        if "/" not in after:
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid after format"}})

    all_exp = compute_open_exposures(max_day, team_filter=team_filter, deployment_filter=deployment_id)

    if after is not None:
        parts = after.split("/", 1)
        after_did, after_aid = parts[0], parts[1]
        all_exp = [e for e in all_exp if (e["deployment_id"], e["advisory_id"]) > (after_did, after_aid)]

    has_more = len(all_exp) > limit
    page_exp = all_exp[:limit]

    clean_exp = []
    for e in page_exp:
        clean_exp.append({
            "deployment_id": e["deployment_id"],
            "advisory_id": e["advisory_id"],
            "package": e["package"],
            "version": e["version"],
            "opened_day": e["opened_day"],
            "fix_by": e["fix_by"],
            "exploited": e["exploited"],
            "overdue": e["overdue"]
        })

    return {"exposures": clean_exp, "has_more": has_more}

@app.post("/plans")
async def post_plans(request: Request, authorization: Optional[str] = Header(None), idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")):
    caller = authenticate(authorization)
    if caller["role"] != "ops":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Only ops can create plans"}})

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})

    path_str = "/plans"
    cached = check_idempotency(caller["token"], idempotency_key, path_str, body)
    if cached: return cached

    day = body.get("day")
    slots = body.get("slots")

    if day is None or slots is None:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing plan fields"}})

    check_stale_time(day)
    if not (0 <= slots <= 1000):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid slots"}})

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM plans WHERE day = ?", (day,))
    if cur.fetchone():
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "already_planned", "message": "Plan already exists for day"}})

    open_exp = compute_open_exposures(day)

    cur.execute("SELECT package, version, day FROM releases WHERE day <= ?", (day,))
    releases = cur.fetchall()
    conn.close()

    releases_by_pkg = {}
    for r in releases:
        releases_by_pkg.setdefault(r["package"], []).append(r["version"])
    for pkg in releases_by_pkg:
        releases_by_pkg[pkg].sort(key=parse_version)

    scored_exp = []
    for e in open_exp:
        d = day
        exploited_active = e["exploited_day"] is not None and e["exploited_day"] <= d
        overdue_active = d > e["fix_by"]
        weight = e["criticality"] * e["severity"] * (10 if exploited_active else 1) * (5 if overdue_active else 1)
        scored_exp.append((weight, e))

    scored_exp.sort(key=lambda x: (-x[0], x[1]["deployment_id"], x[1]["advisory_id"]))

    upgrades = []
    added_upgrades = set()

    for weight, e in scored_exp:
        if len(upgrades) >= slots:
            break
        did = e["deployment_id"]
        pkg = e["package"]
        curr_ver = e["version"]

        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT windows FROM deployments WHERE deployment_id = ?", (did,))
        dep_row = cur.fetchone()
        conn.close()
        if not dep_row:
            continue
        windows_list = json.loads(dep_row["windows"])
        if (day % 7) not in windows_list:
            continue

        if (did, pkg) in added_upgrades:
            continue

        cur_adv_conn = get_db()
        cur_adv = cur_adv_conn.cursor()
        cur_adv.execute("SELECT ranges FROM advisories WHERE advisory_id = ?", (e["advisory_id"],))
        adv_row = cur_adv.fetchone()
        cur_adv_conn.close()
        if not adv_row:
            continue
        adv_ranges = json.loads(adv_row["ranges"])

        pkg_releases = releases_by_pkg.get(pkg, [])
        chosen_version = None
        for r_ver in pkg_releases:
            if version_compare(r_ver, curr_ver) > 0:
                if not version_in_range(r_ver, adv_ranges):
                    chosen_version = r_ver
                    break

        if chosen_version is not None:
            upgrades.append({
                "deployment_id": did,
                "package": pkg,
                "version": chosen_version
            })
            added_upgrades.add((did, pkg))

    conn = get_db()
    cur = conn.cursor()
    cur.execute("INSERT INTO plans (day, slots, upgrades) VALUES (?, ?, ?)", (day, slots, json.dumps(upgrades)))
    conn.commit()
    conn.close()

    resp = {
        "plan": {
            "day": day,
            "slots": slots,
            "upgrades": upgrades
        }
    }
    update_max_day_if_needed(day, 201)
    save_idempotency(caller["token"], idempotency_key, path_str, body, 201, resp)
    return JSONResponse(status_code=201, content=resp)

@app.get("/summary")
def get_summary(authorization: Optional[str] = Header(None)):
    caller = authenticate(authorization)
    if caller["role"] != "ops":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Only ops can read summary"}})

    max_day = get_max_accepted_day()
    open_exp = compute_open_exposures(max_day)

    open_exposures_count = len(open_exp)
    overdue_count = sum(1 for e in open_exp if e["overdue"])
    exploited_open_count = sum(1 for e in open_exp if e["exploited"])

    total_risk = 0
    for e in open_exp:
        d = max_day
        exploited_active = e["exploited_day"] is not None and e["exploited_day"] <= d
        overdue_active = d > e["fix_by"]
        weight = e["criticality"] * e["severity"] * (10 if exploited_active else 1) * (5 if overdue_active else 1)
        total_risk += weight

    return {
        "day": max_day,
        "open_exposures": open_exposures_count,
        "overdue": overdue_count,
        "exploited_open": exploited_open_count,
        "risk": total_risk
    }

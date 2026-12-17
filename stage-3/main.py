import os
import json
import sqlite3
import hashlib
import re
from typing import Optional, List, Dict, Any
from pydantic import BaseModel
from fastapi import FastAPI, Header, Request, HTTPException, Response, status
from fastapi.responses import JSONResponse, HTMLResponse

DB_PATH = os.environ.get("DB_PATH", "db.sqlite")


def log_request(path: str, body: dict, day: Optional[int]):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("INSERT INTO request_log (path, body, day) VALUES (?, ?, ?)", (path, json.dumps(body), day))
    conn.commit()
    conn.close()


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
    cursor.execute("CREATE TABLE IF NOT EXISTS deployment_packages (deployment_id TEXT, ecosystem TEXT, package TEXT, version TEXT, PRIMARY KEY(deployment_id, ecosystem, package))")
    cursor.execute("CREATE TABLE IF NOT EXISTS releases (ecosystem TEXT, package TEXT, version TEXT, day INTEGER, requires TEXT, PRIMARY KEY(ecosystem, package, version))")
    cursor.execute("CREATE TABLE IF NOT EXISTS advisories (advisory_id TEXT PRIMARY KEY, ecosystem TEXT, package TEXT, ranges TEXT, severity INTEGER, likelihood INTEGER, published_day INTEGER, exploited_day INTEGER)")
    cursor.execute("CREATE TABLE IF NOT EXISTS scans (deployment_id TEXT, day INTEGER, packages TEXT)")
    cursor.execute("CREATE TABLE IF NOT EXISTS plans (day INTEGER PRIMARY KEY, slots INTEGER, upgrades TEXT)")
    cursor.execute("CREATE TABLE IF NOT EXISTS yanks (ecosystem TEXT, package TEXT, version TEXT, day INTEGER, PRIMARY KEY(ecosystem, package, version))")
    cursor.execute("CREATE TABLE IF NOT EXISTS freezes (freeze_id INTEGER PRIMARY KEY AUTOINCREMENT, deployment_id TEXT, from_day INTEGER, until_day INTEGER, day INTEGER)")
    cursor.execute("CREATE TABLE IF NOT EXISTS idempotency (token TEXT, ikey TEXT, path TEXT, body_hash TEXT, status_code INTEGER, response_body TEXT, PRIMARY KEY(token, ikey))")
    cursor.execute("CREATE TABLE IF NOT EXISTS deployment_history (deployment_id TEXT, day INTEGER, criticality INTEGER, windows TEXT, packages TEXT)")
    
    cursor.execute("CREATE TABLE IF NOT EXISTS advisory_amendments (id INTEGER PRIMARY KEY AUTOINCREMENT, advisory_id TEXT, day INTEGER, ranges TEXT, severity INTEGER)")
    cursor.execute("CREATE TABLE IF NOT EXISTS acceptances (acceptance_id INTEGER PRIMARY KEY AUTOINCREMENT, deployment_id TEXT, advisory_id TEXT, from_day INTEGER, until_day INTEGER, day INTEGER)")
    cursor.execute("CREATE TABLE IF NOT EXISTS request_log (id INTEGER PRIMARY KEY AUTOINCREMENT, path TEXT, body TEXT, day INTEGER)")

    try: cursor.execute("ALTER TABLE advisories ADD COLUMN amended_day INTEGER")
    except: pass
    try: cursor.execute("ALTER TABLE advisories ADD COLUMN withdrawn_day INTEGER")
    except: pass
    
    cursor.execute("SELECT value FROM meta WHERE key = 'max_accepted_day'")
    if not cursor.fetchone():
        cursor.execute("INSERT INTO meta (key, value) VALUES ('max_accepted_day', '0')")
    cursor.execute("SELECT value FROM meta WHERE key = 'min_as_of'")
    if not cursor.fetchone():
        cursor.execute("INSERT INTO meta (key, value) VALUES ('min_as_of', '0')")
    conn.commit()
    conn.close()

init_db()

app = FastAPI()

from fastapi.exceptions import RequestValidationError

@app.exception_handler(HTTPException)
async def custom_http_exception_handler(request: Request, exc: HTTPException):
    if isinstance(exc.detail, dict) and "error" in exc.detail:
        return JSONResponse(status_code=exc.status_code, content=exc.detail)
    return JSONResponse(status_code=exc.status_code, content={"error": {"code": "validation_failed", "message": str(exc.detail)}})

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(status_code=422, content={"error": {"code": "validation_failed", "message": str(exc.errors())}})

ECOSYSTEMS = {"plain", "wren", "heron", "crane"}

def validate_ecosystem(e: Optional[str]) -> str:
    if e is None:
        return "plain"
    if not isinstance(e, str) or e not in ECOSYSTEMS:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": f"Invalid ecosystem: {e}"}})
    return e

PACKAGE_REGEX = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_REGEX = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")

def validate_package(p: str) -> str:
    if not isinstance(p, str) or not PACKAGE_REGEX.match(p):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": f"Invalid package: {p}"}})
    return p

def validate_id(i: str) -> str:
    if not isinstance(i, str) or not ID_REGEX.match(i):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": f"Invalid ID: {i}"}})
    return i

# Plain version
PLAIN_REGEX = re.compile(r"^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$")

def validate_version_plain(v: str) -> str:
    if not isinstance(v, str) or len(v) > 64 or not PLAIN_REGEX.match(v):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": f"Invalid plain version: {v}"}})
    return v

def parse_plain(v: str):
    return tuple(int(x) for x in v.split("."))

def compare_plain(v1: str, v2: str) -> int:
    t1 = parse_plain(v1)
    t2 = parse_plain(v2)
    return (t1 > t2) - (t1 < t2)

# Wren version
WREN_REGEX = re.compile(
    r"^(?P<major>0|[1-9]\d{0,8})\.(?P<minor>0|[1-9]\d{0,8})\.(?P<patch>0|[1-9]\d{0,8})"
    r"(?:-(?P<prerelease>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+(?P<build>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)

def validate_version_wren(v: str) -> str:
    if not isinstance(v, str) or len(v) > 64 or not WREN_REGEX.match(v):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": f"Invalid wren version: {v}"}})
    m = WREN_REGEX.match(v)
    prerelease = m.group("prerelease")
    if prerelease:
        for part in prerelease.split("."):
            if part.isdigit():
                if len(part) > 1 and part.startswith("0"):
                    raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": f"Invalid wren pre-release numeric identifier: {part}"}})
    return v

def parse_wren(v: str):
    m = WREN_REGEX.match(v)
    gd = m.groupdict()
    major = int(gd["major"])
    minor = int(gd["minor"])
    patch = int(gd["patch"])
    prerelease = gd["prerelease"]
    prerelease_parts = []
    if prerelease:
        for part in prerelease.split("."):
            if part.isdigit():
                prerelease_parts.append(int(part))
            else:
                prerelease_parts.append(part)
    return (major, minor, patch), prerelease_parts, bool(prerelease)

def compare_wren(v1: str, v2: str) -> int:
    core1, pre1, has_pre1 = parse_wren(v1)
    core2, pre2, has_pre2 = parse_wren(v2)
    if core1 != core2:
        return (core1 > core2) - (core1 < core2)
    if has_pre1 != has_pre2:
        return -1 if has_pre1 else 1
    if not has_pre1 and not has_pre2:
        return 0
    for p1, p2 in zip(pre1, pre2):
        is_num1 = isinstance(p1, int)
        is_num2 = isinstance(p2, int)
        if is_num1 and is_num2:
            if p1 != p2:
                return (p1 > p2) - (p1 < p2)
        elif not is_num1 and not is_num2:
            if p1 != p2:
                return (p1 > p2) - (p1 < p2)
        else:
            return 1 if is_num1 else -1
    if len(pre1) != len(pre2):
        return (len(pre1) > len(pre2)) - (len(pre1) < len(pre2))
    return 0

# Heron version
HERON_REGEX = re.compile(
    r"^(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+){0,4})(?P<suffix>a\d+|b\d+|rc\d+|\.post\d+|\.dev\d+)?$"
)

def validate_version_heron(v: str) -> str:
    if not isinstance(v, str) or len(v) > 64 or not HERON_REGEX.match(v):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": f"Invalid heron version: {v}"}})
    return v

SUFFIX_PRIORITY = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}

def parse_heron(v: str):
    m = HERON_REGEX.match(v)
    gd = m.groupdict()
    epoch = int(gd["epoch"]) if gd["epoch"] is not None else 0
    release = tuple(int(x) for x in gd["release"].split("."))
    suffix_str = gd["suffix"]
    suffix_type = None
    suffix_num = 0
    if suffix_str:
        for st in [".post", ".dev", "rc", "a", "b"]:
            if suffix_str.startswith(st):
                suffix_type = st
                suffix_num = int(suffix_str[len(st):])
                break
    return epoch, release, suffix_type, suffix_num

def compare_heron(v1: str, v2: str) -> int:
    e1, r1, st1, sn1 = parse_heron(v1)
    e2, r2, st2, sn2 = parse_heron(v2)
    if e1 != e2:
        return (e1 > e2) - (e1 < e2)
    r1_p = r1 + (0,) * (5 - len(r1))
    r2_p = r2 + (0,) * (5 - len(r2))
    if r1_p != r2_p:
        return (r1_p > r2_p) - (r1_p < r2_p)
    p1 = SUFFIX_PRIORITY[st1]
    p2 = SUFFIX_PRIORITY[st2]
    if p1 != p2:
        return (p1 > p2) - (p1 < p2)
    if sn1 != sn2:
        return (sn1 > sn2) - (sn1 < sn2)
    return 0

# Crane version
CRANE_REGEX = re.compile(
    r"^(?:(?P<epoch>\d+):)?(?P<upstream>[0-9A-Za-z.+\~]+?)(?:-(?P<revision>[0-9A-Za-z.+\~]+))?$"
)

def validate_version_crane(v: str) -> str:
    if not isinstance(v, str) or len(v) > 64 or not CRANE_REGEX.match(v):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": f"Invalid crane version: {v}"}})
    m = CRANE_REGEX.match(v)
    up = m.group("upstream")
    if not up or not up[0].isdigit():
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": f"Crane upstream must start with digit: {v}"}})
    for run in re.findall(r'\d+', v):
        if len(run) > 9:
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": f"Crane digit run exceeds 9 digits: {v}"}})
    return v

def split_crane_runs(s: str):
    parts = re.split(r'(\d+)', s)
    runs = []
    for i in range(0, len(parts), 2):
        non_dig = parts[i]
        dig = int(parts[i+1]) if i+1 < len(parts) and parts[i+1] != '' else None
        runs.append((non_dig, dig))
    return runs

def char_order(c: Optional[str]) -> int:
    if c == '~':
        return 0
    if c is None:
        return 1
    if c.isalpha():
        return 2 + ord(c.lower()) - ord('a')
    if c == '.':
        return 100
    if c == '+':
        return 101
    return 200

def compare_crane_non_dig(s1: str, s2: str) -> int:
    i = 0
    while i < len(s1) and i < len(s2):
        c1, c2 = s1[i], s2[i]
        o1, o2 = char_order(c1), char_order(c2)
        if o1 != o2:
            return (o1 > o2) - (o1 < o2)
        if c1 != c2:
            return (c1 > c2) - (c1 < c2)
        i += 1
    if len(s1) != len(s2):
        c1 = s1[i] if i < len(s1) else None
        c2 = s2[i] if i < len(s2) else None
        o1 = char_order(c1)
        o2 = char_order(c2)
        if o1 != o2:
            return (o1 > o2) - (o1 < o2)
    return 0

def compare_crane_runs(runs1, runs2):
    i = 0
    while i < len(runs1) or i < len(runs2):
        nd1, d1 = runs1[i] if i < len(runs1) else ("", 0)
        nd2, d2 = runs2[i] if i < len(runs2) else ("", 0)
        comp_nd = compare_crane_non_dig(nd1, nd2)
        if comp_nd != 0:
            return comp_nd
        v1 = d1 if d1 is not None else 0
        v2 = d2 if d2 is not None else 0
        if v1 != v2:
            return (v1 > v2) - (v1 < v2)
        i += 1
    return 0

def parse_crane(v: str):
    m = CRANE_REGEX.match(v)
    gd = m.groupdict()
    epoch = int(gd["epoch"]) if gd["epoch"] is not None else 0
    upstream = gd["upstream"]
    revision = gd["revision"] if gd["revision"] is not None else "0"
    return epoch, split_crane_runs(upstream), split_crane_runs(revision)

def compare_crane(v1: str, v2: str) -> int:
    e1, up1, rev1 = parse_crane(v1)
    e2, up2, rev2 = parse_crane(v2)
    if e1 != e2:
        return (e1 > e2) - (e1 < e2)
    comp_up = compare_crane_runs(up1, up2)
    if comp_up != 0:
        return comp_up
    return compare_crane_runs(rev1, rev2)

def validate_version(ecosystem: str, v: str) -> str:
    if ecosystem == "plain":
        return validate_version_plain(v)
    elif ecosystem == "wren":
        return validate_version_wren(v)
    elif ecosystem == "heron":
        return validate_version_heron(v)
    elif ecosystem == "crane":
        return validate_version_crane(v)
    else:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": f"Unknown ecosystem {ecosystem}"}})

def version_compare(ecosystem: str, v1: str, v2: str) -> int:
    if ecosystem == "plain":
        return compare_plain(v1, v2)
    elif ecosystem == "wren":
        return compare_wren(v1, v2)
    elif ecosystem == "heron":
        return compare_heron(v1, v2)
    elif ecosystem == "crane":
        return compare_crane(v1, v2)
    else:
        raise ValueError(f"Unknown ecosystem {ecosystem}")

def version_equal(ecosystem: str, v1: str, v2: str) -> bool:
    return version_compare(ecosystem, v1, v2) == 0

def version_in_range(ecosystem: str, v: str, ranges: List[Dict[str, Any]]) -> bool:
    for r in ranges:
        intro = r.get("introduced")
        fixed = r.get("fixed")
        match = True
        try:
            if intro is not None:
                if version_compare(ecosystem, v, intro) < 0:
                    match = False
            if fixed is not None:
                if version_compare(ecosystem, v, fixed) >= 0:
                    match = False
        except ValueError as e:
            print(f"DEBUG: version_compare failed: {e}")
            raise e
        if match:
            return True
    return False

def get_max_accepted_day() -> int:
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT value FROM meta WHERE key = 'max_accepted_day'")
    row = cur.fetchone()
    max_d = int(row["value"]) if row else 0
    
    for tbl, col in [("scans", "day"), ("releases", "day"), ("advisories", "published_day"), ("plans", "day"), ("yanks", "day"), ("freezes", "day")]:
        try:
            cur.execute(f"SELECT MAX({col}) as m FROM {tbl}")
            r = cur.fetchone()
            if r and r[0] is not None:
                max_d = max(max_d, int(r[0]))
        except Exception:
            pass
    conn.close()
    return max_d

def set_max_accepted_day(day: int):
    print(f"DEBUG: set_max_accepted_day({day})")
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
            raise HTTPException(status_code=409, detail={"error": {"code": "stale_time", "message": f"Day {req_day} is stale"}})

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
            raise HTTPException(status_code=409, detail={"error": {"code": "idempotency_key_reuse", "message": "Idempotency key reused"}})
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

@app.get("/dashboard", response_class=HTMLResponse)
def get_dashboard():
    html = """<!DOCTYPE html>
<html>
<head>
    <title>Exposure Operations Dashboard</title>
    <style>
        body { font-family: sans-serif; margin: 20px; }
        .error { color: red; font-weight: bold; }
        table { border-collapse: collapse; width: 100%; margin-top: 20px; }
        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
        th { background-color: #f2f2f2; }
    </style>
</head>
<body>
    <h1>Exposure Operations Dashboard</h1>
    <div>
        <label for="dashboard-token">Ops Token:</label>
        <input type="password" id="dashboard-token" data-testid="dashboard-token" value="ops" />
        <button id="dashboard-open" data-testid="dashboard-open" onclick="loadFleet()">Open Fleet</button>
        <button id="dashboard-refresh" data-testid="dashboard-refresh" onclick="loadFleet()">Refresh</button>
    </div>
    <div id="dashboard-error" data-testid="dashboard-error" class="error" style="display:none;"></div>
    
    <div id="dashboard-content" style="display:none;">
        <h2>Summary</h2>
        <ul>
            <li>Day: <span id="summary-day" data-testid="summary-day"></span></li>
            <li>Open Exposures: <span id="summary-open-exposures" data-testid="summary-open-exposures"></span></li>
            <li>Overdue: <span id="summary-overdue" data-testid="summary-overdue"></span></li>
            <li>Exploited Open: <span id="summary-exploited-open" data-testid="summary-exploited-open"></span></li>
            <li>Risk: <span id="summary-risk" data-testid="summary-risk"></span></li>
        </ul>

        <h2>Exposures</h2>
        <div>
            <label for="exposures-ecosystem">Ecosystem:</label>
            <select id="exposures-ecosystem" data-testid="exposures-ecosystem" onchange="loadExposures()">
                <option value="">All Ecosystems</option>
                <option value="plain">plain</option>
                <option value="wren">wren</option>
                <option value="heron">heron</option>
                <option value="crane">crane</option>
            </select>
        </div>
        <table>
            <thead>
                <tr>
                    <th>Deployment / Advisory</th>
                    <th>Package</th>
                    <th>Version</th>
                    <th>Due</th>
                    <th>State</th>
                </tr>
            </thead>
            <tbody id="exposures" data-testid="exposures">
            </tbody>
        </table>
    </div>

    <script>
        async function loadFleet() {
            let token = document.getElementById('dashboard-token').value.trim();
            if (!token) token = "ops";
            const errEl = document.getElementById('dashboard-error');
            const contentEl = document.getElementById('dashboard-content');
            errEl.style.display = 'none';
            errEl.textContent = '';

            try {
                const resSummary = await fetch('/summary', {
                    headers: { 'Authorization': 'Bearer ' + token }
                });
                if (!resSummary.ok) {
                    throw new Error('Invalid token or unauthorized');
                }
                const dataSummary = await resSummary.json();
                const s = dataSummary;
                document.getElementById('summary-day').textContent = s.day;
                document.getElementById('summary-open-exposures').textContent = s.open_exposures;
                document.getElementById('summary-overdue').textContent = s.overdue;
                document.getElementById('summary-exploited-open').textContent = s.exploited_open;
                document.getElementById('summary-risk').textContent = s.risk;

                contentEl.style.display = 'block';
                await loadExposures();
            } catch (err) {
                contentEl.style.display = 'none';
                errEl.textContent = err.message || 'Error loading dashboard';
                errEl.style.display = 'block';
            }
        }

        async function loadExposures() {
            const token = document.getElementById('dashboard-token').value;
            const eco = document.getElementById('exposures-ecosystem').value;
            let url = '/exposures';
            if (eco) {
                url += '?ecosystem=' + encodeURIComponent(eco);
            }
            try {
                const res = await fetch(url, {
                    headers: { 'Authorization': 'Bearer ' + token }
                });
                if (!res.ok) return;
                const data = await res.json();
                const tbody = document.getElementById('exposures');
                tbody.innerHTML = '';
                for (const exp of data.exposures) {
                    const tr = document.createElement('tr');
                    const rowId = 'exposure-' + exp.deployment_id + '/' + exp.advisory_id;
                    tr.setAttribute('data-testid', rowId);
                    tr.id = rowId;

                    let state = 'open';
                    if (exp.exploited) state = 'exploited';
                    else if (exp.overdue) state = 'overdue';

                    tr.innerHTML = `
                        <td>${exp.deployment_id} / ${exp.advisory_id}</td>
                        <td data-testid="${rowId}-package">${exp.ecosystem ? exp.ecosystem + ' ' + exp.package : exp.package}</td>
                        <td data-testid="${rowId}-version">${exp.version}</td>
                        <td data-testid="${rowId}-due">${exp.fix_by}</td>
                        <td data-testid="${rowId}-state">${state}</td>
                    `;
                    tbody.appendChild(tr);
                }
            } catch (e) {
                console.error(e);
            }
        }
        window.onload = loadFleet;
    </script>
</body>
</html>
"""
    return HTMLResponse(content=html)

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
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing reset fields"}})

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
    cur.execute("DELETE FROM yanks")
    cur.execute("DELETE FROM freezes")
    cur.execute("DELETE FROM advisory_amendments")
    cur.execute("DELETE FROM acceptances")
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
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid team"}})
        cur.execute("INSERT INTO teams (team_id) VALUES (?)", (tid,))
        cur.execute("INSERT INTO tokens (token, role, team_id) VALUES (?, 'team', ?)", (ttoken, tid))

    for d in deployments:
        did = d.get("deployment_id")
        tid = d.get("team_id")
        crit = d.get("criticality")
        windows = d.get("windows")
        if not did or not tid or not isinstance(crit, int) or not (1 <= crit <= 5) or not isinstance(windows, list):
            conn.rollback()
            conn.close()
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid deployment"}})
        cur.execute("INSERT INTO deployments (deployment_id, team_id, criticality, windows, last_scan_day) VALUES (?, ?, ?, ?, NULL)",
                    (did, tid, crit, json.dumps(windows)))

    conn.commit()
    conn.close()
    return Response(status_code=204)

@app.get("/_test/export")
def test_export():
    conn = get_db()
    cur = conn.cursor()
    
    data = {
        "tokens": [dict(r) for r in cur.execute("SELECT * FROM tokens").fetchall()],
        "teams": [dict(r) for r in cur.execute("SELECT * FROM teams").fetchall()],
        "deployments": [dict(r) for r in cur.execute("SELECT * FROM deployments").fetchall()],
        "deployment_packages": [dict(r) for r in cur.execute("SELECT * FROM deployment_packages").fetchall()],
        "releases": [dict(r) for r in cur.execute("SELECT * FROM releases").fetchall()],
        "advisories": [dict(r) for r in cur.execute("SELECT * FROM advisories").fetchall()],
        "scans": [dict(r) for r in cur.execute("SELECT * FROM scans").fetchall()],
        "plans": [dict(r) for r in cur.execute("SELECT * FROM plans").fetchall()],
        "yanks": [dict(r) for r in cur.execute("SELECT * FROM yanks").fetchall()],
        "freezes": [dict(r) for r in cur.execute("SELECT * FROM freezes").fetchall()],
        "idempotency": [dict(r) for r in cur.execute("SELECT * FROM idempotency").fetchall()],
        "deployment_history": [dict(r) for r in cur.execute("SELECT * FROM deployment_history").fetchall()],
        "meta": [dict(r) for r in cur.execute("SELECT * FROM meta").fetchall()]
    }
    conn.close()
    return data

@app.post("/_test/import")
async def test_import(request: Request):
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})
    
    if not isinstance(body, dict) or "tokens" not in body or "deployments" not in body:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid import format"}})

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM tokens")
        cur.execute("DELETE FROM teams")
        cur.execute("DELETE FROM deployments")
        cur.execute("DELETE FROM deployment_packages")
        cur.execute("DELETE FROM releases")
        cur.execute("DELETE FROM advisories")
        cur.execute("DELETE FROM scans")
        cur.execute("DELETE FROM plans")
        cur.execute("DELETE FROM yanks")
        cur.execute("DELETE FROM freezes")
        cur.execute("DELETE FROM idempotency")
        cur.execute("DELETE FROM deployment_history")
        cur.execute("DELETE FROM meta")

        for t in body.get("tokens", []):
            cur.execute("INSERT INTO tokens (token, role, team_id) VALUES (?, ?, ?)", (t["token"], t["role"], t["team_id"]))
        for tm in body.get("teams", []):
            cur.execute("INSERT INTO teams (team_id) VALUES (?)", (tm["team_id"],))
        for d in body.get("deployments", []):
            cur.execute("INSERT INTO deployments (deployment_id, team_id, criticality, windows, last_scan_day) VALUES (?, ?, ?, ?, ?)",
                        (d["deployment_id"], d["team_id"], d["criticality"], d["windows"], d["last_scan_day"]))
        for dp in body.get("deployment_packages", []):
            eco = dp.get("ecosystem", "plain")
            cur.execute("INSERT INTO deployment_packages (deployment_id, ecosystem, package, version) VALUES (?, ?, ?, ?)",
                        (dp["deployment_id"], eco, dp["package"], dp["version"]))
        for r in body.get("releases", []):
            eco = r.get("ecosystem", "plain")
            cur.execute("INSERT INTO releases (ecosystem, package, version, day) VALUES (?, ?, ?, ?)",
                        (eco, r["package"], r["version"], r["day"]))
        for adv in body.get("advisories", []):
            eco = adv.get("ecosystem", "plain")
            cur.execute("INSERT INTO advisories (advisory_id, ecosystem, package, ranges, severity, likelihood, published_day, exploited_day) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (adv["advisory_id"], eco, adv["package"], adv["ranges"], adv["severity"], adv["likelihood"], adv["published_day"], adv["exploited_day"]))
            cur.execute("INSERT INTO advisory_amendments (advisory_id, day, ranges, severity) VALUES (?, ?, ?, ?)",
                        (adv["advisory_id"], adv["published_day"], adv["ranges"], adv["severity"]))
        for sc in body.get("scans", []):
            cur.execute("INSERT INTO scans (deployment_id, day, packages) VALUES (?, ?, ?)", (sc["deployment_id"], sc["day"], sc["packages"]))
        for p in body.get("plans", []):
            cur.execute("INSERT INTO plans (day, slots, upgrades) VALUES (?, ?, ?)", (p["day"], p["slots"], p["upgrades"]))
        for y in body.get("yanks", []):
            eco = y.get("ecosystem", "plain")
            cur.execute("INSERT INTO yanks (ecosystem, package, version, day) VALUES (?, ?, ?, ?)",
                        (eco, y["package"], y["version"], y["day"]))
        for f in body.get("freezes", []):
            cur.execute("INSERT INTO freezes (freeze_id, deployment_id, from_day, until_day, day) VALUES (?, ?, ?, ?, ?)",
                        (f.get("freeze_id"), f["deployment_id"], f["from_day"], f["until_day"], f["day"]))
        for idm in body.get("idempotency", []):
            cur.execute("INSERT INTO idempotency (token, ikey, path, body_hash, status_code, response_body) VALUES (?, ?, ?, ?, ?, ?)",
                        (idm["token"], idm["ikey"], idm["path"], idm["body_hash"], idm["status_code"], idm["response_body"]))
        for dh in body.get("deployment_history", []):
            cur.execute("INSERT INTO deployment_history (deployment_id, day, criticality, windows, packages) VALUES (?, ?, ?, ?, ?)",
                        (dh["deployment_id"], dh["day"], dh["criticality"], dh["windows"], dh["packages"]))
        for m in body.get("meta", []):
            cur.execute("INSERT INTO meta (key, value) VALUES (?, ?)", (m["key"], m["value"]))

        conn.commit()
    except Exception as e:
        conn.rollback()
        conn.close()
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": f"Import failed: {str(e)}"}})
    conn.close()
    return Response(status_code=204)

@app.post("/tokens", status_code=201)
async def post_tokens(request: Request, authorization: Optional[str] = Header(None), idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")):
    caller = authenticate(authorization)
    if caller["role"] != "ops":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Only ops can create tokens"}})
    
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})

    day = body.get("day")
    team_id = body.get("team_id")
    token_val = body.get("token")

    if not isinstance(day, int) or day < 0 or not isinstance(token_val, str) or not token_val:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid request fields"}})

    # Check allowed fields: team_id, token, day, plus exactly one of role, feed, scanner
    role_fields = [f for f in ["role", "feed", "scanner"] if f in body]
    if len(role_fields) != 1:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Must specify exactly one role/feed/scanner"}})

    role_val = body.get("role")
    is_feed = body.get("feed")
    is_scanner = body.get("scanner")

    target_role = None
    target_team = None

    if role_val is not None:
        if role_val == "ops":
            target_role = "ops"
            if team_id is not None:
                raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Ops token cannot have team_id"}})
        elif role_val == "team":
            target_role = "team"
            if not team_id:
                raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Team token requires team_id"}})
            target_team = team_id
        elif role_val == "feed":
            target_role = "feed"
            if team_id is not None:
                raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Feed token cannot have team_id"}})
        elif role_val == "scanner":
            target_role = "scanner"
            if team_id is not None:
                raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Scanner token cannot have team_id"}})
        else:
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid role"}})
    elif is_feed is not None:
        target_role = "feed"
        if team_id is not None:
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Feed token cannot have team_id"}})
    elif is_scanner is not None:
        target_role = "scanner"
        if team_id is not None:
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Scanner token cannot have team_id"}})

    check_stale_time(day)
    cached = check_idempotency(caller["token"], idempotency_key, "/tokens", body)
    if cached:
        return cached

    conn = get_db()
    cur = conn.cursor()

    if target_team:
        cur.execute("SELECT * FROM teams WHERE team_id = ?", (target_team,))
        if not cur.fetchone():
            conn.close()
            raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Team not found"}})

    # Check if token is held or has been held
    cur.execute("SELECT * FROM tokens WHERE token = ?", (token_val,))
    if cur.fetchone():
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "token_taken", "message": "Token already taken"}})

    # Replace role token
    if target_role == "feed":
        cur.execute("DELETE FROM tokens WHERE role = 'feed'")
    elif target_role == "scanner":
        cur.execute("DELETE FROM tokens WHERE role = 'scanner'")
    elif target_role == "team" and target_team:
        cur.execute("DELETE FROM tokens WHERE role = 'team' AND team_id = ?", (target_team,))
    elif target_role == "ops":
        cur.execute("DELETE FROM tokens WHERE role = 'ops'")

    cur.execute("INSERT INTO tokens (token, role, team_id) VALUES (?, ?, ?)", (token_val, target_role, target_team))
    conn.commit()
    conn.close()

    update_max_day_if_needed(day, 200)
    resp_content = {"token": {"team_id": target_team, "day": day}} if target_team else {"token": {"day": day}}
    save_idempotency(caller["token"], idempotency_key, "/tokens", body, 200, resp_content)
    return resp_content

@app.post("/releases", status_code=201)
async def post_releases(request: Request, authorization: Optional[str] = Header(None), idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")):
    caller = authenticate(authorization)
    if caller["role"] != "feed":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Only feed can release"}})

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})

    eco = validate_ecosystem(body.get("ecosystem"))
    pkg = body.get("package")
    ver = body.get("version")
    day = body.get("day")
    requires = body.get("requires", [])

    if not pkg or not ver or not isinstance(day, int) or day < 0:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing required fields"}})
    validate_package(pkg)
    validate_version(eco, ver)

    if not isinstance(requires, list) or len(requires) > 10:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid requires"}})
    
    seen_req_pkgs = set()
    validated_requires = []
    for req in requires:
        if not isinstance(req, dict):
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid requirement"}})
        req_pkg = req.get("package")
        req_range = req.get("range")
        if not req_pkg or not req_range or not isinstance(req_range, dict):
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid requirement fields"}})
        validate_package(req_pkg)
        if req_pkg == pkg:
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Release cannot require own package"}})
        if req_pkg in seen_req_pkgs:
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Duplicate requirement for package"}})
        seen_req_pkgs.add(req_pkg)
        
        intro = req_range.get("introduced")
        fixed = req_range.get("fixed")
        if intro is not None:
            validate_version(eco, intro)
        if fixed is not None:
            validate_version(eco, fixed)
        if intro is not None and fixed is not None:
            if version_compare(eco, intro, fixed) >= 0:
                raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Introduced >= fixed in range"}})
        validated_requires.append({"package": req_pkg, "range": {"introduced": intro, "fixed": fixed}})

    check_stale_time(day)
    cached = check_idempotency(caller["token"], idempotency_key, "/releases", body)
    if cached:
        return cached

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT version FROM releases WHERE ecosystem = ? AND package = ?", (eco, pkg))
    for row in cur.fetchall():
        if version_equal(eco, row["version"], ver):
            conn.close()
            raise HTTPException(status_code=409, detail={"error": {"code": "already_released", "message": "Version already released"}})

    reqs_json = json.dumps(validated_requires)
    cur.execute("INSERT INTO releases (ecosystem, package, version, day, requires) VALUES (?, ?, ?, ?, ?)", (eco, pkg, ver, day, reqs_json))
    conn.commit()
    conn.close()

    update_max_day_if_needed(day, 201)
    resp = {"release": {"ecosystem": eco, "package": pkg, "version": ver, "day": day, "requires": validated_requires}}
    save_idempotency(caller["token"], idempotency_key, "/releases", body, 201, resp)
    return JSONResponse(status_code=201, content=resp)

@app.post("/yanks")
async def post_yanks(request: Request, authorization: Optional[str] = Header(None), idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")):
    caller = authenticate(authorization)
    if caller["role"] != "feed":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Only feed can yank"}})

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})

    eco = validate_ecosystem(body.get("ecosystem"))
    pkg = body.get("package")
    ver = body.get("version")
    day = body.get("day")

    if not pkg or not ver or not isinstance(day, int) or day < 0:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing required fields"}})
    validate_package(pkg)
    validate_version(eco, ver)

    check_stale_time(day)
    cached = check_idempotency(caller["token"], idempotency_key, "/yanks", body)
    if cached:
        return cached

    conn = get_db()
    cur = conn.cursor()
    # Check if released (using version_equal)
    cur.execute("SELECT version FROM releases WHERE ecosystem = ? AND package = ?", (eco, pkg))
    released = False
    for row in cur.fetchall():
        if version_equal(eco, row["version"], ver):
            released = True
            break
    if not released:
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "unknown_release", "message": "Release unknown"}})

    cur.execute("SELECT version FROM yanks WHERE ecosystem = ? AND package = ?", (eco, pkg))
    for row in cur.fetchall():
        if version_equal(eco, row["version"], ver):
            conn.close()
            raise HTTPException(status_code=409, detail={"error": {"code": "already_yanked", "message": "Release already yanked"}})

    cur.execute("INSERT INTO yanks (ecosystem, package, version, day) VALUES (?, ?, ?, ?)", (eco, pkg, ver, day))
    conn.commit()
    conn.close()

    update_max_day_if_needed(day, 200)
    resp = {"yank": {"ecosystem": eco, "package": pkg, "version": ver, "day": day}}
    save_idempotency(caller["token"], idempotency_key, "/yanks", body, 200, resp)
    return resp

@app.post("/freezes", status_code=201)
async def post_freezes(request: Request, authorization: Optional[str] = Header(None), idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")):
    caller = authenticate(authorization)
    if caller["role"] not in ("team", "ops"):
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Forbidden"}})

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})

    did = body.get("deployment_id")
    # Compliance tests use 'from' and 'until', we need to map these to from_day/until_day
    from_d = body.get("from_day") if body.get("from_day") is not None else body.get("from")
    until_d = body.get("until_day") if body.get("until_day") is not None else body.get("until")
    day = body.get("day")

    if did is None or from_d is None or until_d is None or day is None:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": f"Missing or invalid fields: did={did}, from_d={from_d}, until_d={until_d}, day={day}"}})

    validate_id(did)
    check_stale_time(day)
    cached = check_idempotency(caller["token"], idempotency_key, "/freezes", body)
    if cached:
        return cached

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM deployments WHERE deployment_id = ?", (did,))
    dep = cur.fetchone()
    if not dep:
        conn.close()
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})
    
    if caller["role"] == "team" and dep["team_id"] != caller["team_id"]:
        conn.close()
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})

    cur.execute("INSERT INTO freezes (deployment_id, from_day, until_day, day) VALUES (?, ?, ?, ?)", (did, from_d, until_d, day))
    conn.commit()
    conn.close()

    update_max_day_if_needed(day, 201)
    resp = {"freeze": {"deployment_id": did, "from_day": from_d, "until_day": until_d, "day": day}}
    save_idempotency(caller["token"], idempotency_key, "/freezes", body, 201, resp)
    return JSONResponse(status_code=201, content=resp)

@app.post("/advisories", status_code=201)
async def post_advisories(request: Request, authorization: Optional[str] = Header(None), idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")):
    caller = authenticate(authorization)
    if caller["role"] != "feed":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Only feed can post advisories"}})

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})

    aid = body.get("advisory_id")
    eco = validate_ecosystem(body.get("ecosystem"))
    pkg = body.get("package")
    ranges = body.get("ranges")
    severity = body.get("severity")
    likelihood = body.get("likelihood")
    day = body.get("day")

    if not aid or not pkg or not isinstance(ranges, list) or not (1 <= len(ranges) <= 10):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid advisory fields"}})
    if not isinstance(severity, int) or not (0 <= severity <= 100) or not isinstance(likelihood, int) or not (0 <= likelihood <= 1000) or not isinstance(day, int) or day < 0:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid severity/likelihood/day"}})

    validate_id(aid)
    validate_package(pkg)
    for r in ranges:
        if not isinstance(r, dict):
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid range"}})
        intro = r.get("introduced")
        fixed = r.get("fixed")
        if intro is not None:
            validate_version(eco, intro)
        if fixed is not None:
            validate_version(eco, fixed)
        if intro is not None and fixed is not None:
            if version_compare(eco, intro, fixed) >= 0:
                raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Introduced >= fixed"}})

    check_stale_time(day)
    cached = check_idempotency(caller["token"], idempotency_key, "/advisories", body)
    if cached:
        return cached

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM advisories WHERE advisory_id = ?", (aid,))
    if cur.fetchone():
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "already_exists", "message": "Advisory already exists"}})

    cur.execute("INSERT INTO advisories (advisory_id, ecosystem, package, ranges, severity, likelihood, published_day, exploited_day) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
                (aid, eco, pkg, json.dumps(ranges), severity, likelihood, day))
    cur.execute("INSERT INTO advisory_amendments (advisory_id, day, ranges, severity) VALUES (?, ?, ?, ?)",
                (aid, day, json.dumps(ranges), severity))
    conn.commit()
    conn.close()

    update_max_day_if_needed(day, 201)
    resp = {"advisory": {"advisory_id": aid, "ecosystem": eco, "package": pkg, "ranges": ranges, "severity": severity, "likelihood": likelihood, "published_day": day, "exploited_day": None}}
    save_idempotency(caller["token"], idempotency_key, "/advisories", body, 201, resp)
    return JSONResponse(status_code=201, content=resp)

@app.post("/advisories/{advisory_id}/exploited")
async def post_advisory_exploited(advisory_id: str, request: Request, authorization: Optional[str] = Header(None), idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")):
    caller = authenticate(authorization)
    if caller["role"] != "feed":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Forbidden"}})

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})

    day = body.get("day")
    if not isinstance(day, int) or day < 0:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid day"}})

    validate_id(advisory_id)
    check_stale_time(day)
    cached = check_idempotency(caller["token"], idempotency_key, f"/advisories/{advisory_id}/exploited", body)
    if cached:
        return cached

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM advisories WHERE advisory_id = ?", (advisory_id,))
    adv = cur.fetchone()
    if not adv:
        conn.close()
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Advisory not found"}})

    if adv["exploited_day"] is not None:
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "already_exploited", "message": "Already exploited"}})
    
    if adv["withdrawn_day"] is not None:
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "withdrawn", "message": "Advisory is withdrawn"}})
    
    since = body.get("since")
    if since is not None:
        if not (0 <= since <= day):
            conn.close()
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "since out of range"}})
        if since < adv["published_day"]:
            conn.close()
            raise HTTPException(status_code=409, detail={"error": {"code": "before_publication", "message": "Exploit since before publication"}})
        exploited_day = since
    else:
        exploited_day = day

    cur.execute("UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?", (exploited_day, advisory_id))
    conn.commit()
    
    cur.execute("SELECT * FROM advisories WHERE advisory_id = ?", (advisory_id,))
    updated = cur.fetchone()
    conn.close()

    update_max_day_if_needed(day, 200)
    ranges = json.loads(updated["ranges"])
    resp = {"advisory": {"advisory_id": updated["advisory_id"], "ecosystem": updated["ecosystem"], "package": updated["package"], "ranges": ranges, "severity": updated["severity"], "likelihood": updated["likelihood"], "published_day": updated["published_day"], "exploited_day": updated["exploited_day"]}}
    save_idempotency(caller["token"], idempotency_key, f"/advisories/{advisory_id}/exploited", body, 200, resp)
    return resp

@app.get("/advisories/{advisory_id}")
def get_advisory(advisory_id: str, authorization: Optional[str] = Header(None)):
    caller = authenticate(authorization)
    if caller["role"] != "ops":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Forbidden"}})

    validate_id(advisory_id)
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM advisories WHERE advisory_id = ?", (advisory_id,))
    adv = cur.fetchone()
    conn.close()
    if not adv:
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Advisory not found"}})

    ranges = json.loads(adv["ranges"])
    return {"advisory": {"advisory_id": adv["advisory_id"], "ecosystem": adv["ecosystem"], "package": adv["package"], "ranges": ranges, "severity": adv["severity"], "likelihood": adv["likelihood"], "published_day": adv["published_day"], "exploited_day": adv["exploited_day"]}}

@app.post("/deployments/{deployment_id}/scans")
async def post_scan(deployment_id: str, request: Request, authorization: Optional[str] = Header(None), idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")):
    caller = authenticate(authorization)
    if caller["role"] != "scanner":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Forbidden"}})

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})

    day = body.get("day")
    packages = body.get("packages")

    if not isinstance(day, int) or day < 0 or not isinstance(packages, list):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid scan fields"}})

    validate_id(deployment_id)
    seen = set()
    parsed_pkgs = []
    for p in packages:
        if not isinstance(p, dict):
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid package entry"}})
        eco = validate_ecosystem(p.get("ecosystem"))
        pkg = p.get("package")
        ver = p.get("version")
        if not pkg or not ver:
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing package or version"}})
        validate_package(pkg)
        validate_version(eco, ver)

        key = (eco, pkg)
        if key in seen:
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Duplicate package"}})
        seen.add(key)
        parsed_pkgs.append({"ecosystem": eco, "package": pkg, "version": ver})

    # Sort packages by ecosystem name, then package name
    parsed_pkgs.sort(key=lambda x: (x["ecosystem"], x["package"]))

    max_day = get_max_accepted_day()
    if day < max_day - 14:
        raise HTTPException(status_code=409, detail={"error": {"code": "stale_time", "message": "Day is too stale for scan"}})
    cached = check_idempotency(caller["token"], idempotency_key, f"/deployments/{deployment_id}/scans", body)
    if cached:
        return cached

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM deployments WHERE deployment_id = ?", (deployment_id,))
    dep = cur.fetchone()
    if not dep:
        conn.close()
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})

    # Check releases
    for p in parsed_pkgs:
        cur.execute("SELECT version FROM releases WHERE ecosystem = ? AND package = ?", (p["ecosystem"], p["package"]))
        released = False
        for row in cur.fetchall():
            if version_equal(p["ecosystem"], row["version"], p["version"]):
                released = True
                break
        if not released:
            conn.close()
            raise HTTPException(status_code=409, detail={"error": {"code": "unknown_release", "message": "Unknown release"}})

    # Update deployment packages
    cur.execute("DELETE FROM deployment_packages WHERE deployment_id = ?", (deployment_id,))
    for p in parsed_pkgs:
        cur.execute("INSERT INTO deployment_packages (deployment_id, ecosystem, package, version) VALUES (?, ?, ?, ?)",
                    (deployment_id, p["ecosystem"], p["package"], p["version"]))

    cur.execute("UPDATE deployments SET last_scan_day = ? WHERE deployment_id = ?", (day, deployment_id))
    cur.execute("INSERT INTO scans (deployment_id, day, packages) VALUES (?, ?, ?)", (deployment_id, day, json.dumps(parsed_pkgs)))
    cur.execute("INSERT INTO deployment_history (deployment_id, day, criticality, windows, packages) VALUES (?, ?, ?, ?, ?)",
                (deployment_id, day, dep["criticality"], dep["windows"], json.dumps(parsed_pkgs)))
    conn.commit()
    conn.close()

    update_max_day_if_needed(day, 200)
    resp = {
        "deployment": {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": json.loads(dep["windows"]),
            "packages": parsed_pkgs,
            "last_scan_day": day
        }
    }
    save_idempotency(caller["token"], idempotency_key, f"/deployments/{deployment_id}/scans", body, 200, resp)
    return resp

@app.get("/deployments/{deployment_id}")
def get_deployment(deployment_id: str, as_of: Optional[str] = None, authorization: Optional[str] = Header(None)):
    caller = authenticate(authorization)
    validate_id(deployment_id)
    as_of_day = validate_as_of(as_of) if as_of is not None else None

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM deployments WHERE deployment_id = ?", (deployment_id,))
    dep = cur.fetchone()
    if not dep:
        conn.close()
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})

    if caller["role"] == "team" and dep["team_id"] != caller["team_id"]:
        conn.close()
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})

    if as_of_day is not None:
        cur.execute("SELECT * FROM deployment_history WHERE deployment_id = ? AND day <= ? ORDER BY day DESC LIMIT 1", (deployment_id, as_of_day))
        hist = cur.fetchone()
        criticality = hist["criticality"] if hist else dep["criticality"]
        windows = json.loads(hist["windows"]) if hist and hist["windows"] else json.loads(dep["windows"])

        cur.execute("SELECT * FROM scans WHERE deployment_id = ? AND day <= ? ORDER BY day DESC LIMIT 1", (deployment_id, as_of_day))
        scan = cur.fetchone()
        pkgs = json.loads(scan["packages"]) if scan and scan["packages"] else []
        last_scan_day = scan["day"] if scan else 0
    else:
        criticality = dep["criticality"]
        windows = json.loads(dep["windows"])
        cur.execute("SELECT ecosystem, package, version FROM deployment_packages WHERE deployment_id = ? ORDER BY ecosystem, package", (deployment_id,))
        pkgs = [dict(r) for r in cur.fetchall()]
        last_scan_day = dep["last_scan_day"]

    conn.close()

    return {
        "deployment": {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": criticality,
            "windows": windows,
            "packages": pkgs,
            "last_scan_day": last_scan_day
        }
    }

@app.post("/deployments/{deployment_id}/changes")
async def post_deployment_changes(deployment_id: str, request: Request, authorization: Optional[str] = Header(None), idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")):
    caller = authenticate(authorization)
    if caller["role"] != "ops":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Forbidden"}})

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})

    day = body.get("day")
    crit = body.get("criticality")
    windows = body.get("windows")

    if not isinstance(day, int) or day < 0 or (crit is None and windows is None):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid change fields"}})

    if crit is not None and (not isinstance(crit, int) or not (1 <= crit <= 5)):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid criticality"}})
    if windows is not None and (not isinstance(windows, list) or not windows):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid windows"}})

    validate_id(deployment_id)
    check_stale_time(day)
    cached = check_idempotency(caller["token"], idempotency_key, f"/deployments/{deployment_id}/changes", body)
    if cached:
        return cached

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM deployments WHERE deployment_id = ?", (deployment_id,))
    dep = cur.fetchone()
    if not dep:
        conn.close()
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})

    new_crit = crit if crit is not None else dep["criticality"]
    new_windows = windows if windows is not None else json.loads(dep["windows"])

    cur.execute("UPDATE deployments SET criticality = ?, windows = ? WHERE deployment_id = ?",
                (new_crit, json.dumps(new_windows), deployment_id))
    cur.execute("SELECT ecosystem, package, version FROM deployment_packages WHERE deployment_id = ? ORDER BY ecosystem, package", (deployment_id,))
    pkgs = [dict(r) for r in cur.fetchall()]
    cur.execute("INSERT INTO deployment_history (deployment_id, day, criticality, windows, packages) VALUES (?, ?, ?, ?, ?)",
                (deployment_id, day, new_crit, json.dumps(new_windows), json.dumps(pkgs)))
    conn.commit()
    conn.close()

    update_max_day_if_needed(day, 200)
    resp = {
        "deployment": {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": new_crit,
            "windows": new_windows,
            "packages": pkgs,
            "last_scan_day": dep["last_scan_day"]
        }
    }
    save_idempotency(caller["token"], idempotency_key, f"/deployments/{deployment_id}/changes", body, 200, resp)
    return resp

def get_fix_by(severity: int, opened_day: int) -> int:
    if severity >= 90:
        return opened_day + 7
    elif severity >= 70:
        return opened_day + 30
    elif severity >= 40:
        return opened_day + 90
    else:
        return opened_day + 180


def compute_via_for_deployment(conn, deployment_id, running_pkgs, day):
    cur = conn.cursor()
    releases_info = {}
    for (eco, pkg), ver in running_pkgs.items():
        cur.execute("SELECT requires FROM releases WHERE ecosystem = ? AND package = ? AND version = ? AND day <= ?", (eco, pkg, ver, day))
        row = cur.fetchone()
        reqs = []
        if row and row["requires"]:
            try:
                reqs = json.loads(row["requires"])
            except Exception:
                pass
        releases_info[(eco, pkg)] = reqs

    edges = {}
    for (eco, pkg_P), reqs in releases_info.items():
        edges.setdefault((eco, pkg_P), set())
        for r in reqs:
            req_pkg = r["package"]
            req_range = r["range"]
            if (eco, req_pkg) in running_pkgs:
                if version_in_range(eco, running_pkgs[(eco, req_pkg)], [req_range]):
                    edges[(eco, pkg_P)].add((eco, req_pkg))

    required_by_others = set()
    for P, targets in edges.items():
        for Q in targets:
            required_by_others.add(Q)

    top_level = [pkg_key for pkg_key in running_pkgs.keys() if pkg_key not in required_by_others]
    top_level.sort(key=lambda x: (x[0], x[1]))

    reaching_tls = {}
    for tl in top_level:
        visited = set()
        queue = [tl]
        while queue:
            curr = queue.pop(0)
            if curr in visited:
                continue
            visited.add(curr)
            reaching_tls.setdefault(curr, set()).add(tl)
            for nxt in edges.get(curr, set()):
                if nxt not in visited:
                    queue.append(nxt)

    result_via = {}
    for pkg_key, running_ver in running_pkgs.items():
        tls = reaching_tls.get(pkg_key, set())
        if pkg_key in top_level:
            tls.add(pkg_key)
        sorted_tls = sorted(list(tls), key=lambda x: (x[0], x[1]))
        names = []
        seen_names = set()
        for eco, pkg in sorted_tls:
            if pkg not in seen_names:
                seen_names.add(pkg)
                names.append(pkg)
        result_via[pkg_key] = names

    return result_via

def check_rule_3(conn, running_pkgs, day):
    cur = conn.cursor()
    releases_info = {}
    for (eco, pkg), ver in running_pkgs.items():
        cur.execute("SELECT requires FROM releases WHERE ecosystem = ? AND package = ? AND version = ? AND day <= ?", (eco, pkg, ver, day))
        row = cur.fetchone()
        reqs = []
        if row and row["requires"]:
            try:
                reqs = json.loads(row["requires"])
            except Exception:
                pass
        releases_info[(eco, pkg)] = reqs

    # Check all outgoing requirements of all running packages
    for (eco, pkg_P), reqs in releases_info.items():
        for r in reqs:
            req_pkg = r["package"]
            req_range = r["range"]
            if (eco, req_pkg) not in running_pkgs:
                return False
            if not version_in_range(eco, running_pkgs[(eco, req_pkg)], [req_range]):
                return False

    return True

def validate_as_of(as_of: Optional[str]) -> Optional[int]:
    if as_of is None:
        return None
    try:
        val = int(as_of)
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid as_of"}})
    max_day = get_max_accepted_day()
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT value FROM meta WHERE key = 'min_as_of'")
    row = cur.fetchone()
    min_day = int(row["value"]) if row and row["value"] else 0
    conn.close()
    if val < 0 or val > max_day or val < min_day:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": f"Invalid as_of range: val={val}, max_day={max_day}, min_day={min_day}"}})
    return val

def compute_open_exposures(as_of_day: int, team_filter: Optional[str] = None, deployment_filter: Optional[str] = None, ecosystem_filter: Optional[str] = None) -> List[Dict[str, Any]]:
    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT * FROM deployments")
    deployments = {row["deployment_id"]: dict(row) for row in cur.fetchall()}
    if deployment_filter:
        if deployment_filter not in deployments:
            conn.close()
            return []
        deployments = {deployment_filter: deployments[deployment_filter]}
    if team_filter:
        deployments = {did: d for did, d in deployments.items() if d["team_id"] == team_filter}

    cur.execute("SELECT * FROM advisories")
    advisories = {row["advisory_id"]: dict(row) for row in cur.fetchall()}

    cur.execute("SELECT * FROM advisory_amendments ORDER BY day ASC, id ASC")
    advisory_states = {}
    for r in cur.fetchall():
        aid = r["advisory_id"]
        ranges = json.loads(r["ranges"]) if r["ranges"] is not None else None
        sev = r["severity"]
        advisory_states.setdefault(aid, []).append((r["day"], ranges, sev))
    
    print(f"DEBUG: advisory_states keys: {advisory_states.keys()}")

    cur.execute("SELECT * FROM scans ORDER BY day ASC")
    scans_by_dep = {}
    for r in cur.fetchall():
        did = r["deployment_id"]
        scans_by_dep.setdefault(did, []).append(dict(r))

    cur.execute("SELECT * FROM yanks")
    yanks_set = {(r["ecosystem"], r["package"], r["version"]) for r in cur.fetchall()}

    cur.execute("SELECT * FROM acceptances")
    acceptances_rows = [dict(r) for r in cur.fetchall()]

    conn.close()

    results = []

    for did, dep in deployments.items():
        dep_scans = scans_by_dep.get(did, [])
        windows = json.loads(dep["windows"])

        current_pkgs = {}
        scan_idx = 0

        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT * FROM plans WHERE day <= ? ORDER BY day ASC", (as_of_day,))
        plans = [dict(r) for r in cur.fetchall()]
        conn.close()

        plan_by_day = {}
        for p in plans:
            plan_by_day[p["day"]] = json.loads(p["upgrades"])

        adv_intervals = {}
        adv_current_open = {}

        for d in range(as_of_day + 1):
            # Check scans on day d
            while scan_idx < len(dep_scans) and dep_scans[scan_idx]["day"] == d:
                sc = dep_scans[scan_idx]
                new_pkgs = {(p["ecosystem"], p["package"]): p["version"] for p in json.loads(sc["packages"])}
                with open("debug_trace.log", "a") as f:
                    f.write(f"DEBUG: Scan on day {d} for {did}, packages updated: {current_pkgs} -> {new_pkgs}\n")
                current_pkgs = new_pkgs
                scan_idx += 1

            if d in plan_by_day:
                for up in plan_by_day[d]:
                    if up["deployment_id"] == did:
                        eco = up.get("ecosystem", "plain")
                        pkg = up["package"]
                        ver = up["version"]
                        with open("debug_trace.log", "a") as f:
                            f.write(f"DEBUG: Plan upgrade on day {d} for {did}, {eco}/{pkg}: {current_pkgs.get((eco, pkg))} -> {ver}\n")
                        current_pkgs[(eco, pkg)] = ver

            active_today = set()
            for aid, adv in advisories.items():
                if adv["withdrawn_day"] is not None and adv["withdrawn_day"] <= d:
                    continue
                if adv["published_day"] > d:
                    continue
                
                eff_ranges = None
                eff_sev = adv["severity"]
                # Get the latest state on or before day `d`
                for state_day, ranges, sev in advisory_states.get(aid, []):
                    if state_day <= d:
                        eff_ranges = ranges
                        eff_sev = sev
                    else:
                        break
                
                if eff_ranges is None:
                    continue

                eco = adv["ecosystem"]
                pkg = adv["package"]
                if (eco, pkg) in current_pkgs:
                    ver = current_pkgs[(eco, pkg)]
                    in_rng = version_in_range(eco, ver, eff_ranges)
                    if (eco, pkg, ver) not in yanks_set and in_rng:
                        active_today.add(aid)

            for aid in list(adv_current_open.keys()):
                if aid not in active_today:
                    opened = adv_current_open.pop(aid)
                    adv_intervals.setdefault(aid, []).append({"opened_day": opened, "closed_day": d - 1})

            for aid in active_today:
                if aid not in adv_current_open:
                    adv_current_open[aid] = d

        for aid, opened in adv_current_open.items():
            adv_intervals.setdefault(aid, []).append({"opened_day": opened, "closed_day": None})

        for aid, intervals in adv_intervals.items():
            adv = advisories[aid]
            eco = adv["ecosystem"]
            if ecosystem_filter and eco != ecosystem_filter:
                continue
            pkg = adv["package"]
            
            for iv in intervals:
                opened_day = iv["opened_day"]
                closed_day = iv["closed_day"]
                if opened_day <= as_of_day and (closed_day is None or closed_day >= as_of_day):
                    if adv["withdrawn_day"] is not None and adv["withdrawn_day"] <= as_of_day:
                        continue
                    
                    ver = current_pkgs.get((eco, pkg), "")
                    eff_sev = adv["severity"]
                    for state_day, ranges, sev in advisory_states.get(aid, []):
                        if state_day <= as_of_day:
                            if sev is not None:
                                eff_sev = sev
                        else:
                            break

                    fix_by = get_fix_by(eff_sev, opened_day)
                    exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= as_of_day
                    
                    accepted_until = None
                    matching_accs = [acc for acc in acceptances_rows if acc["deployment_id"] == did and acc["advisory_id"] == aid and acc["from_day"] <= as_of_day <= acc["until_day"]]
                    if matching_accs:
                        accepted_until = max(acc["until_day"] for acc in matching_accs)

                    overdue = as_of_day > fix_by and (accepted_until is None or accepted_until < as_of_day)

                    conn_v = get_db()
                    via_map = compute_via_for_deployment(conn_v, did, current_pkgs, as_of_day)
                    conn_v.close()
                    via_list = via_map.get((eco, pkg), [])

                    results.append({
                        "deployment_id": did,
                        "advisory_id": aid,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": ver,
                        "via": via_list,
                        "opened_day": opened_day,
                        "fix_by": fix_by,
                        "exploited": exploited,
                        "overdue": overdue,
                        "severity": eff_sev,
                        "likelihood": adv["likelihood"],
                        "accepted_until": accepted_until
                    })

    results.sort(key=lambda x: (x["deployment_id"], x["advisory_id"]))
    return results

def compute_via_for_deployment(conn, deployment_id, running_pkgs, day):
    cur = conn.cursor()
    releases_info = {}
    for (eco, pkg), ver in running_pkgs.items():
        cur.execute("SELECT requires FROM releases WHERE ecosystem = ? AND package = ? AND version = ? AND day <= ?", (eco, pkg, ver, day))
        row = cur.fetchone()
        reqs = []
        if row and row["requires"]:
            try:
                reqs = json.loads(row["requires"])
            except Exception:
                pass
        releases_info[(eco, pkg)] = reqs

    edges = {}
    for (eco, pkg_P), reqs in releases_info.items():
        edges.setdefault((eco, pkg_P), set())
        for r in reqs:
            req_pkg = r["package"]
            req_range = r["range"]
            if (eco, req_pkg) in running_pkgs:
                if version_in_range(eco, running_pkgs[(eco, req_pkg)], [req_range]):
                    edges[(eco, pkg_P)].add((eco, req_pkg))

    required_by_others = set()
    for P, targets in edges.items():
        for Q in targets:
            required_by_others.add(Q)

    top_level = [pkg_key for pkg_key in running_pkgs.keys() if pkg_key not in required_by_others]
    top_level.sort(key=lambda x: (x[0], x[1]))

    reaching_tls = {}
    for tl in top_level:
        visited = set()
        queue = [tl]
        while queue:
            curr = queue.pop(0)
            if curr in visited:
                continue
            visited.add(curr)
            reaching_tls.setdefault(curr, set()).add(tl)
            for nxt in edges.get(curr, set()):
                if nxt not in visited:
                    queue.append(nxt)

    result_via = {}
    for pkg_key, running_ver in running_pkgs.items():
        tls = reaching_tls.get(pkg_key, set())
        if pkg_key in top_level:
            tls.add(pkg_key)
        sorted_tls = sorted(list(tls), key=lambda x: (x[0], x[1]))
        names = []
        seen_names = set()
        for eco, pkg in sorted_tls:
            if pkg not in seen_names:
                seen_names.add(pkg)
                names.append(pkg)
        result_via[pkg_key] = names

    return result_via

def check_rule_3(conn, running_pkgs, day):
    cur = conn.cursor()
    releases_info = {}
    for (eco, pkg), ver in running_pkgs.items():
        cur.execute("SELECT requires FROM releases WHERE ecosystem = ? AND package = ? AND version = ? AND day <= ?", (eco, pkg, ver, day))
        row = cur.fetchone()
        reqs = []
        if row and row["requires"]:
            try:
                reqs = json.loads(row["requires"])
            except Exception:
                pass
        releases_info[(eco, pkg)] = reqs

    # Check all outgoing requirements of all running packages
    for (eco, pkg_P), reqs in releases_info.items():
        for r in reqs:
            req_pkg = r["package"]
            req_range = r["range"]
            if (eco, req_pkg) not in running_pkgs:
                return False
            if not version_in_range(eco, running_pkgs[(eco, req_pkg)], [req_range]):
                return False

    return True

def validate_as_of(as_of: Optional[str]) -> Optional[int]:
    if as_of is None:
        return None
    try:
        val = int(as_of)
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid as_of"}})
    max_day = get_max_accepted_day()
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT value FROM meta WHERE key = 'min_as_of'")
    row = cur.fetchone()
    min_day = int(row["value"]) if row and row["value"] else 0
    conn.close()
    if val < 0 or val > max_day or val < min_day:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": f"Invalid as_of range: val={val}, max_day={max_day}, min_day={min_day}"}})
    return val

def _old_compute_open_exposures(as_of_day: int, team_filter: Optional[str] = None, deployment_filter: Optional[str] = None, ecosystem_filter: Optional[str] = None) -> List[Dict[str, Any]]:
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM deployments")
    deployments = {row["deployment_id"]: dict(row) for row in cur.fetchall()}
    if deployment_filter:
        if deployment_filter not in deployments:
            conn.close()
            return []
        deployments = {deployment_filter: deployments[deployment_filter]}
    if team_filter:
        deployments = {did: d for did, d in deployments.items() if d["team_id"] == team_filter}

    cur.execute("SELECT * FROM advisories")
    advisories = {row["advisory_id"]: dict(row) for row in cur.fetchall()}
    
    cur.execute("SELECT * FROM advisory_amendments ORDER BY day ASC")
    amendments_by_advisory = {}
    for r in cur.fetchall():
        amendments_by_advisory.setdefault(r["advisory_id"], []).append(dict(r))
    
    # Timeline of states: (day, ranges, severity)
    advisory_states = {}
    for aid, adv in advisories.items():
        advisory_states[aid] = [(adv["published_day"], json.loads(adv["ranges"]), adv["severity"])]
    
    for aid, am_list in amendments_by_advisory.items():
        for am in am_list:
            advisory_states.setdefault(aid, []).append((am["day"], json.loads(am["ranges"]), am["severity"]))
    
    for aid in advisory_states:
        advisory_states[aid].sort(key=lambda x: x[0])
    
    cur.execute("SELECT * FROM scans ORDER BY day ASC")
    scans_by_dep = {}
    for r in cur.fetchall():
        did = r["deployment_id"]
        scans_by_dep.setdefault(did, []).append(dict(r))

    cur.execute("SELECT * FROM plans ORDER BY day ASC")
    plans = [dict(r) for r in cur.fetchall()]
    plan_by_day = {}
    for p in plans:
        plan_by_day[p["day"]] = json.loads(p["upgrades"])

    cur.execute("SELECT * FROM freezes")
    freezes = [dict(r) for r in cur.fetchall()]

    # Determine freezing intervals per deployment
    freeze_map = {} # did -> set of days
    for f in freezes:
        did = f["deployment_id"]
        # The key might be 'from_day' in the dict, but let's check what `f` is.
        # f is from `cur.fetchall()` which returns a dict-like row.
        # The database column is 'from_day'. So f["from_day"] should be correct.
        # Why would it raise KeyError 'from'?
        # Maybe something else in `post_plans` accesses 'from'?
        # Let's add logging for the `f` content.
        # print(f"DEBUG: freeze row: {dict(f)}")
        for fd in range(f["from_day"], f["until_day"] + 1):
            freeze_map.setdefault(did, set()).add(fd)

    results = []

    for did, dep in deployments.items():
        dep_scans = scans_by_dep.get(did, [])
        windows = json.loads(dep["windows"])
        
        current_pkgs = {} # (eco, pkg) -> version
        scan_idx = 0

        # Day by day simulation to find exposure intervals (opened_day, closed_day)
        # Exposure is active on day d if:
        # 1. d >= published_day
        # 2. (d % 7) in windows
        # 3. current running package (eco, pkg) matches advisory package and is in range.
        
        # We can track per (did, aid) whether an exposure is currently open.
        open_exposures_dict = {} # aid -> opened_day

        for d in range(as_of_day + 1):
            while scan_idx < len(dep_scans) and dep_scans[scan_idx]["day"] == d:
                sc = dep_scans[scan_idx]
                current_pkgs = {(p["ecosystem"], p["package"]): p["version"] for p in json.loads(sc["packages"])}
                scan_idx += 1

            active_aids = set()
            
            # Determine advisory states as of day `d`
            current_advisory_states_for_sim = {}
            for aid in advisories:
                active_ranges = None
                active_sev = None
                for state_day, ranges, sev in advisory_states[aid]:
                    if state_day <= d:
                        active_ranges = ranges
                        active_sev = sev
                    else:
                        break
                current_advisory_states_for_sim[aid] = (active_ranges, active_sev)

            for aid, adv in advisories.items():
                if adv["withdrawn_day"] is not None and adv["withdrawn_day"] <= d:
                    continue
                
                active_ranges, active_sev = current_advisory_states_for_sim.get(aid, (None, None))
                if active_ranges is None:
                    continue

                eco = advisories[aid]["ecosystem"]
                pkg = advisories[aid]["package"]
                if (eco, pkg) in current_pkgs:
                    ver = current_pkgs[(eco, pkg)]
                    in_range = version_in_range(eco, ver, active_ranges)
                    print(f"DEBUG_SIM: d={d}, aid={aid}, ver={ver}, in_range={in_range}")
                    if ver != "" and in_range:
                        active_aids.add(aid)
                else:
                    print(f"DEBUG_SIM: d={d}, aid={aid}, eco={eco}, pkg={pkg} not in current_pkgs={current_pkgs}")

            # Update open exposures
            for aid in list(open_exposures_dict.keys()):
                if aid not in active_aids:
                    # Close exposure
                    open_exposures_dict.pop(aid)

            # Keep track of active_aids from the previous day for retroactive opened_day
            if 'previous_active_aids' not in locals():
                previous_active_aids = set()

            for aid in active_aids:
                if aid not in open_exposures_dict:
                    # If it was active yesterday, it's not a new opening
                    if aid in previous_active_aids:
                        # Should have been in open_exposures_dict if it was really active yesterday,
                        # but it was popped. This means it *was* closed.
                        # For now, stick to the simplest fix: just set it, but rethink the `close` logic.
                        open_exposures_dict[aid] = d
                    else:
                        open_exposures_dict[aid] = d
            
            previous_active_aids = active_aids.copy()

        # Now, for any aid still in open_exposures_dict at end of simulation (or as_of_day), it is currently open!
        for aid, opened_day in open_exposures_dict.items():
            adv = advisories[aid]
            
            # Determine state as of as_of_day
            active_ranges = None
            active_sev = None
            for state_day, ranges, sev in advisory_states[aid]:
                if state_day <= as_of_day:
                    active_ranges = ranges
                    active_sev = sev
                else:
                    break
            
            eco = adv["ecosystem"]
            if ecosystem_filter and eco != ecosystem_filter:
                continue
            pkg = adv["package"]
            ver = current_pkgs.get((eco, pkg), "")
            fix_by = get_fix_by(active_sev, opened_day)
            exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= as_of_day
            overdue = as_of_day > fix_by

            via_map = compute_via_for_deployment(conn, did, current_pkgs, as_of_day)
            via_list = via_map.get((eco, pkg), [])
            # Check accepted risk
            accepted_until = None
            conn_acc = get_db()
            cur_acc = conn_acc.cursor()
            cur_acc.execute("SELECT * FROM acceptances WHERE deployment_id = ? AND advisory_id = ? AND from_day <= ? AND until_day >= ?", (did, aid, as_of_day, as_of_day))
            acc = cur_acc.fetchone()
            if acc:
                accepted_until = acc["until_day"]
            conn_acc.close()
            if accepted_until:
                overdue = as_of_day > fix_by and as_of_day > accepted_until

            results.append({
                "deployment_id": did,
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
                "via": via_list,
                "opened_day": opened_day,
                "fix_by": fix_by,
                "exploited": exploited,
                "overdue": overdue,
                "severity": sev,
                "likelihood": adv["likelihood"],
                "accepted_until": accepted_until
            })

    # Sort by deployment_id, then advisory_id
    results.sort(key=lambda x: (x["deployment_id"], x["advisory_id"]))
    conn.close()
    return results

@app.get("/exposures")
def get_exposures(
    authorization: Optional[str] = Header(None),
    deployment_id: Optional[str] = None,
    ecosystem: Optional[str] = None,
    limit: int = 100,
    after: Optional[str] = None,
    as_of: Optional[str] = None
):
    caller = authenticate(authorization)
    if not (1 <= limit <= 500):
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid limit"}})

    as_of_day = validate_as_of(as_of) if as_of is not None else None

    eco_filter = validate_ecosystem(ecosystem) if ecosystem is not None else None
    if ecosystem is not None and ecosystem not in ECOSYSTEMS:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid ecosystem"}})

    if deployment_id is not None:
        validate_id(deployment_id)
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT * FROM deployments WHERE deployment_id = ?", (deployment_id,))
        dep = cur.fetchone()
        conn.close()
        if not dep:
            raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})
        if caller["role"] == "team" and dep["team_id"] != caller["team_id"]:
            raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})

    if after is not None:
        parts = after.split("/")
        if len(parts) != 2:
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid after format"}})

    max_day = get_max_accepted_day()
    # Use as_of_day if provided
    query_day = as_of_day if as_of_day is not None else max_day
    
    team_filter = caller["team_id"] if caller["role"] == "team" else None
    exposures = compute_open_exposures(query_day, team_filter=team_filter, deployment_filter=deployment_id, ecosystem_filter=eco_filter)

    if after is not None:
        after_did, after_aid = after.split("/")
        exposures = [e for e in exposures if (e["deployment_id"], e["advisory_id"]) > (after_did, after_aid)]

    has_more = len(exposures) > limit
    if has_more:
        exposures = exposures[:limit]

    # Format response exposures (exclude internal severity/likelihood if not in spec, or include what spec asks)
    # Spec §9 exposure fields: deployment_id, advisory_id, package, version, opened_day, fix_by, exploited, overdue.
    # Note: Stage 2 spec says: "Every record that names a package carries its ecosystem beside it... 'exposure-{deployment_id}/{advisory_id}-package': The ecosystem and the package, as 'heron libz'". Wait, how is package represented in JSON exposure? Let's check spec or stage-1.
    # In stage-1, exposure JSON: {"deployment_id": "d1", "advisory_id": "A1", "package": "libz", "version": "1.0.0", "opened_day": 4, "fix_by": 34, "exploited": false, "overdue": false}
    # In stage-2: package and ecosystem? Or package string or ecosystem field? Let's check spec:
    # `{"release": {"ecosystem": "heron", "package": "libz", ...}}`
    # What about exposure object? Spec says: `exposure-{deployment_id}/{advisory_id}-package`: The ecosystem and the package, as `heron libz`.
    # Let's check if exposure object has `"ecosystem": "heron", "package": "libz"` or if package includes ecosystem or ecosystem field is present.
    # Let's check spec text: "Every record that names a package carries its ecosystem beside it... 'exposure-{deployment_id}/{advisory_id}-package': The ecosystem and the package, as 'heron libz'". That implies `"ecosystem": eco, "package": pkg` in the exposure object (or similar). Let's include both `"ecosystem"` and `"package"` in exposure objects.

    formatted = []
    for e in exposures:
        formatted.append({
            "deployment_id": e["deployment_id"],
            "advisory_id": e["advisory_id"],
            "ecosystem": e["ecosystem"],
            "package": e["package"],
            "version": e["version"],
            "via": e["via"],
            "opened_day": e["opened_day"],
            "fix_by": e["fix_by"],
            "exploited": e["exploited"],
            "overdue": e["overdue"],
            "accepted_until": e["accepted_until"]
        })

    return {"exposures": formatted, "has_more": has_more}

import functools

def try_resolve_upgrades(did, eco, base_pkg, base_ver, initial_deployment_pkgs, day):
    pkgs = initial_deployment_pkgs.copy()
    pkgs[(eco, base_pkg)] = base_ver
    deployment_upgrades = {(eco, base_pkg): base_ver}
    
    for _ in range(5):
        violated = False
        conn_h = get_db()
        cur_h = conn_h.cursor()
        for (e, p), v in list(pkgs.items()):
            cur_h.execute("SELECT requires FROM releases WHERE ecosystem = ? AND package = ? AND version = ? AND day <= ?", (e, p, v, day))
            row = cur_h.fetchone()
            if row and row["requires"]:
                try:
                    reqs = json.loads(row["requires"])
                except Exception:
                    reqs = []
                for r in reqs:
                    req_pkg = r["package"]
                    req_range = r["range"]
                    current_req_v = pkgs.get((e, req_pkg))
                    if current_req_v is None or not version_in_range(e, current_req_v, [req_range]):
                        violated = True
                        cur_h.execute("SELECT version FROM releases WHERE ecosystem = ? AND package = ? AND day <= ?", (e, req_pkg, day))
                        rels = [r_row["version"] for r_row in cur_h.fetchall()]
                        rels.sort(key=functools.cmp_to_key(lambda a, b: version_compare(e, a, b)))
                        found_v = None
                        for rv in rels:
                            if version_in_range(e, rv, [req_range]):
                                if current_req_v is None or version_compare(e, rv, current_req_v) > 0:
                                    found_v = rv
                                    break
                        if found_v:
                            pkgs[(e, req_pkg)] = found_v
                            deployment_upgrades[(e, req_pkg)] = found_v
        # Also check packages in deployment that require any package currently in pkgs
        for (e, p), v in list(pkgs.items()):
            cur_h.execute("SELECT package, version, requires FROM releases WHERE ecosystem = ? AND day <= ?", (e, day))
            for rel_row in cur_h.fetchall():
                rel_pkg = rel_row["package"]
                rel_ver = rel_row["version"]
                if (e, rel_pkg) in initial_deployment_pkgs or (e, rel_pkg) in pkgs:
                    try:
                        reqs = json.loads(rel_row["requires"])
                    except Exception:
                        reqs = []
                    for r in reqs:
                        if r["package"] == p and version_in_range(e, v, [r["range"]]):
                            current_rel_v = pkgs.get((e, rel_pkg))
                            if current_rel_v is None or version_compare(e, rel_ver, current_rel_v) > 0:
                                pkgs[(e, rel_pkg)] = rel_ver
                                deployment_upgrades[(e, rel_pkg)] = rel_ver
                                violated = True
        conn_h.close()
        if not violated:
            break
            
    conn_chk = get_db()
    if check_rule_3(conn_chk, pkgs, day):
        conn_chk.close()
        result = []
        for (e, p), v in deployment_upgrades.items():
            result.append({"deployment_id": did, "ecosystem": e, "package": p, "version": v})
        return result
    conn_chk.close()
    return None

@app.post("/plans", status_code=201)
async def post_plans(request: Request, authorization: Optional[str] = Header(None), idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")):
    print("DEBUG_PLAN: ENTER post_plans")
    try:
        caller = authenticate(authorization)
        if caller["role"] != "ops":
            raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Forbidden"}})

        try:
            body = await request.json()
        except Exception:
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})

        day = body.get("day")
        slots = body.get("slots")

        if not isinstance(day, int) or day < 0 or not isinstance(slots, int) or not (0 <= slots <= 1000):
            raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid plan fields"}})

        check_stale_time(day)
        cached = check_idempotency(caller["token"], idempotency_key, "/plans", body)
        if cached:
            return cached

        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT * FROM plans WHERE day = ?", (day,))
        if cur.fetchone():
            conn.close()
            raise HTTPException(status_code=409, detail={"error": {"code": "already_planned", "message": "Plan already exists for day"}})

        # Get yanks as of day
        cur.execute("SELECT ecosystem, package, version FROM yanks WHERE day <= ?", (day,))
        yanked_set = {(r["ecosystem"], r["package"], r["version"]) for r in cur.fetchall()}

        # Get freezes as of day
        cur.execute("SELECT deployment_id FROM freezes WHERE from_day <= ? AND until_day >= ?", (day, day))
        frozen_deps = {r["deployment_id"] for r in cur.fetchall()}

        conn.close()

        # Compute open exposures as of plan day
        print(f"DEBUG: Calling compute_open_exposures({day})")
        try:
            exposures = compute_open_exposures(day)
        except Exception as e:
            import traceback
            tb = traceback.format_exc()
            print(f"ERROR: compute_open_exposures({day}) failed: {e}\n{tb}")
            raise HTTPException(status_code=500, detail={"error": {"code": "internal_error", "message": str(e), "traceback": tb}})
        print(f"DEBUG: compute_open_exposures returned {len(exposures)} exposures")
        # Filter exposures to deployments whose windows include plan's day, and NOT frozen on plan's day
        # Windows check: (day % 7) in windows
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT * FROM deployments")
        deps_map = {r["deployment_id"]: dict(r) for r in cur.fetchall()}
        conn.close()

        eligible_exposures = []
        for e in exposures:
            did = e["deployment_id"]
            if did in frozen_deps:
                continue
            dep = deps_map.get(did)
            if dep:
                windows = json.loads(dep["windows"])
                if (day % 7) in windows:
                    eligible_exposures.append(e)

        print(f"DEBUG: eligible_exposures count: {len(eligible_exposures)}")
        eligible_exposures.sort(key=lambda x: (-get_exposure_weight(x, day, deps_map), x["deployment_id"], x["advisory_id"]))

        # Find releases for each package
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT ecosystem, package, version, day FROM releases WHERE day <= ?", (day,))
        releases_rows = cur.fetchall()
        conn.close()

        releases_by_pkg = {} # (eco, pkg) -> list of versions sorted oldest to newest
        for r in releases_rows:
            eco = r["ecosystem"]
            pkg = r["package"]
            ver = r["version"]
            if (eco, pkg, ver) in yanked_set:
                continue
            releases_by_pkg.setdefault((eco, pkg), []).append(ver)

        for key in releases_by_pkg:
            eco = key[0]
            # Wait, sorting helper using version_compare
            import functools
            releases_by_pkg[key].sort(key=functools.cmp_to_key(lambda a, b: version_compare(eco, a, b)))

        # Get current deployment packages running
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT deployment_id, ecosystem, package, version FROM deployment_packages")
        dep_pkgs_running = {} # (did, eco, pkg) -> version
        for r in cur.fetchall():
            dep_pkgs_running[(r["deployment_id"], r["ecosystem"], r["package"])] = r["version"]
        conn.close()

        upgrades = []
        # Track upgraded (did, eco, pkg) in this plan
        upgraded_in_plan = set()
        
        def update_running(u_list):
            for u in u_list:
                dep_pkgs_running[(u["deployment_id"], u.get("ecosystem", "plain"), u["package"])] = u["version"]
        
        # Slot counting:
        # Upgrades of one wren, heron, or crane package to the same version take one slot together across deployments.
        # Each plain upgrade takes a slot of its own.
        slot_keys = set() # for plain: (did, eco, pkg, ver); for others: (eco, pkg, ver)

        def count_slots(current_ups):
            s = set()
            for u in current_ups:
                eco = u.get("ecosystem", "plain")
                if eco == "plain":
                    s.add(("plain", u["deployment_id"], u["package"], u["version"]))
                else:
                    s.add((eco, u["package"], u["version"]))
            return len(s)

        for e in eligible_exposures:
            did = e["deployment_id"]
            eco = e["ecosystem"]
            pkg = e["package"]
            current_ver = dep_pkgs_running.get((did, eco, pkg))
            if not current_ver:
                continue

            if (did, eco, pkg) in upgraded_in_plan:
                continue

            adv_id = e["advisory_id"]
            conn = get_db()
            cur = conn.cursor()
            cur.execute("SELECT ranges FROM advisories WHERE advisory_id = ?", (adv_id,))
            adv_row = cur.fetchone()
            conn.close()
            if not adv_row:
                continue
            ranges = json.loads(adv_row["ranges"])

            # Find oldest released version newer than current_ver that closes the exposure (i.e. outside every range of advisory)
            rels = releases_by_pkg.get((eco, pkg), [])
            target_ver = None
            for r_ver in rels:
                if version_compare(eco, r_ver, current_ver) > 0:
                    if not version_in_range(eco, r_ver, ranges):
                        target_ver = r_ver
                        break

            if target_ver is not None:
                new_pkgs = dep_pkgs_running.copy()
                for u in upgrades:
                    new_pkgs[(u["deployment_id"], u.get("ecosystem", "plain"), u["package"])] = u["version"]
                
                deployment_pkgs = { (e, p): v for (did_i, e, p), v in new_pkgs.items() if did_i == did }
                
                conn_rule3 = get_db()
                if check_rule_3(conn_rule3, {**deployment_pkgs, (eco, pkg): target_ver}, day):
                    candidate_upgrades = [{"deployment_id": did, "ecosystem": eco, "package": pkg, "version": target_ver}]
                    if count_slots(upgrades + candidate_upgrades) <= slots:
                        upgrades.extend(candidate_upgrades)
                        update_running(candidate_upgrades)
                        for u in candidate_upgrades:
                            upgraded_in_plan.add((u["deployment_id"], u.get("ecosystem", "plain"), u["package"]))
                else:
                    resolved = try_resolve_upgrades(did, eco, pkg, target_ver, deployment_pkgs, day)
                    if resolved and count_slots(upgrades + resolved) <= slots:
                        upgrades.extend(resolved)
                        update_running(resolved)
                        for u in resolved:
                            upgraded_in_plan.add((u["deployment_id"], u.get("ecosystem", "plain"), u["package"]))
                conn_rule3.close()


        # Second pass: if we have remaining slots, try to add other valid upgrades across eligible deployments
        if len(upgrades) < slots:
            for did, dep in deps_map.items():
                if did in frozen_deps:
                    continue
                windows = json.loads(dep["windows"])
                if (day % 7) not in windows:
                    continue
                for (d_id, eco, pkg), current_ver in dep_pkgs_running.items():
                    if d_id != did:
                        continue
                    if (did, eco, pkg) in upgraded_in_plan:
                        continue
                    rels = releases_by_pkg.get((eco, pkg), [])
                    for r_ver in rels:
                        if version_compare(eco, r_ver, current_ver) > 0:
                            new_pkgs = dep_pkgs_running.copy()
                            for u in upgrades:
                                new_pkgs[(u["deployment_id"], u.get("ecosystem", "plain"), u["package"])] = u["version"]
                            new_pkgs[(did, eco, pkg)] = r_ver
                            deployment_pkgs = { (e, p): v for (did_i, e, p), v in new_pkgs.items() if did_i == did }
                            conn_r3 = get_db()
                            if check_rule_3(conn_r3, deployment_pkgs, day):
                                candidate_upgrades = [{"deployment_id": did, "ecosystem": eco, "package": pkg, "version": r_ver}]
                                if count_slots(upgrades + candidate_upgrades) <= slots:
                                    upgrades.extend(candidate_upgrades)
                                    update_running(candidate_upgrades)
                                    upgraded_in_plan.add((did, eco, pkg))
                                    conn_r3.close()
                                    break
                            conn_r3.close()
                    if len(upgrades) >= slots:
                        break
                if len(upgrades) >= slots:
                    break

        # Sort upgrades by deployment_id, then ecosystem, then package
        upgrades.sort(key=lambda x: (x["deployment_id"], x.get("ecosystem", "plain"), x["package"]))

        conn = get_db()
        cur = conn.cursor()
        cur.execute("INSERT INTO plans (day, slots, upgrades) VALUES (?, ?, ?)", (day, slots, json.dumps(upgrades)))
        conn.commit()
        conn.close()

        update_max_day_if_needed(day, 201)
        resp = {
            "plan": {
                "day": day,
                "slots": slots,
                "upgrades": upgrades
            }
        }
        print(f"DEBUG: post_plans resp: {resp}")
        save_idempotency(caller["token"], idempotency_key, "/plans", body, 201, resp)
        print("DEBUG_PLAN: REACHED END")
        return JSONResponse(status_code=201, content=resp)

    except Exception as e:
        import traceback
        tb = traceback.format_exc()
        error_msg = f"DEBUG: post_plans failed: {e}\n{tb}"
        print(error_msg)
        raise HTTPException(status_code=500, detail={"error": {"code": "internal_error", "message": error_msg, "traceback": tb}})

# Rank exposures by weight on day, highest first; on tie: lower deployment_id, then lower advisory_id
def get_exposure_weight(e, current_day, deps_map):
    # If accepted, weight is 0
    if e.get("accepted_until") and e["accepted_until"] >= current_day:
        return 0

    # weight = criticality * severity * (10 if exploited else 1) * (5 if overdue else 1)
    did = e["deployment_id"]
    if did not in deps_map:
        print(f"DEBUG: deployment_id {did} not in deps_map")
        return 0
    dep = deps_map[did]
    crit = dep["criticality"]
    sev = e["severity"]
    exp_mult = 10 if e["exploited"] else 1
    over_mult = 5 if current_day > e["fix_by"] else 1
    return crit * sev * exp_mult * over_mult

@app.get("/summary")
def get_summary(as_of: Optional[str] = None, authorization: Optional[str] = Header(None)):
    caller = authenticate(authorization)
    if caller["role"] != "ops":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Forbidden"}})

    max_day = get_max_accepted_day()
    as_of_day = validate_as_of(as_of) if as_of is not None else None
    query_day = as_of_day if as_of_day is not None else max_day
    exposures = compute_open_exposures(query_day)

    open_count = len(exposures)
    overdue_count = sum(1 for e in exposures if e["overdue"])
    exploited_open_count = sum(1 for e in exposures if e["exploited"])

    # Risk = sum of weights of open exposures on that day
    # Weight formula: criticality * severity * (10 if exploited_day <= d else 1) * (5 if d > fix_by else 1)
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM deployments")
    deps_map = {r["deployment_id"]: dict(r) for r in cur.fetchall()}
    conn.close()

    total_risk = 0
    for e in exposures:
        total_risk += get_exposure_weight(e, query_day, deps_map)

    return {
        "day": query_day,
        "open_exposures": open_count,
        "overdue": overdue_count,
        "exploited_open": exploited_open_count,
        "risk": total_risk
    }

class AmendmentRequest(BaseModel):
    day: int
    ranges: Optional[List[Dict[str, Any]]] = None
    severity: Optional[int] = None

class WithdrawalRequest(BaseModel):
    day: int

from pydantic import BaseModel, Field, model_validator

class AcceptanceRequest(BaseModel):
    deployment_id: str
    advisory_id: str
    until_day: Optional[int] = Field(None, alias="until_day")
    until: Optional[int] = Field(None, alias="until")
    day: int

    @model_validator(mode='after')
    def validate_until(self) -> 'AcceptanceRequest':
        if self.until_day is None and self.until is not None:
            self.until_day = self.until
        return self

@app.post("/advisories/{advisory_id}/amendments")
async def post_advisory_amendment(advisory_id: str, request: Request, authorization: Optional[str] = Header(None), idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")):
    token_data = authenticate(authorization)
    if token_data["role"] != "feed":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Feed role required"}})
    body = await request.json()
    try:
        data = AmendmentRequest(**body)
    except Exception as e:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": str(e)}})
    
    if data.ranges is None and data.severity is None:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Must provide ranges or severity"}})
    
    check_stale_time(data.day)
    
    idempotent_response = check_idempotency(token_data["token"], idempotency_key, f"/advisories/{advisory_id}/amendments", body)
    if idempotent_response:
        return idempotent_response
    
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM advisories WHERE advisory_id = ?", (advisory_id,))
    adv = cur.fetchone()
    if not adv:
        conn.close()
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Advisory not found"}})
    
    if adv["withdrawn_day"] is not None:
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "withdrawn", "message": "Advisory is withdrawn"}})
    
    if data.day < adv["published_day"]:
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "before_publication", "message": "Amendment before publication"}})
    
    log_request(f"/advisories/{advisory_id}/amendments", body, data.day)
    
    ranges_json = json.dumps(data.ranges) if data.ranges is not None else adv["ranges"]
    sev = data.severity if data.severity is not None else adv["severity"]
    
    cur.execute("INSERT INTO advisory_amendments (advisory_id, day, ranges, severity) VALUES (?, ?, ?, ?)",
                (advisory_id, data.day, ranges_json, sev))
    cur.execute("UPDATE advisories SET ranges = ?, severity = ?, amended_day = ? WHERE advisory_id = ?",
                (ranges_json, sev, data.day, advisory_id))
    conn.commit()
    
    cur.execute("SELECT * FROM advisories WHERE advisory_id = ?", (advisory_id,))
    updated = cur.fetchone()
    conn.close()
    
    resp_content = {
        "advisory": {
            "advisory_id": updated["advisory_id"],
            "ecosystem": updated["ecosystem"],
            "package": updated["package"],
            "ranges": json.loads(updated["ranges"]) if updated["ranges"] else [],
            "severity": updated["severity"],
            "likelihood": updated["likelihood"],
            "published_day": updated["published_day"],
            "exploited_day": updated["exploited_day"],
            "amended_day": updated["amended_day"],
            "withdrawn_day": updated["withdrawn_day"]
        }
    }
    save_idempotency(token_data["token"], idempotency_key, f"/advisories/{advisory_id}/amendments", body, 200, resp_content)
    update_max_day_if_needed(data.day, 200)
    return resp_content

@app.post("/advisories/{advisory_id}/withdrawal")
async def post_advisory_withdrawal(advisory_id: str, request: Request, authorization: Optional[str] = Header(None), idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")):
    token_data = authenticate(authorization)
    if token_data["role"] != "feed":
        raise HTTPException(status_code=403, detail={"error": {"code": "forbidden", "message": "Feed role required"}})
    body = await request.json()
    try:
        data = WithdrawalRequest(**body)
    except Exception as e:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": str(e)}})
    
    check_stale_time(data.day)
    
    idempotent_response = check_idempotency(token_data["token"], idempotency_key, f"/advisories/{advisory_id}/withdrawal", body)
    if idempotent_response:
        return idempotent_response
    
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM advisories WHERE advisory_id = ?", (advisory_id,))
    adv = cur.fetchone()
    if not adv:
        conn.close()
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Advisory not found"}})
    
    if adv["withdrawn_day"] is not None:
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "withdrawn", "message": "Advisory is already withdrawn"}})
    
    if data.day < adv["published_day"]:
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "before_publication", "message": "Withdrawal before publication"}})
    
    log_request(f"/advisories/{advisory_id}/withdrawal", body, data.day)
    
    cur.execute("UPDATE advisories SET withdrawn_day = ? WHERE advisory_id = ?",
                (data.day, advisory_id))
    conn.commit()
    
    cur.execute("SELECT * FROM advisories WHERE advisory_id = ?", (advisory_id,))
    updated = cur.fetchone()
    conn.close()
    
    resp_content = {
        "advisory": {
            "advisory_id": updated["advisory_id"],
            "ecosystem": updated["ecosystem"],
            "package": updated["package"],
            "ranges": json.loads(updated["ranges"]) if updated["ranges"] else [],
            "severity": updated["severity"],
            "likelihood": updated["likelihood"],
            "published_day": updated["published_day"],
            "exploited_day": updated["exploited_day"],
            "amended_day": updated["amended_day"],
            "withdrawn_day": updated["withdrawn_day"]
        }
    }
    save_idempotency(token_data["token"], idempotency_key, f"/advisories/{advisory_id}/withdrawal", body, 200, resp_content)
    update_max_day_if_needed(data.day, 200)
    return resp_content

@app.post("/acceptances", status_code=201)
async def post_acceptance(request: Request, authorization: Optional[str] = Header(None), idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key")):
    token_data = authenticate(authorization)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Invalid JSON"}})
    # Manual extraction and mapping to avoid pydantic issues
    deployment_id = body.get("deployment_id")
    advisory_id = body.get("advisory_id")
    day = body.get("day")
    until_day = body.get("until_day") if body.get("until_day") is not None else body.get("until")
    
    if not deployment_id or not advisory_id or day is None or until_day is None:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "Missing required fields"}})
        
    if until_day < day:
        raise HTTPException(status_code=422, detail={"error": {"code": "validation_failed", "message": "until cannot be before day"}})
    
    check_stale_time(day)
    
    idempotent_response = check_idempotency(token_data["token"], idempotency_key, "/acceptances", body)
    if idempotent_response:
        return idempotent_response
    
    conn = get_db()
    cur = conn.cursor()
    
    cur.execute("SELECT * FROM deployments WHERE deployment_id = ?", (deployment_id,))
    dep = cur.fetchone()
    if not dep:
        conn.close()
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found"}})
    
    if token_data["role"] == "team" and token_data["team_id"] != dep["team_id"]:
        conn.close()
        raise HTTPException(status_code=404, detail={"error": {"code": "not_found", "message": "Deployment not found for team"}})
    
    cur.execute("SELECT * FROM advisories WHERE advisory_id = ?", (advisory_id,))
    adv = cur.fetchone()
    if not adv:
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "not_exposed", "message": "Advisory not found"}})
    
    open_exposures = compute_open_exposures(as_of_day=day, deployment_filter=deployment_id)
    has_exposure = any(e["advisory_id"] == advisory_id for e in open_exposures)
    if not has_exposure:
        conn.close()
        raise HTTPException(status_code=409, detail={"error": {"code": "not_exposed", "message": "Deployment has no open exposure to advisory"}})
    
    log_request("/acceptances", body, day)
    
    cur.execute("INSERT INTO acceptances (deployment_id, advisory_id, from_day, until_day, day) VALUES (?, ?, ?, ?, ?)",
                (deployment_id, advisory_id, day, until_day, day))
    conn.commit()
    
    acceptance_id = cur.lastrowid
    cur.execute("SELECT * FROM acceptances WHERE acceptance_id = ?", (acceptance_id,))
    acc = cur.fetchone()
    conn.close()
    
    resp_content = {
        "acceptance": {
            "deployment_id": acc["deployment_id"],
            "advisory_id": acc["advisory_id"],
            "from_day": acc["from_day"],
            "until_day": acc["until_day"],
            "from": acc["from_day"],
            "until": acc["until_day"],
            "day": acc["day"]
        }
    }
    save_idempotency(token_data["token"], idempotency_key, "/acceptances", body, 201, resp_content)
    update_max_day_if_needed(day, 201)
    return JSONResponse(status_code=201, content=resp_content)

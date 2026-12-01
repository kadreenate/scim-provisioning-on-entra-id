"""
Acme Portal - a minimal SCIM 2.0 service provider for Microsoft Entra ID provisioning labs.

Run:
    pip install -r requirements.txt
    export SCIM_TOKEN="a-long-random-secret"
    uvicorn main:app --host 0.0.0.0 --port 8000

Entra Tenant URL:  https://<your-public-host>/scim/v2
Entra Secret Token: the value of SCIM_TOKEN
"""
import json
import os
import re
import sqlite3
import uuid
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse, Response

SCIM_TOKEN = os.environ.get("SCIM_TOKEN", "change-me")
DB_PATH = os.environ.get("DB_PATH", "acme.db")

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
ENT_SCHEMA = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"

# Maps Entra group names to Acme Portal roles (the "authorization" side of the app)
GROUP_ROLES = {"acme-admins": "admin", "acme-users": "standard"}

app = FastAPI(title="Acme Portal SCIM API")


# --------------------------------------------------------------------------- database
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    with db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                user_name TEXT UNIQUE COLLATE NOCASE NOT NULL,
                external_id TEXT,
                active INTEGER NOT NULL DEFAULT 1,
                data TEXT NOT NULL,
                created TEXT NOT NULL,
                last_modified TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS groups (
                id TEXT PRIMARY KEY,
                display_name TEXT UNIQUE COLLATE NOCASE NOT NULL,
                external_id TEXT,
                created TEXT NOT NULL,
                last_modified TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS group_members (
                group_id TEXT REFERENCES groups(id) ON DELETE CASCADE,
                user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
                PRIMARY KEY (group_id, user_id)
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT, method TEXT, path TEXT, status INTEGER
            );
            """
        )


init_db()


def now():
    return datetime.now(timezone.utc).isoformat()


# --------------------------------------------------------------------------- errors & auth
class ScimError(Exception):
    def __init__(self, status, detail, scim_type=None):
        self.status, self.detail, self.scim_type = status, detail, scim_type


@app.exception_handler(ScimError)
async def scim_error_handler(_, exc: ScimError):
    body = {"schemas": [ERROR_SCHEMA], "status": str(exc.status), "detail": exc.detail}
    if exc.scim_type:
        body["scimType"] = exc.scim_type
    return JSONResponse(body, status_code=exc.status, media_type="application/scim+json")


def require_token(request: Request):
    if request.headers.get("Authorization", "") != f"Bearer {SCIM_TOKEN}":
        raise ScimError(401, "Invalid or missing bearer token")


@app.middleware("http")
async def audit(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/scim"):
        with db() as conn:
            conn.execute(
                "INSERT INTO audit_log (ts, method, path, status) VALUES (?,?,?,?)",
                (now(), request.method, str(request.url.path) + ("?" + request.url.query if request.url.query else ""),
                 response.status_code),
            )
        print(f"[SCIM] {request.method} {request.url.path} -> {response.status_code}")
    return response


def scim(body, status=200):
    return JSONResponse(body, status_code=status, media_type="application/scim+json")


async def read_body(request: Request):
    body = await request.json()
    print(f"[SCIM BODY] {json.dumps(body)}")  # invaluable when debugging Entra's payloads
    return body


# --------------------------------------------------------------------------- helpers
def to_bool(v):
    # Entra has historically sent active as the string "False"/"True"
    if isinstance(v, str):
        return v.strip().lower() == "true"
    return bool(v)


def parse_filter(flt, allowed):
    """Supports the simple 'attr eq "value"' filters Entra uses."""
    if not flt:
        return None
    m = re.match(r'^\s*(\w+)\s+eq\s+"([^"]*)"\s*$', flt, re.IGNORECASE)
    if not m or m.group(1).lower() not in allowed:
        raise ScimError(400, f"Unsupported filter: {flt}", "invalidFilter")
    return allowed[m.group(1).lower()], m.group(2)


def set_attr(d, path, value):
    """Apply a SCIM attribute path (as Entra sends them) to a dict."""
    if path.lower().startswith(ENT_SCHEMA.lower()):
        sub = path[len(ENT_SCHEMA):].lstrip(":")
        ext = d.setdefault(ENT_SCHEMA, {})
        if sub:
            set_attr(ext, sub, value)
        elif isinstance(value, dict):
            ext.update(value)
        return
    m = re.match(r'^(\w+)\[(\w+)\s+eq\s+"([^"]*)"\]\.?(\w+)?$', path)
    if m:  # e.g. emails[type eq "work"].value
        attr, key, val, sub = m.groups()
        items = d.setdefault(attr, [])
        item = next((i for i in items if str(i.get(key, "")).lower() == val.lower()), None)
        if item is None:
            item = {key: val}
            items.append(item)
        if sub:
            item[sub] = value
        elif isinstance(value, dict):
            item.update(value)
        return
    parts = path.split(".")
    cur = d
    for p in parts[:-1]:
        cur = cur.setdefault(p, {})
    cur[parts[-1]] = value


def remove_attr(d, path):
    if path.lower().startswith(ENT_SCHEMA.lower()):
        sub = path[len(ENT_SCHEMA):].lstrip(":")
        if sub:
            d.get(ENT_SCHEMA, {}).pop(sub, None)
        else:
            d.pop(ENT_SCHEMA, None)
        return
    parts = path.split(".")
    cur = d
    for p in parts[:-1]:
        cur = cur.get(p, {})
    cur.pop(parts[-1], None)


# --------------------------------------------------------------------------- users
def user_resource(row, request):
    data = json.loads(row["data"])
    data.update(
        {
            "schemas": [USER_SCHEMA] + ([ENT_SCHEMA] if ENT_SCHEMA in data else []),
            "id": row["id"],
            "userName": row["user_name"],
            "active": bool(row["active"]),
            "meta": {
                "resourceType": "User",
                "created": row["created"],
                "lastModified": row["last_modified"],
                "location": f"{request.base_url}scim/v2/Users/{row['id']}",
            },
        }
    )
    if row["external_id"]:
        data["externalId"] = row["external_id"]
    return data


def clean_user_payload(body):
    data = {k: v for k, v in body.items() if k not in ("schemas", "id", "meta", "userName", "active", "externalId")}
    return data


def get_user_row(conn, user_id):
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        raise ScimError(404, f"User {user_id} not found")
    return row


@app.get("/scim/v2/Users", dependencies=[Depends(require_token)])
def list_users(request: Request, filter: str = None, startIndex: int = 1, count: int = 100):
    f = parse_filter(filter, {"username": "user_name", "externalid": "external_id"})
    with db() as conn:
        if f:
            rows = conn.execute(f"SELECT * FROM users WHERE {f[0]} = ? COLLATE NOCASE", (f[1],)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM users ORDER BY created").fetchall()
    page = rows[max(startIndex - 1, 0): max(startIndex - 1, 0) + count]
    return scim({"schemas": [LIST_SCHEMA], "totalResults": len(rows), "startIndex": startIndex,
                 "itemsPerPage": len(page), "Resources": [user_resource(r, request) for r in page]})


@app.post("/scim/v2/Users", dependencies=[Depends(require_token)])
async def create_user(request: Request):
    body = await read_body(request)
    if not body.get("userName"):
        raise ScimError(400, "userName is required", "invalidValue")
    ts, uid = now(), str(uuid.uuid4())
    with db() as conn:
        if conn.execute("SELECT 1 FROM users WHERE user_name = ?", (body["userName"],)).fetchone():
            raise ScimError(409, f"User {body['userName']} already exists", "uniqueness")
        conn.execute(
            "INSERT INTO users VALUES (?,?,?,?,?,?,?)",
            (uid, body["userName"], body.get("externalId"), int(to_bool(body.get("active", True))),
             json.dumps(clean_user_payload(body)), ts, ts),
        )
        row = get_user_row(conn, uid)
    return scim(user_resource(row, request), 201)


@app.get("/scim/v2/Users/{user_id}", dependencies=[Depends(require_token)])
def get_user(user_id: str, request: Request):
    with db() as conn:
        return scim(user_resource(get_user_row(conn, user_id), request))


@app.put("/scim/v2/Users/{user_id}", dependencies=[Depends(require_token)])
async def replace_user(user_id: str, request: Request):
    body = await read_body(request)
    with db() as conn:
        get_user_row(conn, user_id)
        conn.execute(
            "UPDATE users SET user_name=?, external_id=?, active=?, data=?, last_modified=? WHERE id=?",
            (body["userName"], body.get("externalId"), int(to_bool(body.get("active", True))),
             json.dumps(clean_user_payload(body)), now(), user_id),
        )
        return scim(user_resource(get_user_row(conn, user_id), request))


@app.patch("/scim/v2/Users/{user_id}", dependencies=[Depends(require_token)])
async def patch_user(user_id: str, request: Request):
    body = await read_body(request)
    with db() as conn:
        row = get_user_row(conn, user_id)
        data = json.loads(row["data"])
        # Bring the column-backed attributes into the working dict
        data["userName"], data["active"] = row["user_name"], bool(row["active"])
        if row["external_id"]:
            data["externalId"] = row["external_id"]

        for op in body.get("Operations", []):
            name, path, value = op.get("op", "").lower(), op.get("path"), op.get("value")
            if name == "remove" and path:
                remove_attr(data, path)
            elif name in ("add", "replace"):
                if path:
                    set_attr(data, path, value)
                elif isinstance(value, dict):  # path-less: {"active": false, "name.givenName": "x"}
                    for k, v in value.items():
                        set_attr(data, k, v)
            else:
                raise ScimError(400, f"Unsupported operation: {op}", "invalidSyntax")

        conn.execute(
            "UPDATE users SET user_name=?, external_id=?, active=?, data=?, last_modified=? WHERE id=?",
            (data["userName"], data.get("externalId"), int(to_bool(data.get("active", True))),
             json.dumps(clean_user_payload(data)), now(), user_id),
        )
        return scim(user_resource(get_user_row(conn, user_id), request))


@app.delete("/scim/v2/Users/{user_id}", dependencies=[Depends(require_token)])
def delete_user(user_id: str):
    with db() as conn:
        get_user_row(conn, user_id)
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    return Response(status_code=204)


# --------------------------------------------------------------------------- groups
def group_resource(conn, row, request, include_members=True):
    res = {
        "schemas": [GROUP_SCHEMA],
        "id": row["id"],
        "displayName": row["display_name"],
        "meta": {"resourceType": "Group", "created": row["created"], "lastModified": row["last_modified"],
                 "location": f"{request.base_url}scim/v2/Groups/{row['id']}"},
    }
    if row["external_id"]:
        res["externalId"] = row["external_id"]
    if include_members:
        members = conn.execute(
            "SELECT u.id, u.user_name FROM group_members gm JOIN users u ON u.id = gm.user_id WHERE gm.group_id = ?",
            (row["id"],),
        ).fetchall()
        res["members"] = [{"value": m["id"], "display": m["user_name"]} for m in members]
    return res


def get_group_row(conn, group_id):
    row = conn.execute("SELECT * FROM groups WHERE id = ?", (group_id,)).fetchone()
    if not row:
        raise ScimError(404, f"Group {group_id} not found")
    return row


def add_members(conn, group_id, members):
    for m in members or []:
        if conn.execute("SELECT 1 FROM users WHERE id = ?", (m["value"],)).fetchone():
            conn.execute("INSERT OR IGNORE INTO group_members VALUES (?,?)", (group_id, m["value"]))


@app.get("/scim/v2/Groups", dependencies=[Depends(require_token)])
def list_groups(request: Request, filter: str = None, excludedAttributes: str = "",
                startIndex: int = 1, count: int = 100):
    f = parse_filter(filter, {"displayname": "display_name", "externalid": "external_id"})
    include_members = "members" not in excludedAttributes
    with db() as conn:
        if f:
            rows = conn.execute(f"SELECT * FROM groups WHERE {f[0]} = ? COLLATE NOCASE", (f[1],)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM groups ORDER BY created").fetchall()
        page = rows[max(startIndex - 1, 0): max(startIndex - 1, 0) + count]
        resources = [group_resource(conn, r, request, include_members) for r in page]
    return scim({"schemas": [LIST_SCHEMA], "totalResults": len(rows), "startIndex": startIndex,
                 "itemsPerPage": len(page), "Resources": resources})


@app.post("/scim/v2/Groups", dependencies=[Depends(require_token)])
async def create_group(request: Request):
    body = await read_body(request)
    if not body.get("displayName"):
        raise ScimError(400, "displayName is required", "invalidValue")
    ts, gid = now(), str(uuid.uuid4())
    with db() as conn:
        if conn.execute("SELECT 1 FROM groups WHERE display_name = ?", (body["displayName"],)).fetchone():
            raise ScimError(409, f"Group {body['displayName']} already exists", "uniqueness")
        conn.execute("INSERT INTO groups VALUES (?,?,?,?,?)",
                     (gid, body["displayName"], body.get("externalId"), ts, ts))
        add_members(conn, gid, body.get("members"))
        return scim(group_resource(conn, get_group_row(conn, gid), request), 201)


@app.get("/scim/v2/Groups/{group_id}", dependencies=[Depends(require_token)])
def get_group(group_id: str, request: Request, excludedAttributes: str = ""):
    with db() as conn:
        return scim(group_resource(conn, get_group_row(conn, group_id), request,
                                   "members" not in excludedAttributes))


@app.patch("/scim/v2/Groups/{group_id}", dependencies=[Depends(require_token)])
async def patch_group(group_id: str, request: Request):
    body = await read_body(request)
    with db() as conn:
        get_group_row(conn, group_id)
        for op in body.get("Operations", []):
            name, path, value = op.get("op", "").lower(), (op.get("path") or ""), op.get("value")
            if path.lower() == "members" and name == "add":
                add_members(conn, group_id, value)
            elif path.lower() == "members" and name == "remove":
                for m in value or []:
                    conn.execute("DELETE FROM group_members WHERE group_id=? AND user_id=?", (group_id, m["value"]))
            elif path.lower() == "members" and name == "replace":
                conn.execute("DELETE FROM group_members WHERE group_id=?", (group_id,))
                add_members(conn, group_id, value)
            elif (m := re.match(r'^members\[value eq "([^"]+)"\]$', path, re.IGNORECASE)) and name == "remove":
                conn.execute("DELETE FROM group_members WHERE group_id=? AND user_id=?", (group_id, m.group(1)))
            elif name == "replace" and path.lower() == "displayname":
                conn.execute("UPDATE groups SET display_name=? WHERE id=?", (value, group_id))
            elif name == "replace" and not path and isinstance(value, dict) and "displayName" in value:
                conn.execute("UPDATE groups SET display_name=? WHERE id=?", (value["displayName"], group_id))
            elif name == "replace" and path.lower() == "externalid":
                conn.execute("UPDATE groups SET external_id=? WHERE id=?", (value, group_id))
            else:
                raise ScimError(400, f"Unsupported operation: {op}", "invalidSyntax")
        conn.execute("UPDATE groups SET last_modified=? WHERE id=?", (now(), group_id))
    return Response(status_code=204)


@app.delete("/scim/v2/Groups/{group_id}", dependencies=[Depends(require_token)])
def delete_group(group_id: str):
    with db() as conn:
        get_group_row(conn, group_id)
        conn.execute("DELETE FROM groups WHERE id = ?", (group_id,))
    return Response(status_code=204)


# --------------------------------------------------------------------------- discovery
@app.get("/scim/v2/ServiceProviderConfig")
def service_provider_config():
    return scim({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": {"supported": True},
        "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": True, "maxResults": 100},
        "changePassword": {"supported": False},
        "sort": {"supported": False},
        "etag": {"supported": False},
        "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Bearer Token",
                                   "description": "Static bearer token"}],
    })


# --------------------------------------------------------------------------- the "app" itself
@app.get("/app/access/{user_name}")
def check_access(user_name: str):
    """Demo authorization: what can this user do in Acme Portal right now?
    Shows provisioning driving access. Not protected - lab use only."""
    with db() as conn:
        u = conn.execute("SELECT * FROM users WHERE user_name = ?", (user_name,)).fetchone()
        if not u:
            return {"user": user_name, "access": "none", "reason": "not provisioned"}
        if not u["active"]:
            return {"user": user_name, "access": "none", "reason": "account disabled"}
        groups = [r["display_name"] for r in conn.execute(
            "SELECT g.display_name FROM group_members gm JOIN groups g ON g.id = gm.group_id WHERE gm.user_id = ?",
            (u["id"],))]
    roles = sorted({GROUP_ROLES[g.lower()] for g in groups if g.lower() in GROUP_ROLES})
    return {"user": user_name, "access": "granted" if roles else "none", "roles": roles, "groups": groups}


@app.get("/app/audit")
def audit_log(limit: int = 50):
    """Recent SCIM calls received from Entra. Not protected - lab use only."""
    with db() as conn:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]

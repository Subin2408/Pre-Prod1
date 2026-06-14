"""
PunchBoard — Production Hour Tracker
Flask + SQLite backend (deploy to Render.com or any Python host)

Break rules:
  Approved  = 60 min  (1 hr)
  Grace     = 60 min  (no extra grace — 60 min is the hard ceiling)
  Exceeded  = > 60 min

Production target = 8 hours (480 min)

Run locally:  python3 server.py
Deploy:       gunicorn server:app  (add gunicorn to requirements.txt)
"""

import sqlite3, hashlib, os, re, uuid
from datetime import datetime, timezone, timedelta
from functools import wraps
from flask import Flask, request, jsonify, send_from_directory, g

SECRET_KEY = os.environ.get("PUNCHBOARD_SECRET", "change-this-secret-in-production-env")
DB_PATH    = os.environ.get("DB_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "punchboard.db"))
PORT       = int(os.environ.get("PORT", 5000))

app = Flask(__name__, static_folder="static")

# ── DB ────────────────────────────────────────────────────────────────────────
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, detect_types=sqlite3.PARSE_DECLTYPES)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA journal_mode=WAL")
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close_db(e=None):
    db = g.pop("db", None)
    if db: db.close()

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id            TEXT PRIMARY KEY,
            username      TEXT UNIQUE NOT NULL,
            pw_hash       TEXT NOT NULL,
            name          TEXT NOT NULL,
            role          TEXT NOT NULL DEFAULT 'associate',
            must_reset_pw INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS punch_records (
            id      TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            date    TEXT NOT NULL,
            UNIQUE(user_id, date),
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS punch_events (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            record_id TEXT NOT NULL,
            type      TEXT NOT NULL,
            ts        INTEGER NOT NULL,
            FOREIGN KEY(record_id) REFERENCES punch_records(id)
        );
    """)
    # Seed admin — must_reset_pw=1 so admin sets own password on first login
    db.execute(
        "INSERT OR IGNORE INTO users(id,username,pw_hash,name,role,must_reset_pw) VALUES(?,?,?,?,?,?)",
        ("admin", "admin", hash_pw("admin123"), "Administrator", "admin", 1)
    )
    db.commit()
    db.close()

# ── Auth helpers ──────────────────────────────────────────────────────────────
def hash_pw(pw):
    return hashlib.sha256(pw.encode()).hexdigest()

def make_token(user_id, role, must_reset=False):
    import jwt
    payload = {
        "sub":        user_id,
        "role":       role,
        "must_reset": must_reset,
        "exp":        datetime.now(timezone.utc) + timedelta(hours=12),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")

def decode_token(token):
    import jwt
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
    except:
        return None

def require_auth(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        token   = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        payload = decode_token(token)
        if not payload:
            return jsonify({"error": "Unauthorized"}), 401
        g.user_id    = payload["sub"]
        g.user_role  = payload["role"]
        g.must_reset = payload.get("must_reset", False)
        return f(*args, **kwargs)
    return wrapper

def require_admin(f):
    @wraps(f)
    @require_auth
    def wrapper(*args, **kwargs):
        if g.user_role != "admin":
            return jsonify({"error": "Forbidden"}), 403
        return f(*args, **kwargs)
    return wrapper

# ── CORS ──────────────────────────────────────────────────────────────────────
ALLOWED_ORIGINS = os.environ.get("ALLOWED_ORIGINS", "*")

@app.after_request
def add_cors(r):
    r.headers["Access-Control-Allow-Origin"]  = ALLOWED_ORIGINS
    r.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    r.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
    return r

@app.route("/api/<path:p>", methods=["OPTIONS"])
def options_handler(p):
    return "", 204

# ── Auth routes ───────────────────────────────────────────────────────────────
@app.route("/api/login", methods=["POST"])
def login():
    data     = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lower()
    password = data.get("password") or ""
    if not username or not password:
        return jsonify({"error": "Username and password are required"}), 400
    row = get_db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not row or row["pw_hash"] != hash_pw(password):
        return jsonify({"error": "Invalid username or password"}), 401
    must_reset = bool(row["must_reset_pw"])
    token = make_token(row["id"], row["role"], must_reset)
    return jsonify({
        "token":      token,
        "must_reset": must_reset,
        "user": {
            "id":       row["id"],
            "name":     row["name"],
            "role":     row["role"],
            "username": row["username"],
        }
    })

@app.route("/api/change-password", methods=["POST"])
@require_auth
def change_own_password():
    """Any logged-in user can change their own password."""
    data        = request.get_json(silent=True) or {}
    current_pw  = data.get("current_password") or ""
    new_pw      = data.get("new_password") or ""
    if len(new_pw) < 6:
        return jsonify({"error": "New password must be at least 6 characters"}), 400
    db  = get_db()
    row = db.execute("SELECT pw_hash FROM users WHERE id=?", (g.user_id,)).fetchone()
    if not row:
        return jsonify({"error": "User not found"}), 404
    # If this is a forced reset, skip current password check
    if not g.must_reset and row["pw_hash"] != hash_pw(current_pw):
        return jsonify({"error": "Current password is incorrect"}), 401
    db.execute(
        "UPDATE users SET pw_hash=?, must_reset_pw=0 WHERE id=?",
        (hash_pw(new_pw), g.user_id)
    )
    db.commit()
    # Issue a fresh token with must_reset=False
    user = db.execute("SELECT role FROM users WHERE id=?", (g.user_id,)).fetchone()
    new_token = make_token(g.user_id, user["role"], False)
    return jsonify({"ok": True, "token": new_token})

@app.route("/api/me")
@require_auth
def me():
    row = get_db().execute(
        "SELECT id,username,name,role,must_reset_pw FROM users WHERE id=?", (g.user_id,)
    ).fetchone()
    if not row:
        return jsonify({"error": "Not found"}), 404
    return jsonify(dict(row))

# ── Punch helpers ─────────────────────────────────────────────────────────────
def today_str():
    return datetime.now().strftime("%Y-%m-%d")

def get_or_create_record(db, user_id, date):
    rec_id = f"{user_id}_{date}"
    db.execute(
        "INSERT OR IGNORE INTO punch_records(id,user_id,date) VALUES(?,?,?)",
        (rec_id, user_id, date)
    )
    db.commit()
    return rec_id

def build_record(db, user_id, date):
    row = db.execute(
        "SELECT id,user_id,date FROM punch_records WHERE user_id=? AND date=?",
        (user_id, date)
    ).fetchone()
    if not row:
        return None
    events = db.execute(
        "SELECT type,ts FROM punch_events WHERE record_id=? ORDER BY ts ASC",
        (row["id"],)
    ).fetchall()
    return {
        "id":     row["id"],
        "userId": row["user_id"],
        "date":   row["date"],
        "events": [{"type": e["type"], "ts": e["ts"]} for e in events]
    }

# ── Punch routes ──────────────────────────────────────────────────────────────
@app.route("/api/punch", methods=["POST"])
@require_auth
def punch():
    if g.must_reset:
        return jsonify({"error": "Please reset your password before punching"}), 403
    etype = (request.get_json(silent=True) or {}).get("type")
    if etype not in ("in", "out", "break", "back"):
        return jsonify({"error": "Invalid punch type"}), 400
    ts  = int(datetime.now(timezone.utc).timestamp() * 1000)
    db  = get_db()
    rid = get_or_create_record(db, g.user_id, today_str())
    db.execute("INSERT INTO punch_events(record_id,type,ts) VALUES(?,?,?)", (rid, etype, ts))
    db.commit()
    return jsonify(build_record(db, g.user_id, today_str()))

@app.route("/api/today")
@require_auth
def today():
    db  = get_db()
    rec = build_record(db, g.user_id, today_str())
    return jsonify(rec or {"userId": g.user_id, "date": today_str(), "events": []})

@app.route("/api/history/<user_id>")
@require_auth
def history(user_id):
    if g.user_role != "admin" and g.user_id != user_id:
        return jsonify({"error": "Forbidden"}), 403
    month = request.args.get("month", today_str()[:7])
    db    = get_db()
    rows  = db.execute(
        "SELECT id,user_id,date FROM punch_records WHERE user_id=? AND date LIKE ? ORDER BY date DESC",
        (user_id, f"{month}%")
    ).fetchall()
    result = []
    for row in rows:
        events = db.execute(
            "SELECT type,ts FROM punch_events WHERE record_id=? ORDER BY ts ASC",
            (row["id"],)
        ).fetchall()
        result.append({
            "id": row["id"], "userId": row["user_id"], "date": row["date"],
            "events": [{"type": e["type"], "ts": e["ts"]} for e in events]
        })
    return jsonify(result)

@app.route("/api/break-trend/<user_id>")
@require_auth
def break_trend(user_id):
    if g.user_role != "admin" and g.user_id != user_id:
        return jsonify({"error": "Forbidden"}), 403
    month = request.args.get("month", today_str()[:7])
    db    = get_db()
    rows  = db.execute(
        "SELECT id,date FROM punch_records WHERE user_id=? AND date LIKE ? ORDER BY date ASC",
        (user_id, f"{month}%")
    ).fetchall()
    result = []
    for row in rows:
        events = db.execute(
            "SELECT type,ts FROM punch_events WHERE record_id=? ORDER BY ts ASC",
            (row["id"],)
        ).fetchall()
        result.append({
            "date":   row["date"],
            "events": [{"type": e["type"], "ts": e["ts"]} for e in events]
        })
    return jsonify(result)

# ── Admin routes ──────────────────────────────────────────────────────────────
@app.route("/api/admin/associates")
@require_admin
def list_associates():
    rows = get_db().execute(
        "SELECT id,username,name,role,must_reset_pw FROM users WHERE role='associate' ORDER BY name"
    ).fetchall()
    return jsonify([dict(r) for r in rows])

@app.route("/api/admin/associates", methods=["POST"])
@require_admin
def add_associate():
    data     = request.get_json(silent=True) or {}
    name     = (data.get("name") or "").strip()
    username = (data.get("username") or "").strip().lower()
    password = data.get("password") or ""
    if not name or not username or not password:
        return jsonify({"error": "All fields required"}), 400
    if not re.match(r'^[a-z0-9._-]{3,32}$', username):
        return jsonify({"error": "Username: 3–32 chars, lowercase letters/digits/._-"}), 400
    if len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters"}), 400
    uid = "u_" + uuid.uuid4().hex[:8]
    try:
        get_db().execute(
            "INSERT INTO users(id,username,pw_hash,name,role,must_reset_pw) VALUES(?,?,?,?,?,?)",
            (uid, username, hash_pw(password), name, "associate", 0)
        )
        get_db().commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "Username already exists"}), 409
    return jsonify({"id": uid, "username": username, "name": name, "role": "associate", "must_reset_pw": 0}), 201

@app.route("/api/admin/associates/<user_id>", methods=["DELETE"])
@require_admin
def remove_associate(user_id):
    get_db().execute("DELETE FROM users WHERE id=? AND role='associate'", (user_id,))
    get_db().commit()
    return jsonify({"ok": True})

@app.route("/api/admin/reset-password", methods=["POST"])
@require_admin
def admin_reset_password():
    """Admin resets another user's password and flags must_reset_pw=1."""
    data    = request.get_json(silent=True) or {}
    user_id = data.get("userId")
    new_pw  = data.get("password") or ""
    if not user_id or len(new_pw) < 6:
        return jsonify({"error": "userId and password (min 6 chars) required"}), 400
    db = get_db()
    db.execute(
        "UPDATE users SET pw_hash=?, must_reset_pw=1 WHERE id=?",
        (hash_pw(new_pw), user_id)
    )
    db.commit()
    return jsonify({"ok": True})

@app.route("/api/admin/today")
@require_admin
def admin_today():
    db     = get_db()
    date   = today_str()
    assocs = db.execute("SELECT id,username,name FROM users WHERE role='associate'").fetchall()
    result = []
    for a in assocs:
        rec = build_record(db, a["id"], date)
        result.append({
            "user":   {"id": a["id"], "username": a["username"], "name": a["name"]},
            "record": rec or {"userId": a["id"], "date": date, "events": []}
        })
    return jsonify(result)

@app.route("/api/admin/month")
@require_admin
def admin_month():
    month  = request.args.get("month", today_str()[:7])
    db     = get_db()
    assocs = db.execute("SELECT id,username,name FROM users WHERE role='associate'").fetchall()
    result = []
    for a in assocs:
        rows = db.execute(
            "SELECT id,user_id,date FROM punch_records WHERE user_id=? AND date LIKE ? ORDER BY date ASC",
            (a["id"], f"{month}%")
        ).fetchall()
        records = []
        for row in rows:
            events = db.execute(
                "SELECT type,ts FROM punch_events WHERE record_id=? ORDER BY ts ASC",
                (row["id"],)
            ).fetchall()
            records.append({
                "id": row["id"], "userId": row["user_id"], "date": row["date"],
                "events": [{"type": e["type"], "ts": e["ts"]} for e in events]
            })
        result.append({
            "user":    {"id": a["id"], "username": a["username"], "name": a["name"]},
            "records": records
        })
    return jsonify(result)

@app.route("/api/admin/break-trends")
@require_admin
def admin_break_trends():
    month  = request.args.get("month", today_str()[:7])
    db     = get_db()
    assocs = db.execute("SELECT id,username,name FROM users WHERE role='associate'").fetchall()
    result = []
    for a in assocs:
        rows = db.execute(
            "SELECT id,date FROM punch_records WHERE user_id=? AND date LIKE ? ORDER BY date ASC",
            (a["id"], f"{month}%")
        ).fetchall()
        daily = []
        for row in rows:
            events = db.execute(
                "SELECT type,ts FROM punch_events WHERE record_id=? ORDER BY ts ASC",
                (row["id"],)
            ).fetchall()
            daily.append({
                "date":   row["date"],
                "events": [{"type": e["type"], "ts": e["ts"]} for e in events]
            })
        result.append({
            "user":  {"id": a["id"], "username": a["username"], "name": a["name"]},
            "daily": daily
        })
    return jsonify(result)

# ── Frontend (local dev only — Netlify serves static separately) ──────────────
@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def serve(path):
    if os.path.exists(app.static_folder):
        return send_from_directory("static", "index.html")
    return jsonify({"status": "PunchBoard API running"}), 200

# ── Entry point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    init_db()
    print(f"""
╔══════════════════════════════════════════╗
║      PunchBoard — Server Starting        ║
╠══════════════════════════════════════════╣
║  URL  : http://localhost:{PORT}             ║
║  Break: 60 min hard limit                ║
║  Prod : 8 hr target                      ║
║  Admin: admin / admin123 (must reset)    ║
╚══════════════════════════════════════════╝
""")
    app.run(host="0.0.0.0", port=PORT, debug=False)

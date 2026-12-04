import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path
from urllib.parse import urlsplit

import qrcode
from qrcode.image.svg import SvgPathImage

from flask import Flask, abort, jsonify, render_template, request, send_file, session, url_for
from flask.sessions import SecureCookieSessionInterface
from itsdangerous import BadSignature, URLSafeTimedSerializer

import gif_provider
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from attachment_policy import (
    MAX_FILE_BYTES, PENDING, POLICY_VERSION, UNVERIFIED, download_allowed, verdict,
)
from model_utils import SUPPORTED_TYPES, analyze_link, inspect_bytes, model_version, scan_type, validate_ordinary_bytes
from ordinary_formats import CONTENT_TYPES, MEDIA_TYPES

BASE_DIR = Path(__file__).resolve().parent
DEMO_USERS = (
    ("alice", "Alice", "+12025550101", "A", "alice-local-demo"),
    ("bob", "Bob", "+12025550102", "B", "bob-local-demo"),
)
SESSION_AGE = 12 * 60 * 60
PAIRING_AGE = 120
CHAT_URL = re.compile(r'https?://[^\s<>]+', re.IGNORECASE)
# Keep the old NOT NULL column safe even if an older reader opens the database.
DURABLE_EXPIRY = 253402300799  # 9999-12-31 UTC
ATTACHMENT_UNAVAILABLE = "Attachment unavailable. Ask the sender to resend."
RETRY_DELAY = 5
MAX_UPLOAD_BYTES = 128 * 1024 * 1024
MAX_ATTACHMENTS = 256
MAX_SCAN_CACHE = 1000
MAX_AUDIT_EVENTS = 5000
MAX_JOBS = 4
executor = ThreadPoolExecutor(max_workers=MAX_JOBS)
scan_jobs = {}
scan_lock = threading.RLock()
scan_slots = threading.BoundedSemaphore(MAX_JOBS)

class BankSentrySessionInterface(SecureCookieSessionInterface):
    def get_cookie_name(self, app):
        name = super().get_cookie_name(app)
        host, separator, port = request.host.rpartition(":")
        # Cookies have no port boundary. Only split loopback development origins.
        if separator and host in {"127.0.0.1", "localhost", "[::1]"} and port.isascii() and port.isdecimal():
            return f"{name}_{port}"
        return name


app = Flask(__name__)
app.session_interface = BankSentrySessionInterface()
app.config.update(
    DATABASE=os.environ.get("BANKSENTRY_DATABASE", str(Path(app.instance_path) / "banksentry.db")),
    UPLOAD_FOLDER=os.environ.get("BANKSENTRY_UPLOAD_FOLDER", str(Path(app.instance_path) / "attachments")),
    GIF_CATALOG=os.environ.get("BANKSENTRY_GIF_CATALOG"),
    KLIPY_APP_KEY=os.environ.get("BANKSENTRY_KLIPY_APP_KEY", ""),
    ATTACHMENT_RETENTION_HOURS=int(os.environ.get("BANKSENTRY_ATTACHMENT_RETENTION_HOURS", "0")),
    MAX_CONTENT_LENGTH=MAX_FILE_BYTES + 64 * 1024,
    SESSION_COOKIE_NAME="banksentry_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("BANKSENTRY_HTTPS") == "1",
    DEMO_MODE=os.environ.get("BANKSENTRY_DEMO", "1") == "1",
)
if not 0 <= app.config["ATTACHMENT_RETENTION_HOURS"] <= 876000:
    raise ValueError("BANKSENTRY_ATTACHMENT_RETENTION_HOURS must be between 0 and 876000")
secret = os.environ.get("BANKSENTRY_SECRET", "")
if not app.config["DEMO_MODE"] and (len(secret) < 32 or not app.config["SESSION_COOKIE_SECURE"]):
    raise RuntimeError("Deployment requires BANKSENTRY_SECRET and BANKSENTRY_HTTPS=1")
app.secret_key = secret or secrets.token_bytes(32)


def credentials():
    result = {}
    for login, _, _, _, demo_password in DEMO_USERS:
        password = demo_password if app.config["DEMO_MODE"] else os.environ.get(f"BANKSENTRY_{login.upper()}_PASSWORD", "")
        if not app.config["DEMO_MODE"] and (len(password) < 16 or password == demo_password):
            raise RuntimeError("Deployment requires distinct non-demo passwords of at least 16 characters")
        result[login] = generate_password_hash(password)
    return result


password_hashes = credentials()
dummy_hash = generate_password_hash(secrets.token_urlsafe(32))
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, phone TEXT UNIQUE NOT NULL, avatar TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS account_credentials (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    username TEXT NOT NULL COLLATE NOCASE UNIQUE CHECK (username NOT IN ('alice', 'bob')),
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS contacts (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, phone TEXT NOT NULL,
    status TEXT NOT NULL, avatar TEXT NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY, chat_id TEXT NOT NULL, sender_phone TEXT, recipient_phone TEXT,
    owner_id TEXT, type TEXT NOT NULL, body TEXT NOT NULL, attachment_json TEXT,
    blocked INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_participants ON messages(sender_phone, recipient_phone);
CREATE INDEX IF NOT EXISTS idx_messages_chat ON messages(chat_id);
CREATE TABLE IF NOT EXISTS message_user_state (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    hidden INTEGER NOT NULL DEFAULT 0,
    saved INTEGER NOT NULL DEFAULT 0,
    reaction TEXT,
    PRIMARY KEY(user_id, message_id)
);
CREATE INDEX IF NOT EXISTS idx_message_user_state_message ON message_user_state(message_id);
CREATE TABLE IF NOT EXISTS message_replies (
    message_id TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    target_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS web_sessions (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at REAL NOT NULL, expires_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_web_sessions_user ON web_sessions(user_id);
CREATE TABLE IF NOT EXISTS device_links (
    token TEXT PRIMARY KEY,
    browser_hash TEXT NOT NULL,
    username TEXT NOT NULL,
    expires_at REAL NOT NULL,
    approved_user_id TEXT REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS attachments (
    id TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    filename TEXT NOT NULL, size INTEGER NOT NULL, expires_at REAL NOT NULL, removed_at REAL, retention_until REAL
);
CREATE INDEX IF NOT EXISTS idx_attachments_active_expiry ON attachments(expires_at) WHERE removed_at IS NULL;
CREATE TABLE IF NOT EXISTS attachment_scans (
    attachment_id TEXT PRIMARY KEY REFERENCES attachments(id) ON DELETE CASCADE,
    digest TEXT NOT NULL, scan_type TEXT NOT NULL, policy TEXT NOT NULL, model TEXT NOT NULL,
    checked_at REAL NOT NULL, result TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS verdict_cache (
    digest TEXT NOT NULL, scan_type TEXT NOT NULL, policy TEXT NOT NULL, model TEXT NOT NULL,
    checked_at REAL NOT NULL, result TEXT NOT NULL,
    PRIMARY KEY(digest, scan_type, policy, model)
);
CREATE TABLE IF NOT EXISTS attachment_audit (
    id INTEGER PRIMARY KEY, attachment_id TEXT NOT NULL REFERENCES attachments(id) ON DELETE CASCADE,
    event TEXT NOT NULL, timestamp REAL NOT NULL, digest TEXT, scan_type TEXT NOT NULL,
    policy TEXT NOT NULL, model TEXT NOT NULL, outcome TEXT NOT NULL, evidence TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attachment_audit_id ON attachment_audit(attachment_id, id);
"""


@contextmanager
def get_db():
    connection = sqlite3.connect(app.config["DATABASE"], timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def initialize_database():
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)
    with get_db() as connection:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.executescript(SCHEMA)
        connection.execute("BEGIN IMMEDIATE")
        for login, name, phone, avatar, _ in DEMO_USERS:
            account_id = f"banksentry:{login}"
            connection.execute("INSERT OR IGNORE INTO users VALUES (?, ?, ?, ?)", (account_id, name, phone, avatar))
            existing = connection.execute("SELECT phone FROM users WHERE id = ?", (account_id,)).fetchone()
            if not existing or existing["phone"] != phone:
                raise RuntimeError("Seeded account conflicts with existing data; configure a separate demo database")
        for login, name, phone, avatar, _ in DEMO_USERS:
            other = "bob" if login == "alice" else "alice"
            connection.execute(
                "INSERT OR IGNORE INTO contacts VALUES (?, ?, ?, ?, ?, ?)",
                (f"seed:{other}:{login}", f"banksentry:{other}", name, phone, "seeded account", avatar),
            )

        migrate_attachment_retention(connection)
        cleanup_uploads(connection, sweep_orphans=True)


def current_user():
    device_id = session.get("device_id")
    if not device_id:
        return None
    with get_db() as connection:
        row = connection.execute(
            """SELECT users.*, account_credentials.username FROM web_sessions
               JOIN users ON web_sessions.user_id = users.id
               LEFT JOIN account_credentials ON account_credentials.user_id = users.id
               WHERE web_sessions.id = ? AND expires_at > ?""",
            (device_id, time.time()),
        ).fetchone()
    return public_account(row) if row else None


def csrf_token():
    return session.setdefault("csrf_token", secrets.token_urlsafe(32))


AUTH_FORM_ENDPOINTS = {"auth_login", "auth_register"}
AUTH_FORM_AGE = 600


def auth_form_signer():
    return URLSafeTimedSerializer(app.secret_key, salt="banksentry-auth-form")


def auth_form_cookie(nonce):
    return app.session_interface.get_cookie_name(app) + "_form_" + nonce


@app.get("/api/auth/form-token")
def api_auth_form_token():
    # Each issued proof has its own cookie so parallel tabs cannot replace it.
    nonce = secrets.token_hex(16)
    token = auth_form_signer().dumps(nonce)
    response = jsonify(form_token=token)
    response.set_cookie(auth_form_cookie(nonce), token, max_age=AUTH_FORM_AGE,
                        path="/api/auth", httponly=True, samesite="Strict",
                        secure=app.config["SESSION_COOKIE_SECURE"])
    return response


def valid_auth_form(token):
    if len(token) > 256:
        return False
    try:
        nonce = auth_form_signer().loads(token, max_age=AUTH_FORM_AGE)
    except BadSignature:
        return False
    if not isinstance(nonce, str) or not re.fullmatch(r"[a-f0-9]{32}", nonce):
        return False
    expected = request.cookies.get(auth_form_cookie(nonce), "")
    return hmac.compare_digest(token.encode(), expected.encode())


@app.before_request
def enforce_csrf():
    if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return
    auth_form = request.endpoint in AUTH_FORM_ENDPOINTS
    same_origin = request.headers.get("Origin") == request.host_url.rstrip("/")
    proof = request.headers.get("X-Auth-CSRF-Token") if auth_form else None
    if proof:
        if same_origin and valid_auth_form(proof):
            return
    else:
        supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token") or ""
        expected = session.get("csrf_token", "")
        if expected and hmac.compare_digest(supplied.encode(), expected.encode()):
            return
    if auth_form and same_origin and (proof or request.headers.get("X-CSRF-Token")):
        return jsonify(code="stale_csrf", error="The form session changed."), 403
    return jsonify(error="CSRF validation failed."), 403


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    if request.path.startswith(("/api/", "/scan")) or request.path == "/" or request.path.startswith("/link/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(Exception)
def handle_error(error):
    if isinstance(error, HTTPException):
        if request.path.startswith("/api/"):
            return jsonify(error=error.description), error.code
        return error
    app.logger.error("BankSentry request failed (%s)", type(error).__name__)
    return jsonify(error="The request could not be completed safely."), 500


@app.get("/")
@app.get("/link/<token>")
def index(token=None):
    response = app.make_response(render_template(
        "index.html", demo_mode=app.config["DEMO_MODE"], pairing_token=token,
        max_upload_mib=MAX_FILE_BYTES // (1024 * 1024),
        file_accept=",".join(SUPPORTED_TYPES),
        gallery_accept=",".join(ext for ext, kind in SUPPORTED_TYPES.items() if MEDIA_TYPES.get(kind, "").startswith(("image/", "video/"))),
        audio_accept=",".join(ext for ext, kind in SUPPORTED_TYPES.items() if MEDIA_TYPES.get(kind, "").startswith("audio/")),
    ))
    if token:
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
    return response


def configured_gifs():
    config = app.config["GIF_CATALOG"]
    if not config:
        return None
    manifest = Path(config).resolve()
    try:
        with manifest.open("rb") as stream:
            data = stream.read(256 * 1024 + 1)
        if len(data) > 256 * 1024:
            raise ValueError
        catalog = json.loads(data)
    except (OSError, ValueError):
        abort(503, description="The configured GIF catalog is unavailable.")
    if not isinstance(catalog, list) or len(catalog) > 250:
        abort(503, description="The configured GIF catalog is unavailable.")
    result = {}
    for item in catalog:
        if not isinstance(item, dict):
            continue
        file = item.get("file")
        if not isinstance(file, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}\.gif", file):
            continue
        path = manifest.parent / file
        labels = [item.get(field) for field in ("name", "keywords", "attribution")]
        if (path.is_symlink() or not path.is_file()
                or not all(isinstance(label, str) and 0 < len(label.strip()) <= 200 for label in labels)):
            continue
        result[file] = (path, *labels)
    return result


@app.get("/api/gifs")
def api_gifs():
    user = current_user()
    if not user:
        abort(401)
    query = request.args.get("q", "")[:100].strip()
    offset = request.args.get("offset", default=0, type=int)
    if not 0 <= offset <= 250:
        abort(400)
    key = app.config["KLIPY_APP_KEY"]
    if key:
        if offset % gif_provider.PAGE_SIZE:
            abort(400)
        try:
            items, next_offset = gif_provider.search(key, user["id"], query, offset)
        except (OSError, ValueError):
            return jsonify(code="gif_provider_unavailable", error="KLIPY is unavailable.", source="klipy"), 503
        return jsonify(configured=True, source="klipy", items=items, next_offset=next_offset)
    catalog = configured_gifs()
    if catalog is None:
        return jsonify(configured=False, source="local", items=[], next_offset=None)
    query = query.casefold().split()
    items = [
        {"file": file, "name": name, "attribution": credit, "url": url_for("api_gif", filename=file)}
        for file, (_, name, keywords, credit) in catalog.items()
        if all(word in (name + " " + keywords).casefold() for word in query)
    ]
    end = offset + 4
    return jsonify(configured=True, source="catalog", items=items[offset:end], next_offset=end if end < len(items) else None)


@app.get("/api/gifs/<filename>")
def api_gif(filename):
    if not current_user():
        abort(401)
    item = (configured_gifs() or {}).get(filename)
    if item is None:
        abort(404)
    try:
        with item[0].open("rb") as stream:
            data = stream.read(MAX_FILE_BYTES + 1)
    except OSError:
        abort(404)
    if len(data) > MAX_FILE_BYTES or not data.startswith((b"GIF87a", b"GIF89a")):
        abort(404)
    return send_file(BytesIO(data), mimetype="image/gif")


@app.get("/health")
def health():
    return jsonify(status="ok")


@app.get("/api/session")
def api_session():
    user = current_user()
    token = session.get("csrf_token") if request.args.get("passive") == "1" and not user else csrf_token()
    return jsonify(authenticated=bool(user), user=user, csrf_token=token)


def json_object():
    payload = request.get_json(silent=True)
    return payload if isinstance(payload, dict) else {}


def normalize_username(value):
    if not isinstance(value, str):
        return None
    name = value.strip()
    return name.lower() if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{2,31}", name) else None


def public_account(row):
    user = {key: row[key] for key in ("id", "name", "phone", "avatar")}
    seeded_name = user["id"].removeprefix("banksentry:")
    seeded = user["id"] == f"banksentry:{seeded_name}" and seeded_name in password_hashes
    user["username"] = seeded_name if seeded else row["username"]
    user["demo"] = seeded and app.config["DEMO_MODE"]
    return user


@app.post("/api/auth/register")
def auth_register():
    if current_user():
        return jsonify(error="Sign out before creating another account."), 409
    payload = json_object()
    name = payload.get("name")
    username = normalize_username(payload.get("username"))
    password = payload.get("password")
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 80 or not name.strip().isprintable():
        return jsonify(error="Enter a display name of 1 to 80 printable characters."), 400
    if not username:
        return jsonify(error="Use 3 to 32 characters for your username. Start with a letter or number and use only letters, numbers, dots, underscores, or hyphens."), 400
    if not isinstance(password, str) or not 12 <= len(password) <= 256 or not password.strip():
        return jsonify(error="Use a password of 12 to 256 characters."), 400
    if username in password_hashes:
        return jsonify(error="That username is already taken."), 409

    account_id = uuid.uuid4().hex
    name = name.strip()
    avatar = "".join(part[0] for part in name.split()[:2]).upper()
    hashed = generate_password_hash(password)
    try:
        with get_db() as connection:
            # Existing phone columns carry participant keys. New accounts use an opaque key.
            connection.execute("INSERT INTO users VALUES (?, ?, ?, ?)", (account_id, name, f"account:{account_id}", avatar))
            connection.execute("INSERT INTO account_credentials VALUES (?, ?, ?)", (account_id, username, hashed))
    except sqlite3.IntegrityError as error:
        if str(error) != "UNIQUE constraint failed: account_credentials.username":
            raise
        return jsonify(error="That username is already taken."), 409
    return jsonify(username=username, message="Account created. Sign in with your new username."), 201


def account_by_username(connection, username):
    if username in password_hashes:
        row = connection.execute(
            "SELECT users.*, NULL AS username FROM users WHERE id = ?", (f"banksentry:{username}",)
        ).fetchone()
        return row, password_hashes[username]
    row = connection.execute(
        """SELECT users.*, account_credentials.username, account_credentials.password_hash
           FROM account_credentials JOIN users ON users.id = account_credentials.user_id
           WHERE account_credentials.username = ?""", (username,)
    ).fetchone()
    return (row, row["password_hash"]) if row else (None, dummy_hash)


@app.post("/api/auth/login")
def auth_login():
    payload = json_object()
    login, password = normalize_username(payload.get("username")), payload.get("password")
    if not login or not isinstance(password, str) or len(password) > 256:
        return jsonify(error="Invalid account credentials."), 401
    with get_db() as connection:
        row, hashed = account_by_username(connection, login)
    if not check_password_hash(hashed, password) or not row:
        return jsonify(error="Invalid account credentials."), 401
    user = public_account(row)
    with get_db() as connection:
        device_id = create_session(connection, user["id"])
    return session_response(user, device_id)


def create_session(connection, user_id):
    now = time.time()
    device_id = secrets.token_urlsafe(32)
    connection.execute("DELETE FROM web_sessions WHERE expires_at <= ? OR id = ?", (now, session.get("device_id")))
    connection.execute(
        "INSERT INTO web_sessions VALUES (?, ?, ?, ?)", (device_id, user_id, now, now + SESSION_AGE)
    )
    return device_id


def session_response(user, device_id):
    session.clear()
    session["device_id"] = device_id
    return jsonify(authenticated=True, user=user, csrf_token=csrf_token())


@app.post("/api/device-links")
def begin_device_link():
    if current_user():
        abort(409, description="Sign out to link this browser.")
    username = normalize_username(json_object().get("username"))
    if not username:
        abort(400, description="Enter the username of the account to link.")
    origin = os.environ.get("BANKSENTRY_PAIRING_ORIGIN") or request.host_url.rstrip("/")
    try:
        url = urlsplit(origin)
        if (url.scheme not in {"http", "https"} or not url.hostname or url.username is not None
                or url.path not in {"", "/"} or url.query or url.fragment
                or (app.config["SESSION_COOKIE_SECURE"] and url.scheme != "https")):
            raise ValueError
    except ValueError:
        abort(400, description="Configure a valid BankSentry pairing origin.")
    browser = session.setdefault("device_link_browser", secrets.token_urlsafe(32))
    browser_hash = hashlib.sha256(browser.encode()).hexdigest()
    secret = secrets.token_urlsafe(32)
    now = time.time()
    expires_at = now + PAIRING_AGE
    with get_db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute("DELETE FROM device_links WHERE expires_at <= ? OR browser_hash = ?", (now, browser_hash))
        if connection.execute("SELECT COUNT(*) FROM device_links").fetchone()[0] >= 1000:
            abort(429, description="Too many device link requests. Try again shortly.")
        connection.execute("INSERT INTO device_links VALUES (?, ?, ?, ?, NULL)",
                           (secret, browser_hash, username, expires_at))
    link = origin.rstrip("/") + "/link/" + secret
    image = BytesIO()
    qrcode.make(link, image_factory=SvgPathImage).save(image)
    return jsonify(token=secret, url=link, qr=base64.b64encode(image.getvalue()).decode("ascii"),
                   expires_in=PAIRING_AGE), 201


@app.post("/api/device-links/<token>/approve")
def approve_device_link(token):
    user = current_user()
    if not user:
        abort(401, description="Sign in on this device before approving.")
    with get_db() as connection:
        result = connection.execute(
            """UPDATE device_links SET approved_user_id = ?
               WHERE token = ? AND username = ? AND expires_at > ? AND approved_user_id IS NULL""",
            (user["id"], token, user["username"], time.time()),
        )
    if not result.rowcount:
        abort(409, description="This request expired, was already used, or belongs to another account.")
    return jsonify(message="Device approved. Return to the requesting browser.")


@app.post("/api/device-links/<token>/claim")
def claim_device_link(token):
    browser = session.get("device_link_browser")
    if not browser or current_user():
        abort(404, description="No active link request in this browser.")
    browser_hash = hashlib.sha256(browser.encode()).hexdigest()
    with get_db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        link = connection.execute(
            "SELECT approved_user_id FROM device_links WHERE token = ? AND browser_hash = ? AND expires_at > ?",
            (token, browser_hash, time.time()),
        ).fetchone()
        if not link:
            abort(404, description="This link request expired or has already been used.")
        if not link["approved_user_id"]:
            return jsonify(pending=True), 202
        row = connection.execute(
            """SELECT users.*, account_credentials.username FROM users
               LEFT JOIN account_credentials ON account_credentials.user_id = users.id WHERE users.id = ?""",
            (link["approved_user_id"],),
        ).fetchone()
        user = public_account(row)
        connection.execute("DELETE FROM device_links WHERE token = ?", (token,))
        device_id = create_session(connection, user["id"])
    return session_response(user, device_id)


@app.post("/api/auth/logout")
def auth_logout():
    with get_db() as connection:
        connection.execute("DELETE FROM web_sessions WHERE id = ?", (session.get("device_id"),))
    session.clear()
    return jsonify(authenticated=False)


@app.get("/api/devices")
def api_devices():
    user = current_user()
    if not user:
        abort(401)
    with get_db() as connection:
        rows = connection.execute(
            "SELECT id, created_at FROM web_sessions WHERE user_id = ? AND expires_at > ? ORDER BY created_at",
            (user["id"], time.time()),
        ).fetchall()
    return jsonify([
        {"id": hashlib.sha256(row["id"].encode()).hexdigest(), "name": "Browser session",
         "last_seen": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(row["created_at"])),
         "current": row["id"] == session["device_id"]}
        for row in rows
    ])


@app.delete("/api/devices/<device_id>")
def api_revoke_device(device_id):
    user = current_user()
    if not user:
        abort(401)
    with get_db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        rows = connection.execute("SELECT id FROM web_sessions WHERE user_id = ?", (user["id"],)).fetchall()
        target = next((row["id"] for row in rows if hashlib.sha256(row["id"].encode()).hexdigest() == device_id), None)
        if target is None:
            abort(404)
        if target == session["device_id"]:
            return jsonify(error="Use Sign out to remove this browser session."), 400
        connection.execute("DELETE FROM web_sessions WHERE id = ?", (target,))
    return jsonify(revoked=True)


def attachment_path(attachment_id):
    return Path(app.config["UPLOAD_FOLDER"]) / f"banksentry-{attachment_id}.bin"


def attachment_storage_paths(attachment_id):
    # Both layouts used the same exact ID from the attachments table.
    primary = attachment_path(attachment_id)
    return primary, primary.with_name(f"{attachment_id}.bin")


def read_attachment(attachment_id):
    for path in attachment_storage_paths(attachment_id):
        if path.is_symlink():
            raise OSError("Attachment storage does not permit links")
        try:
            with path.open("rb") as stream:
                return stream.read(MAX_FILE_BYTES + 1)
        except FileNotFoundError:
            continue
    raise FileNotFoundError("Attachment bytes are missing")


def migrate_attachment_retention(connection):
    columns = {row["name"] for row in connection.execute("PRAGMA table_info(attachments)")}
    if "retention_until" not in columns:
        connection.execute("ALTER TABLE attachments ADD COLUMN retention_until REAL")
    # Historical timestamps were mandatory. Only an explicitly configured new
    # upload has a retention_until deadline.
    connection.execute("UPDATE attachments SET expires_at = ? WHERE retention_until IS NULL AND expires_at != ?",
                       (DURABLE_EXPIRY, DURABLE_EXPIRY))
    for row in connection.execute(
        "SELECT id, size FROM attachments WHERE retention_until IS NULL AND removed_at IS NOT NULL"
    ).fetchall():
        try:
            data = read_attachment(row["id"])
        except OSError:
            continue
        if len(data) != row["size"] or len(data) > MAX_FILE_BYTES:
            continue
        connection.execute("UPDATE attachments SET removed_at = NULL WHERE id = ?", (row["id"],))
        # Preserve historical audit events but require an attachment-level verdict
        # under the current byte hash and policy before it can be served again.
        connection.execute("DELETE FROM attachment_scans WHERE attachment_id = ?", (row["id"],))


def cleanup_uploads(connection, sweep_orphans=False):
    now = time.time()
    expired = connection.execute(
        "SELECT id FROM attachments WHERE removed_at IS NULL AND retention_until <= ?", (now,)
    ).fetchall()
    for row in expired:
        for path in attachment_storage_paths(row["id"]):
            path.unlink(missing_ok=True)
        connection.execute("UPDATE attachments SET removed_at = ? WHERE id = ?", (now, row["id"]))
    if sweep_orphans:
        # Recover interrupted writes in our reserved namespace without touching
        # legacy files or rows hidden from one participant.
        for path in Path(app.config["UPLOAD_FOLDER"]).glob("banksentry-*.bin"):
            attachment_id = path.stem.removeprefix("banksentry-")
            if re.fullmatch(r"[a-f0-9]{32}", attachment_id) and not attachment_record(connection, attachment_id):
                path.unlink(missing_ok=True)



def save_upload(connection, attachment_id, filename, data):
    totals = connection.execute(
        "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM attachments WHERE removed_at IS NULL"
    ).fetchone()
    if totals[0] >= MAX_ATTACHMENTS or totals[1] + len(data) > MAX_UPLOAD_BYTES:
        abort(503, description="Attachment storage is full. The server administrator can increase available capacity or configure retention for future uploads.")
    with attachment_path(attachment_id).open("xb") as stream:
        stream.write(data)
    hours = app.config["ATTACHMENT_RETENTION_HOURS"]
    deadline = time.time() + hours * 3600 if hours else None
    connection.execute(
        "INSERT INTO attachments(id, filename, size, expires_at, retention_until) VALUES (?, ?, ?, ?, ?)",
        (attachment_id, filename, len(data), deadline or DURABLE_EXPIRY, deadline),
    )


def attachment_record(connection, attachment_id):
    return connection.execute("SELECT * FROM attachments WHERE id = ?", (attachment_id,)).fetchone()


def scan_identity(filename, digest=None):
    kind = scan_type(filename)
    return digest, kind, POLICY_VERSION, model_version(kind)


def audit(connection, attachment_id, event, identity, outcome, result):
    connection.execute(
        """INSERT INTO attachment_audit
           (attachment_id, event, timestamp, digest, scan_type, policy, model, outcome, evidence)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (attachment_id, event, time.time(), *identity, outcome, json.dumps(result)),
    )
    connection.execute(
        "DELETE FROM attachment_audit WHERE id <= (SELECT id FROM attachment_audit ORDER BY id DESC LIMIT 1 OFFSET ?)",
        (MAX_AUDIT_EVENTS,),
    )


def cache_result(connection, identity):
    row = connection.execute(
        "SELECT result FROM verdict_cache WHERE digest = ? AND scan_type = ? AND policy = ? AND model = ?",
        identity,
    ).fetchone()
    return json.loads(row["result"]) if row else None


def scan_bytes(data, identity):
    with get_db() as connection:
        cached = cache_result(connection, identity)
    if cached:
        return {**cached, "cache_hit": True}
    try:
        return {**inspect_bytes(data, identity[1]), "cache_hit": False}
    except Exception:
        return verdict(UNVERIFIED, "scanner_error", "Inspection failed and can be retried.", retryable=True)


def save_scan(attachment_id, identity, data):
    result = scan_bytes(data, identity)
    now = time.time()
    with get_db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        if not result.get("retryable") and not result.get("cache_hit"):
            connection.execute(
                "INSERT OR REPLACE INTO verdict_cache VALUES (?, ?, ?, ?, ?, ?)",
                (*identity, now, json.dumps(result)),
            )
            connection.execute(
                """DELETE FROM verdict_cache WHERE rowid IN
                   (SELECT rowid FROM verdict_cache ORDER BY checked_at DESC, rowid DESC LIMIT -1 OFFSET ?)""",
                (MAX_SCAN_CACHE,),
            )
        connection.execute(
            "INSERT OR REPLACE INTO attachment_scans VALUES (?, ?, ?, ?, ?, ?, ?)",
            (attachment_id, *identity, now, json.dumps(result)),
        )
        audit(connection, attachment_id, "scan", identity, result["decision"], result)


def stored_scan(connection, attachment_id, identity):
    row = connection.execute(
        """SELECT result, checked_at FROM attachment_scans
           WHERE attachment_id = ? AND digest = ? AND scan_type = ? AND policy = ? AND model = ?""",
        (attachment_id, *identity),
    ).fetchone()
    return (json.loads(row["result"]), row["checked_at"]) if row else (None, None)


def scan_due(result, checked_at):
    return result is None or (result.get("retryable") and time.time() - checked_at >= RETRY_DELAY)


def schedule_scan(connection, attachment_id, identity, data):
    with scan_lock:
        if attachment_id in scan_jobs:
            return
        # A worker can finish after the caller reads the verdict but before it queues work.
        result, checked_at = stored_scan(connection, attachment_id, identity)
        if not scan_due(result, checked_at) or not scan_slots.acquire(blocking=False):
            return
        try:
            future = executor.submit(save_scan, attachment_id, identity, data)
        except RuntimeError:
            scan_slots.release()
            return
        scan_jobs[attachment_id] = future

        def completed(job):
            with scan_lock:
                scan_jobs.pop(attachment_id, None)
                scan_slots.release()
            if job.exception() is not None:
                app.logger.error("BankSentry could not persist a scan decision")

        future.add_done_callback(completed)


def attachment_verdict(connection, record):
    identity = scan_identity(record["filename"])
    deadline = record["retention_until"]
    if deadline is not None and (record["removed_at"] is not None or deadline <= time.time()):
        return identity, verdict(UNVERIFIED, "file_expired", "The configured attachment retention period ended.", availability="unavailable"), None
    if record["removed_at"] is not None:
        return identity, verdict(UNVERIFIED, "file_unavailable", ATTACHMENT_UNAVAILABLE, availability="unavailable"), None
    try:
        data = read_attachment(record["id"])
    except OSError:
        return identity, verdict(UNVERIFIED, "file_unavailable", ATTACHMENT_UNAVAILABLE, availability="unavailable"), None
    if len(data) > MAX_FILE_BYTES:
        return identity, verdict(UNVERIFIED, "file_limit", "Stored attachment exceeds the inspection size limit."), None
    identity = (hashlib.sha256(data).hexdigest(), *identity[1:])
    result, checked_at = stored_scan(connection, record["id"], identity)
    if scan_due(result, checked_at):
        schedule_scan(connection, record["id"], identity, data)
    if result is not None:
        return identity, result, data
    return identity, verdict(PENDING, "scan_pending", "Inspection is pending. Download is unavailable."), None


def present_attachment(message, receiver):
    legacy = message["attachment"] or {}
    with get_db() as connection:
        record = attachment_record(connection, message["id"])
        filename = record["filename"] if record else message["body"]
        if not receiver:
            return {"kind": "file", "name": filename, "status": "sent"}
        if record:
            identity, result, _ = attachment_verdict(connection, record)
        else:
            legacy_name = legacy.get("name")
            identity = scan_identity(legacy_name if isinstance(legacy_name, str) and Path(legacy_name).suffix else filename)
            result = verdict(UNVERIFIED, "legacy_attachment", ATTACHMENT_UNAVAILABLE, availability="unavailable")
    return {
        "kind": "file",
        "name": filename,
        "format": identity[1],
        "size": record["size"] if record else legacy.get("size"),
        "scan": {**result, "policy_version": identity[2], "model_version": identity[3]},
        "scan_status": result["decision"],
        "download_url": f"/api/download/{message['id']}" if download_allowed(result) else None,
        "audit_url": f"/api/attachments/{message['id']}/audit" if record else None,
        "preview_type": MEDIA_TYPES.get(result.get("detected_type")) if result.get("ordinary") and download_allowed(result) else None,
    }


def authorized_attachment(connection, attachment_id, user):
    accessible_message(connection, user, attachment_id)
    row = connection.execute(
        """SELECT a.*, m.sender_phone, m.recipient_phone, m.owner_id, m.chat_id
           FROM attachments a JOIN messages m ON a.id = m.id WHERE a.id = ? AND m.type = 'attachment'""",
        (attachment_id,),
    ).fetchone()
    if not row:
        abort(404)
    if row["chat_id"] == "help-desk":
        authorized = row["owner_id"] == user["id"]
    else:
        authorized = user["phone"] == row["recipient_phone"] and user["phone"] != row["sender_phone"]
    if not authorized:
        abort(404)
    return row


@app.get("/api/download/<attachment_id>")
def api_download(attachment_id):
    user = current_user()
    if not user:
        abort(401)
    with get_db() as connection:
        record = authorized_attachment(connection, attachment_id, user)
        identity, result, data = attachment_verdict(connection, record)
        allowed = download_allowed(result)
        audit(connection, attachment_id, "download", identity, "allowed" if allowed else "denied", result)
    if not allowed:
        return jsonify(result), 425 if result["decision"] == PENDING else 403
    kind = result.get("detected_type")
    preview = request.args.get("preview") == "1" and result.get("ordinary") and kind in MEDIA_TYPES
    response = send_file(BytesIO(data), as_attachment=not preview, download_name=record["filename"],
                         mimetype=CONTENT_TYPES.get(kind, "application/octet-stream") if result.get("ordinary") else "application/octet-stream",
                         conditional=bool(preview), etag=False)
    response.headers["Content-Security-Policy"] = "sandbox"
    return response


@app.get("/api/attachments/<attachment_id>/audit")
def api_attachment_audit(attachment_id):
    user = current_user()
    if not user:
        abort(401)
    with get_db() as connection:
        authorized_attachment(connection, attachment_id, user)
        rows = connection.execute(
            """SELECT attachment_id, event, timestamp, digest, scan_type, policy, model, outcome, evidence
               FROM attachment_audit WHERE attachment_id = ? ORDER BY id DESC LIMIT 20""", (attachment_id,)
        ).fetchall()
    return jsonify([{**dict(row), "evidence": json.loads(row["evidence"])} for row in rows])


def get_contacts(user_id):
    with get_db() as connection:
        return [dict(row) for row in connection.execute(
            "SELECT * FROM contacts WHERE user_id = ? ORDER BY rowid", (user_id,)
        )]


def available_chats(user):
    contacts = get_contacts(user["id"])
    chats = list(contacts)
    if user["id"].startswith("banksentry:"):
        chats.insert(0, {"id": "help-desk", "name": "Help Desk", "status": "local notes", "avatar": "HD"})
    known = {row["phone"] for row in contacts}
    with get_db() as connection:
        phones = connection.execute(
            """SELECT DISTINCT messages.sender_phone, users.name, users.avatar
               FROM messages LEFT JOIN users ON users.phone = messages.sender_phone
               WHERE recipient_phone = ? AND sender_phone != ?""",
            (user["phone"], user["phone"]),
        ).fetchall()
    for row in phones:
        phone = row["sender_phone"]
        if phone and phone not in known:
            chats.append({"id": f"phone:{phone}", "phone": phone, "name": row["name"] or phone, "status": "BankSentry account", "avatar": row["avatar"] or phone[-2:]})
    return chats


def checked_message_links(body, fallback):
    parts = []
    offset = 0
    for matched in CHAT_URL.finditer(body):
        link = matched.group().rstrip(".,!?);")
        if matched.start() > offset:
            parts.append({"text": body[offset:matched.start()]})
        parts.append({"text": link, "scan": analyze_link(link)})
        offset = matched.start() + len(link)
    if not parts and fallback:
        if body and body != fallback:
            parts.append({"text": body + " "})
        return parts + [{"text": fallback, "scan": analyze_link(fallback)}]
    if offset < len(body):
        parts.append({"text": body[offset:]})
    return parts


CHAT_PARTICIPANTS = """(
    m.chat_id = 'help-desk' AND m.owner_id = ?
    OR m.chat_id != 'help-desk' AND (m.sender_phone = ? OR m.recipient_phone = ?)
)"""
MESSAGE_NOT_HIDDEN = """NOT EXISTS (
    SELECT 1 FROM message_user_state hidden
    WHERE hidden.message_id = m.id AND hidden.user_id = ? AND hidden.hidden = 1
)"""
REACTIONS = {"👍", "❤️", "😊", "🎉"}


def accessible_message(connection, user, message_id):
    row = connection.execute(
        f"SELECT m.* FROM messages m WHERE m.id = ? AND {CHAT_PARTICIPANTS} AND {MESSAGE_NOT_HIDDEN}",
        (message_id, user["id"], user["phone"], user["phone"], user["id"]),
    ).fetchone()
    if not row:
        abort(404)
    return row


def visible_messages(user, chat, preview=False):
    with get_db() as connection:
        if chat["id"] == "help-desk":
            participant_filter = "m.owner_id = ? AND m.chat_id = ?"
            values = (user["id"], chat["id"])
        else:
            participant_filter = """((m.sender_phone = ? AND m.recipient_phone = ?)
                                      OR (m.sender_phone = ? AND m.recipient_phone = ?))"""
            values = (user["phone"], chat["phone"], chat["phone"], user["phone"])
        fields = "m.rowid AS activity_order, m.*" if preview else """m.*, state.saved,
            state.reaction AS own_reaction,
            (SELECT reaction FROM message_user_state other WHERE other.message_id = m.id
             AND other.user_id != ? AND other.reaction IS NOT NULL LIMIT 1) AS peer_reaction,
            target.id AS reply_id, substr(target.body, 1, 240) AS reply_body"""
        if preview:
            joins = ""
            params = (*values, user["id"])
        else:
            # The target was validated against both endpoints when the reply was sent.
            joins = """LEFT JOIN message_user_state state ON state.message_id = m.id AND state.user_id = ?
                       LEFT JOIN message_replies reply ON reply.message_id = m.id
                       LEFT JOIN messages target ON target.id = reply.target_id AND NOT EXISTS
                           (SELECT 1 FROM message_user_state h WHERE h.message_id = target.id AND h.user_id = ? AND h.hidden = 1)"""
            params = (user["id"], user["id"], user["id"], *values, user["id"])
        rows = connection.execute(
            f"SELECT {fields} FROM messages m {joins} WHERE {participant_filter} AND {MESSAGE_NOT_HIDDEN} "
            "ORDER BY m.rowid DESC" + (" LIMIT 1" if preview else ""), params,
        ).fetchall()
    result = []
    for row in reversed(rows):
        message = dict(row)
        message["attachment"] = json.loads(message.pop("attachment_json") or "null")
        message["sender"] = "me" if message["sender_phone"] == user["phone"] else "them"
        message.pop("blocked", None)
        receiver = message["sender"] == "them" or chat["id"] == "help-desk"
        if not preview and message["type"] == "text" and CHAT_URL.search(message["body"]):
            message["type"] = "link"
        if not preview and message["type"] == "attachment":
            message["attachment"] = present_attachment(message, receiver)
            if receiver:
                message["blocked"] = not download_allowed(message["attachment"]["scan"])
        elif not preview and message["type"] == "link" and not receiver:
            message["attachment"] = {"kind": "link", "status": "sent"}
        elif not preview and message["type"] == "link":
            link = (message["attachment"] or {}).get("url")
            parts = checked_message_links(message["body"], link)
            scan = next((part["scan"] for part in parts if "scan" in part), analyze_link(link))
            message["blocked"] = not download_allowed(scan)
            message["attachment"] = {
                "kind": "link", "scan": scan, "url": scan["url"],
                "download_url": scan["url"] if not message["blocked"] else None,
                "scan_status": scan["decision"],
                "parts": parts,
            }
        elif preview:
            message["attachment"] = None
        result.append(message)
    return result


@app.get("/api/chats")
def api_chats():
    user = current_user()
    if not user:
        abort(401)
    result = []
    for chat in available_chats(user):
        messages = visible_messages(user, chat, preview=True)
        last_message = messages[0] if messages else None
        activity = last_message.pop("activity_order") if last_message else 0
        result.append((activity, {**chat, "last_message": last_message}))
    return jsonify([chat for _, chat in sorted(result, key=lambda item: item[0], reverse=True)])


@app.get("/api/messages/<chat_id>")
def api_messages(chat_id):
    user = current_user()
    if not user:
        abort(401)
    chat = next((item for item in available_chats(user) if item["id"] == chat_id), None)
    if not chat:
        abort(404)
    with get_db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        cleanup_uploads(connection)
    return jsonify(visible_messages(user, chat))


def create_message(connection, context, message_type, body, attachment=None):
    message_id, chat_id, sender, recipient, owner = context
    created_at = time.strftime("%H:%M")
    connection.execute(
        """INSERT INTO messages
           (id, chat_id, sender_phone, recipient_phone, owner_id, type, body, attachment_json, blocked, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)""",
        (message_id, chat_id, sender, recipient, owner, message_type, body, json.dumps(attachment), created_at),
    )
    return {"id": message_id, "type": message_type, "body": body, "created_at": created_at}


def commit_attachment(context, filename, data, replayable):
    message_id, conversation, _, _, owner = context
    # Keep expiry cleanup independent of the upload transaction.
    with get_db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        cleanup_uploads(connection)

    path = attachment_path(message_id)
    with get_db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        if replayable:
            previous = connection.execute(
                """SELECT m.id, m.type, m.body, m.created_at, a.filename, a.size
                   FROM messages m JOIN attachments a ON a.id = m.id
                   WHERE m.id = ? AND m.owner_id = ? AND m.chat_id = ? AND m.type = 'attachment'""",
                (message_id, owner, conversation),
            ).fetchone()
            if previous:
                try:
                    same_file = (previous["filename"] == filename and previous["size"] == len(data)
                                 and read_attachment(message_id) == data)
                except OSError:
                    same_file = False
                if not same_file:
                    abort(409, description="This upload was already recorded with different or unavailable bytes.")
                return {field: previous[field] for field in ("id", "type", "body", "created_at")}
        cleanup_new_file = not path.exists()
        try:
            message = create_message(connection, context, "attachment", filename)
            save_upload(connection, message_id, filename, data)
            connection.commit()
        except Exception:
            if cleanup_new_file:
                path.unlink(missing_ok=True)
            raise
    return message


@app.post("/api/conversations")
def api_start_conversation():
    user = current_user()
    if not user:
        abort(401)
    username = normalize_username(json_object().get("username"))
    if not username:
        return jsonify(error="Enter an exact BankSentry username."), 400
    with get_db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        row, _ = account_by_username(connection, username)
        if not row:
            return jsonify(error="No account matches that username."), 404
        if row["id"] == user["id"]:
            return jsonify(error="Enter another account’s username."), 400
        existing = connection.execute(
            "SELECT id FROM contacts WHERE user_id = ? AND phone = ? ORDER BY rowid LIMIT 1",
            (user["id"], row["phone"]),
        ).fetchone()
        if existing:
            return jsonify(id=existing["id"])
        chat_id = uuid.uuid4().hex
        connection.execute(
            "INSERT INTO contacts VALUES (?, ?, ?, ?, ?, ?)",
            (chat_id, user["id"], row["name"], row["phone"], f"@{username}", row["avatar"]),
        )
    return jsonify(id=chat_id), 201


@app.post("/api/contacts")
def api_add_contact():
    user = current_user()
    if not user:
        abort(401)
    payload = json_object()
    name = str(payload.get("name", "")).strip()
    phone = re.sub(r"[\s().-]+", "", str(payload.get("phone", "")))
    if phone.startswith("00"):
        phone = "+" + phone[2:]
    elif phone and not phone.startswith("+"):
        phone = "+" + phone
    if not name or len(name) > 80 or not re.fullmatch(r"\+[1-9][0-9]{7,14}", phone):
        return jsonify(error="Enter a contact name and an international phone number."), 400
    contact = {"id": uuid.uuid4().hex, "user_id": user["id"], "name": name, "phone": phone,
               "status": "new contact", "avatar": "".join(part[0] for part in name.split()[:2]).upper()}
    with get_db() as connection:
        connection.execute("INSERT INTO contacts VALUES (?, ?, ?, ?, ?, ?)", tuple(contact.values()))
    return jsonify(contact), 201


def conversation_context(user, chat_id):
    chat = next((item for item in available_chats(user) if item["id"] == chat_id), None)
    if not chat:
        abort(404)
    recipient = chat.get("phone")
    conversation = "dm:" + ":".join(sorted((user["phone"], recipient))) if recipient else chat_id
    return uuid.uuid4().hex, conversation, user["phone"], recipient, user["id"]


@app.post("/api/message-actions/delete")
def delete_messages_for_me():
    user = current_user()
    if not user:
        abort(401)
    ids = json_object().get("ids")
    if not isinstance(ids, list) or not 1 <= len(ids) <= 100 or not all(isinstance(i, str) for i in ids):
        abort(400, description="Select between 1 and 100 messages.")
    with get_db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        for message_id in set(ids):
            accessible_message(connection, user, message_id)
            connection.execute(
                """INSERT INTO message_user_state(user_id, message_id, hidden) VALUES (?, ?, 1)
                   ON CONFLICT(user_id, message_id) DO UPDATE SET hidden = 1, saved = 0""",
                (user["id"], message_id),
            )
    return jsonify(deleted=len(set(ids)))


@app.post("/api/message-actions/<message_id>")
def api_message_action(message_id):
    user = current_user()
    if not user:
        abort(401)
    payload = json_object()
    action = payload.get("action")
    if action == "forward":
        chat_id = payload.get("chat_id")
        if not isinstance(chat_id, str):
            abort(400, description="Choose a conversation.")
        context = conversation_context(user, chat_id)
        if context[3] is None:
            abort(400, description="Choose a conversation with another account.")
        with get_db() as connection:
            origin = accessible_message(connection, user, message_id)
            kind = origin["type"]
            if kind in {"text", "link"}:
                return jsonify(create_message(connection, context, kind, origin["body"],
                                               json.loads(origin["attachment_json"] or "null"))), 201
            if kind != "attachment":
                abort(409, description="This message cannot be forwarded.")
            record = authorized_attachment(connection, message_id, user)
            _, result, data = attachment_verdict(connection, record)
            if not download_allowed(result):
                abort(409, description="Only available attachments with current approval can be forwarded.")
        return jsonify(commit_attachment(context, record["filename"], data, replayable=False)), 201
    if action not in ("save", "react"):
        abort(400, description="Choose a supported message action.")
    if action == "save":
        value = payload.get("saved")
        if not isinstance(value, bool):
            abort(400)
        column = "saved"
    else:
        value = payload.get("reaction")
        if value is not None and (not isinstance(value, str) or value not in REACTIONS):
            abort(400, description="Choose a supported reaction.")
        column = "reaction"
    with get_db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        accessible_message(connection, user, message_id)
        connection.execute(
            f"""INSERT INTO message_user_state(user_id, message_id, {column}) VALUES (?, ?, ?)
                ON CONFLICT(user_id, message_id) DO UPDATE SET {column} = excluded.{column}""",
            (user["id"], message_id, value),
        )
    return jsonify(ok=True)


@app.get("/api/saved")
def api_saved():
    user = current_user()
    if not user:
        abort(401)
    query = request.args.get("q", "").strip()[:120]
    chats = available_chats(user)
    by_phone = {}
    for chat in chats:
        by_phone.setdefault(chat.get("phone"), chat)
    with get_db() as connection:
        rows = connection.execute(
            f"""SELECT m.id, m.chat_id, m.sender_phone, m.recipient_phone,
                       substr(m.body, 1, 240) AS excerpt, m.created_at
                FROM messages m JOIN message_user_state state ON state.message_id = m.id
                WHERE state.user_id = ? AND state.saved = 1 AND state.hidden = 0
                      AND {CHAT_PARTICIPANTS} AND instr(lower(m.body), lower(?)) > 0
                ORDER BY m.rowid DESC LIMIT 100""",
            (user["id"], user["id"], user["phone"], user["phone"], query),
        ).fetchall()
    result = []
    for row in rows:
        peer = row["recipient_phone"] if row["sender_phone"] == user["phone"] else row["sender_phone"]
        chat = by_phone.get(None if row["chat_id"] == "help-desk" else peer)
        if chat:
            result.append({"id": row["id"], "chat_id": chat["id"], "chat": chat["name"],
                           "excerpt": row["excerpt"], "created_at": row["created_at"]})
    return jsonify(result)


@app.post("/api/send")
def api_send():
    user = current_user()
    if not user:
        abort(401)
    context = conversation_context(user, request.form.get("chat_id", "help-desk"))
    _, conversation, _, recipient, _ = context
    body = request.form.get("body", "").strip()
    location = request.form.get("location", "").strip()
    uploaded = request.files.get("file")
    if uploaded and uploaded.filename:
        filename = (secure_filename(uploaded.filename) or "attachment")[-150:]
        data = uploaded.stream.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            abort(413)
        kind = scan_type(filename)
        if kind not in SUPPORTED_TYPES.values():
            abort(415, description="Choose a supported document, image, audio, video, APK or ZIP file.")
        if kind not in {"apk", "zip"}:
            validation = validate_ordinary_bytes(data, kind)
            if not download_allowed(validation):
                abort(422, description=validation["explanation"])
        token = request.form.get("upload_token")
        if token is not None:
            if not re.fullmatch(r"[0-9a-f]{32}", token):
                abort(400, description="Invalid upload reference.")
            # Keep retries scoped to the account and conversation without a schema migration.
            scope = json.dumps([user["id"], conversation, token]).encode()
            message_id = hashlib.sha256(scope).hexdigest()[:32]
            context = (message_id, *context[1:])
        message = commit_attachment(context, filename, data, replayable=token is not None)
        return jsonify(message)
    link = request.form.get("link", "").strip()
    match = CHAT_URL.search(body)
    if link or match:
        candidate = link or match.group(0).rstrip(".,!?")
        message_type, body, attachment = "link", body or candidate, {"kind": "link", "url": candidate}
    elif location:
        try:
            item = json.loads(location)
            lat, lng = float(item["latitude"]), float(item["longitude"])
            if not (-90 <= lat <= 90 and -180 <= lng <= 180):
                raise ValueError
        except (TypeError, ValueError, KeyError):
            return jsonify(error="Location data is invalid."), 400
        message_type, body, attachment = "location", "Shared location", {"kind": "location", "latitude": lat, "longitude": lng}
    elif body:
        message_type, attachment = "text", None
    else:
        return jsonify(error="Write a message or attach a file."), 400
    reply_to = request.form.get("reply_to")
    with get_db() as connection:
        if reply_to:
            target = accessible_message(connection, user, reply_to)
            same_chat = (target["chat_id"] == "help-desk") if recipient is None else (
                target["chat_id"] != "help-desk" and
                {target["sender_phone"], target["recipient_phone"]} == {user["phone"], recipient}
            )
            if not same_chat:
                abort(404)
        message = create_message(connection, context, message_type, body, attachment)
        if reply_to:
            connection.execute("INSERT INTO message_replies VALUES (?, ?)", (message["id"], reply_to))
        return jsonify(message)


@app.post("/scan-link")
def scan_link_route():
    if not current_user():
        abort(401)
    return jsonify(analyze_link(json_object().get("url")))


@app.post("/scan")
def scan_file_route():
    if not current_user():
        abort(401)
    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        return jsonify(error="Choose a file to inspect."), 400
    if not scan_slots.acquire(blocking=False):
        return jsonify(error="The scanner is busy. Try again shortly."), 503
    try:
        data = uploaded.stream.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            abort(413)
        return jsonify(inspect_bytes(data, scan_type(uploaded.filename)))
    finally:
        scan_slots.release()


initialize_database()


if __name__ == "__main__":
    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    host = os.environ.get("BANKSENTRY_HOST", "127.0.0.1")
    app.run(debug=False, host=host, port=int(os.environ.get("PORT", "5000")))

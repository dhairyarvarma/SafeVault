"""SafeVault: a small, dependency-free secure notes API for coursework."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse


USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,63}$")
ROLES = {"user", "admin"}
PBKDF2_ROUNDS = 310_000


class VaultError(Exception):
    def __init__(self, status: int, message: str):
        self.status = status
        self.message = message


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def html_text(value: str) -> str:
    """Escape untrusted text when it must be placed in HTML text content."""
    import html
    return html.escape(value, quote=True)


class SafeVault:
    def __init__(self, db_path: str = "safevault.db", secret: str | None = None):
        self.db_path = db_path
        self.secret = (secret or os.environ.get("SAFEVAULT_SECRET", "")).encode("utf-8")
        if len(self.secret) < 32:
            raise ValueError("Set SAFEVAULT_SECRET to at least 32 random characters.")
        self._initialize()

    def _connect(self):
        db = sqlite3.connect(self.db_path)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        return db

    def _initialize(self):
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('user', 'admin'))
                );
                CREATE TABLE IF NOT EXISTS notes (
                    id INTEGER PRIMARY KEY,
                    owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    title TEXT NOT NULL,
                    body TEXT NOT NULL
                );
            """)

    @staticmethod
    def _valid_password(password):
        return isinstance(password, str) and 12 <= len(password) <= 128

    @staticmethod
    def _valid_profile(username, email):
        return (isinstance(username, str) and USERNAME_RE.fullmatch(username)
                and isinstance(email, str) and EMAIL_RE.fullmatch(email))

    @staticmethod
    def _password_hash(password: str) -> str:
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS)
        return f"pbkdf2_sha256${PBKDF2_ROUNDS}${_b64(salt)}${_b64(digest)}"

    @staticmethod
    def _password_matches(password: str, stored: str) -> bool:
        if not isinstance(password, str):
            return False
        try:
            algorithm, rounds, salt, digest = stored.split("$")
            if algorithm != "pbkdf2_sha256":
                return False
            actual = hashlib.pbkdf2_hmac("sha256", password.encode(),
                                         base64.urlsafe_b64decode(salt + "=="), int(rounds))
            expected = base64.urlsafe_b64decode(digest + "==")
            return hmac.compare_digest(actual, expected)
        except (ValueError, TypeError):
            return False

    def create_user(self, username, email, password, role="user"):
        if not self._valid_profile(username, email):
            raise VaultError(400, "Username or email is invalid.")
        if not self._valid_password(password):
            raise VaultError(400, "Password must contain 12 to 128 characters.")
        if role not in ROLES:
            raise VaultError(400, "Role must be user or admin.")
        try:
            with self._connect() as db:
                cur = db.execute(
                    "INSERT INTO users(username,email,password_hash,role) VALUES(?,?,?,?)",
                    (username, email.lower(), self._password_hash(password), role))
                return {"id": cur.lastrowid, "username": username,
                        "email": email.lower(), "role": role}
        except sqlite3.IntegrityError as exc:
            raise VaultError(409, "Username or email already exists.") from exc

    def _token(self, user):
        now = int(time.time())
        payload = _b64(json.dumps({"sub": user["id"], "role": user["role"],
                                   "iat": now, "exp": now + 3600},
                                  separators=(",", ":")).encode())
        signature = _b64(hmac.new(self.secret, payload.encode(), hashlib.sha256).digest())
        return f"{payload}.{signature}"

    def authenticate(self, username, password):
        with self._connect() as db:
            # The query uses bound values; user text is never concatenated into SQL.
            user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if not user or not self._password_matches(password or "", user["password_hash"]):
            raise VaultError(401, "Invalid username or password.")
        return {"token": self._token(user), "user": {"id": user["id"],
                "username": user["username"], "role": user["role"]}}

    def authorize(self, token):
        try:
            payload, signature = token.split(".", 1)
            expected = _b64(hmac.new(self.secret, payload.encode(), hashlib.sha256).digest())
            if not hmac.compare_digest(signature, expected):
                raise ValueError("signature")
            raw = base64.urlsafe_b64decode(payload + "==")
            claims = json.loads(raw)
            if claims["exp"] <= int(time.time()):
                raise ValueError("expired")
            with self._connect() as db:
                user = db.execute("SELECT id,username,role FROM users WHERE id = ?",
                                  (claims["sub"],)).fetchone()
            if not user or user["role"] != claims["role"]:
                raise ValueError("stale")
            return dict(user)
        except (ValueError, KeyError, TypeError, json.JSONDecodeError):
            raise VaultError(401, "A valid bearer token is required.")

    def create_note(self, actor, title, body):
        if not isinstance(title, str) or not 1 <= len(title.strip()) <= 120:
            raise VaultError(400, "Title must contain 1 to 120 characters.")
        if not isinstance(body, str) or not 1 <= len(body) <= 5000:
            raise VaultError(400, "Body must contain 1 to 5000 characters.")
        with self._connect() as db:
            cur = db.execute("INSERT INTO notes(owner_id,title,body) VALUES(?,?,?)",
                             (actor["id"], title.strip(), body))
            return {"id": cur.lastrowid, "title": title.strip(), "body": body}

    def list_notes(self, actor):
        with self._connect() as db:
            rows = db.execute("SELECT id,title,body FROM notes WHERE owner_id = ? ORDER BY id",
                              (actor["id"],)).fetchall()
        return [dict(row) for row in rows]

    def list_users(self, actor):
        if actor["role"] != "admin":
            raise VaultError(403, "Administrator role required.")
        with self._connect() as db:
            return [dict(row) for row in db.execute(
                "SELECT id,username,email,role FROM users ORDER BY id").fetchall()]


def make_handler(vault: SafeVault):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, status, data):
            body = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _json(self):
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length > 16_384:
                    raise VaultError(413, "Request body is too large.")
                data = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(data, dict):
                    raise VaultError(400, "Request body must be a JSON object.")
                return data
            except (ValueError, json.JSONDecodeError):
                raise VaultError(400, "Request body must be valid JSON.")

        def _actor(self):
            header = self.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                raise VaultError(401, "A valid bearer token is required.")
            return vault.authorize(header[7:])

        def _dispatch(self):
            path = urlparse(self.path).path
            if self.command == "POST" and path == "/api/register":
                data = self._json()
                return 201, vault.create_user(data.get("username"), data.get("email"), data.get("password"))
            if self.command == "POST" and path == "/api/login":
                data = self._json()
                return 200, vault.authenticate(data.get("username"), data.get("password"))
            if self.command == "GET" and path == "/api/notes":
                return 200, vault.list_notes(self._actor())
            if self.command == "POST" and path == "/api/notes":
                actor, data = self._actor(), self._json()
                return 201, vault.create_note(actor, data.get("title"), data.get("body"))
            if self.command == "GET" and path == "/api/users":
                return 200, vault.list_users(self._actor())
            raise VaultError(404, "Endpoint not found.")

        def _run(self):
            try:
                status, result = self._dispatch()
                self._send(status, result)
            except VaultError as exc:
                self._send(exc.status, {"error": exc.message})
            except Exception:
                self._send(500, {"error": "Internal server error."})

        do_GET = _run
        do_POST = _run

        def log_message(self, fmt, *args):
            print("%s - %s" % (self.address_string(), fmt % args))

    return Handler


def main():
    secret = os.environ.get("SAFEVAULT_SECRET")
    if not secret:
        raise SystemExit("Set SAFEVAULT_SECRET to a strong random value before starting SafeVault.")
    vault = SafeVault(os.environ.get("SAFEVAULT_DB", "safevault.db"), secret)
    host, port = os.environ.get("SAFEVAULT_HOST", "127.0.0.1"), int(os.environ.get("SAFEVAULT_PORT", "8000"))
    server = ThreadingHTTPServer((host, port), make_handler(vault))
    print(f"SafeVault listening on http://{host}:{port}")
    server.serve_forever()


if __name__ == "__main__":
    main()


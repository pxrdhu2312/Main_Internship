"""
Secure Authentication System - Flask Backend
Technologies: Flask, PyJWT, bcrypt, PostgreSQL
"""

from flask import Flask, request, jsonify
from flask_cors import CORS
import bcrypt
import jwt
import psycopg2
import psycopg2.extras
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps
from config import Config

app = Flask(__name__)
app.config.from_object(Config)
CORS(app, resources={r"/api/*": {"origins": "*"}})


# ─── Database ────────────────────────────────────────────────────────────────

def get_db():
    """Return a new database connection."""
    return psycopg2.connect(
        host=app.config["DB_HOST"],
        port=app.config["DB_PORT"],
        dbname=app.config["DB_NAME"],
        user=app.config["DB_USER"],
        password=app.config["DB_PASSWORD"],
    )


def init_db():
    """Create tables if they don't exist."""
    ddl = """
    CREATE TABLE IF NOT EXISTS users (
        id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        username    VARCHAR(50)  UNIQUE NOT NULL,
        email       VARCHAR(255) UNIQUE NOT NULL,
        password    TEXT         NOT NULL,
        created_at  TIMESTAMPTZ  DEFAULT NOW(),
        updated_at  TIMESTAMPTZ  DEFAULT NOW(),
        is_active   BOOLEAN      DEFAULT TRUE,
        last_login  TIMESTAMPTZ
    );

    CREATE TABLE IF NOT EXISTS refresh_tokens (
        id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id     UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token       TEXT         UNIQUE NOT NULL,
        expires_at  TIMESTAMPTZ  NOT NULL,
        created_at  TIMESTAMPTZ  DEFAULT NOW(),
        revoked     BOOLEAN      DEFAULT FALSE
    );

    CREATE TABLE IF NOT EXISTS login_attempts (
        id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        email       VARCHAR(255),
        ip_address  VARCHAR(45),
        success     BOOLEAN,
        attempted_at TIMESTAMPTZ DEFAULT NOW()
    );
    """
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(ddl)
        conn.commit()
    finally:
        conn.close()


# ─── Helpers ─────────────────────────────────────────────────────────────────

def validate_email(email: str) -> bool:
    pattern = r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$"
    return bool(re.match(pattern, email))


def validate_password(password: str) -> tuple[bool, str]:
    if len(password) < 8:
        return False, "Password must be at least 8 characters."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain an uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must contain a lowercase letter."
    if not re.search(r"\d", password):
        return False, "Password must contain a digit."
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        return False, "Password must contain a special character."
    return True, ""


def hash_password(plain: str) -> str:
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(plain.encode(), salt).decode()


def check_password(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode(), hashed.encode())


def create_access_token(user_id: str, username: str) -> str:
    payload = {
        "sub": user_id,
        "username": username,
        "iat": datetime.now(timezone.utc),
        "exp": datetime.now(timezone.utc) + timedelta(minutes=app.config["JWT_ACCESS_EXPIRES_MINUTES"]),
        "type": "access",
        "jti": str(uuid.uuid4()),
    }
    return jwt.encode(payload, app.config["JWT_SECRET"], algorithm="HS256")


def create_refresh_token(user_id: str) -> tuple[str, datetime]:
    expires_at = datetime.now(timezone.utc) + timedelta(days=app.config["JWT_REFRESH_EXPIRES_DAYS"])
    payload = {
        "sub": user_id,
        "exp": expires_at,
        "type": "refresh",
        "jti": str(uuid.uuid4()),
    }
    token = jwt.encode(payload, app.config["JWT_REFRESH_SECRET"], algorithm="HS256")
    return token, expires_at


def log_attempt(email: str, ip: str, success: bool):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO login_attempts (email, ip_address, success) VALUES (%s, %s, %s)",
                (email, ip, success),
            )
        conn.commit()
    finally:
        conn.close()


def is_rate_limited(email: str, ip: str) -> bool:
    """Block if >5 failed attempts in last 15 minutes."""
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT COUNT(*) FROM login_attempts
                WHERE (email = %s OR ip_address = %s)
                  AND success = FALSE
                  AND attempted_at > NOW() - INTERVAL '15 minutes'
                """,
                (email, ip),
            )
            count = cur.fetchone()[0]
            return count >= 5
    finally:
        conn.close()


# ─── Auth decorator ───────────────────────────────────────────────────────────

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing or invalid Authorization header"}), 401
        token = auth_header.split(" ", 1)[1]
        try:
            payload = jwt.decode(token, app.config["JWT_SECRET"], algorithms=["HS256"])
            if payload.get("type") != "access":
                raise jwt.InvalidTokenError("Wrong token type")
            request.current_user = payload
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token expired"}), 401
        except jwt.InvalidTokenError as e:
            return jsonify({"error": f"Invalid token: {e}"}), 401
        return f(*args, **kwargs)
    return decorated


# ─── Routes ──────────────────────────────────────────────────────────────────

@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()})


@app.route("/api/auth/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    # Validate
    errors = {}
    if not username or len(username) < 3:
        errors["username"] = "Username must be at least 3 characters."
    if not validate_email(email):
        errors["email"] = "Invalid email address."
    valid_pw, pw_msg = validate_password(password)
    if not valid_pw:
        errors["password"] = pw_msg
    if errors:
        return jsonify({"error": "Validation failed", "fields": errors}), 422

    hashed = hash_password(password)

    conn = get_db()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            # Check uniqueness
            cur.execute("SELECT id FROM users WHERE email=%s OR username=%s", (email, username))
            existing = cur.fetchone()
            if existing:
                return jsonify({"error": "Email or username already in use."}), 409

            cur.execute(
                """
                INSERT INTO users (username, email, password)
                VALUES (%s, %s, %s)
                RETURNING id, username, email, created_at
                """,
                (username, email, hashed),
            )
            user = dict(cur.fetchone())
        conn.commit()
    finally:
        conn.close()

    user["created_at"] = user["created_at"].isoformat()
    access_token = create_access_token(str(user["id"]), user["username"])
    refresh_token, expires_at = create_refresh_token(str(user["id"]))

    # Persist refresh token
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO refresh_tokens (user_id, token, expires_at) VALUES (%s, %s, %s)",
                (str(user["id"]), refresh_token, expires_at),
            )
        conn.commit()
    finally:
        conn.close()

    return jsonify({
        "message": "Registration successful.",
        "user": user,
        "access_token": access_token,
        "refresh_token": refresh_token,
    }), 201


@app.route("/api/auth/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    ip = request.remote_addr

    if is_rate_limited(email, ip):
        return jsonify({"error": "Too many failed attempts. Try again in 15 minutes."}), 429

    conn = get_db()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT id, username, email, password, is_active FROM users WHERE email=%s",
                (email,),
            )
            user = cur.fetchone()
    finally:
        conn.close()

    if not user or not check_password(password, user["password"]):
        log_attempt(email, ip, False)
        return jsonify({"error": "Invalid email or password."}), 401

    if not user["is_active"]:
        return jsonify({"error": "Account is deactivated."}), 403

    log_attempt(email, ip, True)

    # Update last_login
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute("UPDATE users SET last_login=NOW() WHERE id=%s", (str(user["id"]),))
        conn.commit()
    finally:
        conn.close()

    access_token = create_access_token(str(user["id"]), user["username"])
    refresh_token, expires_at = create_refresh_token(str(user["id"]))

    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO refresh_tokens (user_id, token, expires_at) VALUES (%s, %s, %s)",
                (str(user["id"]), refresh_token, expires_at),
            )
        conn.commit()
    finally:
        conn.close()

    return jsonify({
        "message": "Login successful.",
        "user": {
            "id": str(user["id"]),
            "username": user["username"],
            "email": user["email"],
        },
        "access_token": access_token,
        "refresh_token": refresh_token,
    })


@app.route("/api/auth/refresh", methods=["POST"])
def refresh():
    data = request.get_json(silent=True) or {}
    token = data.get("refresh_token", "")

    try:
        payload = jwt.decode(token, app.config["JWT_REFRESH_SECRET"], algorithms=["HS256"])
        if payload.get("type") != "refresh":
            raise jwt.InvalidTokenError("Wrong token type")
    except jwt.ExpiredSignatureError:
        return jsonify({"error": "Refresh token expired. Please log in again."}), 401
    except jwt.InvalidTokenError as e:
        return jsonify({"error": f"Invalid refresh token: {e}"}), 401

    conn = get_db()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT * FROM refresh_tokens WHERE token=%s AND revoked=FALSE",
                (token,),
            )
            stored = cur.fetchone()
            if not stored:
                return jsonify({"error": "Token not found or already revoked."}), 401

            # Rotate: revoke old, issue new
            cur.execute("UPDATE refresh_tokens SET revoked=TRUE WHERE id=%s", (stored["id"],))

            cur.execute(
                "SELECT id, username FROM users WHERE id=%s AND is_active=TRUE",
                (str(stored["user_id"]),),
            )
            user = cur.fetchone()
            if not user:
                conn.commit()
                return jsonify({"error": "User not found."}), 404

            new_access = create_access_token(str(user["id"]), user["username"])
            new_refresh, new_expires = create_refresh_token(str(user["id"]))
            cur.execute(
                "INSERT INTO refresh_tokens (user_id, token, expires_at) VALUES (%s, %s, %s)",
                (str(user["id"]), new_refresh, new_expires),
            )
        conn.commit()
    finally:
        conn.close()

    return jsonify({"access_token": new_access, "refresh_token": new_refresh})


@app.route("/api/auth/logout", methods=["POST"])
@require_auth
def logout():
    data = request.get_json(silent=True) or {}
    refresh_token = data.get("refresh_token", "")
    if refresh_token:
        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE refresh_tokens SET revoked=TRUE WHERE token=%s",
                    (refresh_token,),
                )
            conn.commit()
        finally:
            conn.close()
    return jsonify({"message": "Logged out successfully."})


@app.route("/api/user/profile", methods=["GET"])
@require_auth
def profile():
    user_id = request.current_user["sub"]
    conn = get_db()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT id, username, email, created_at, last_login FROM users WHERE id=%s",
                (user_id,),
            )
            user = cur.fetchone()
    finally:
        conn.close()

    if not user:
        return jsonify({"error": "User not found."}), 404

    user = dict(user)
    user["id"] = str(user["id"])
    user["created_at"] = user["created_at"].isoformat() if user["created_at"] else None
    user["last_login"] = user["last_login"].isoformat() if user["last_login"] else None
    return jsonify({"user": user})


@app.route("/api/user/change-password", methods=["PUT"])
@require_auth
def change_password():
    user_id = request.current_user["sub"]
    data = request.get_json(silent=True) or {}
    current_pw = data.get("current_password", "")
    new_pw = data.get("new_password", "")

    valid, msg = validate_password(new_pw)
    if not valid:
        return jsonify({"error": msg}), 422

    conn = get_db()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT password FROM users WHERE id=%s", (user_id,))
            user = cur.fetchone()
            if not user or not check_password(current_pw, user["password"]):
                return jsonify({"error": "Current password is incorrect."}), 401

            new_hash = hash_password(new_pw)
            cur.execute(
                "UPDATE users SET password=%s, updated_at=NOW() WHERE id=%s",
                (new_hash, user_id),
            )
            # Revoke all refresh tokens (force re-login everywhere)
            cur.execute(
                "UPDATE refresh_tokens SET revoked=TRUE WHERE user_id=%s",
                (user_id,),
            )
        conn.commit()
    finally:
        conn.close()

    return jsonify({"message": "Password updated. Please log in again."})


# ─── Entry ────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5001, debug=app.config["DEBUG"])

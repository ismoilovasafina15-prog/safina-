import os
import sqlite3
from datetime import timedelta
from functools import wraps

from flask import Flask, g, jsonify, request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config["DATABASE"] = os.environ.get("DATABASE_PATH", "users.sqlite3")
app.config["TOKEN_TTL_SECONDS"] = int(os.environ.get("TOKEN_TTL_SECONDS", "3600"))

secret = os.environ.get("SECRET_KEY")
if not secret:
    raise RuntimeError("Set SECRET_KEY to a long, random value before starting the app")
serializer = URLSafeTimedSerializer(secret, salt="auth-token-v1")


def database():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_database(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def initialize_database():
    with sqlite3.connect(app.config["DATABASE"]) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL
        )""")


def require_auth(handler):
    @wraps(handler)
    def wrapped(*args, **kwargs):
        value = request.headers.get("Authorization", "")
        scheme, _, token = value.partition(" ")
        if scheme.lower() != "bearer" or not token:
            return jsonify(error="Bearer token required"), 401
        try:
            claims = serializer.loads(token, max_age=app.config["TOKEN_TTL_SECONDS"])
        except SignatureExpired:
            return jsonify(error="Token expired"), 401
        except BadSignature:
            return jsonify(error="Invalid token"), 401
        user = database().execute("SELECT id, email FROM users WHERE id = ?", (claims.get("sub"),)).fetchone()
        if user is None:
            return jsonify(error="User no longer exists"), 401
        g.user = user
        return handler(*args, **kwargs)
    return wrapped


@app.post("/register")
def register():
    body = request.get_json(silent=True) or {}
    email = body.get("email", "").strip().lower()
    password = body.get("password", "")
    if not email or len(email) > 254 or len(password) < 12:
        return jsonify(error="Valid email and password of at least 12 characters required"), 400
    try:
        db = database()
        cursor = db.execute("INSERT INTO users (email, password_hash) VALUES (?, ?)",
                            (email, generate_password_hash(password)))
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify(error="Account already exists"), 409
    return jsonify(id=cursor.lastrowid, email=email), 201


@app.post("/login")
def login():
    body = request.get_json(silent=True) or {}
    email = body.get("email", "").strip().lower()
    password = body.get("password", "")
    user = database().execute("SELECT id, email, password_hash FROM users WHERE email = ?", (email,)).fetchone()
    if user is None or not check_password_hash(user["password_hash"], password):
        return jsonify(error="Invalid email or password"), 401
    token = serializer.dumps({"sub": user["id"]})
    return jsonify(access_token=token, token_type="Bearer", expires_in=app.config["TOKEN_TTL_SECONDS"])


@app.get("/me")
@require_auth
def me():
    return jsonify(id=g.user["id"], email=g.user["email"])


if __name__ == "__main__":
    initialize_database()
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)

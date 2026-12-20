
import hashlib
import hmac
import os
import re
import secrets
import sqlite3

from datetime import datetime, timedelta, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]
DEFAULT_DATABASE = BASE_DIR / "data" / "soc_auth.db"

DATABASE_PATH = Path(
    os.getenv("SOC_DATABASE_PATH", str(DEFAULT_DATABASE))
)

SESSION_DURATION_HOURS = 12

USERNAME_PATTERN = re.compile(r"^[a-z0-9_.-]{3,32}$")

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_KEY_LENGTH = 64


def get_connection():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DATABASE_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


def initialize_database():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id)
                    REFERENCES users(id)
                    ON DELETE CASCADE
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_sessions_token_hash
            ON sessions(token_hash)
        """)


def validate_credentials(username, password):
    if not isinstance(username, str):
        raise ValueError("Invalid username.")

    if not isinstance(password, str):
        raise ValueError("Invalid password.")

    username = username.strip().lower()

    if not USERNAME_PATTERN.fullmatch(username):
        raise ValueError(
            "Username must be 3-32 characters and use only "
            "lowercase letters, numbers, dots, underscores or hyphens."
        )

    if len(password) < 12 or len(password) > 128:
        raise ValueError(
            "Password must contain between 12 and 128 characters."
        )

    return username


def hash_password(password):
    salt = secrets.token_bytes(16)

    password_hash = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_KEY_LENGTH
    )

    return password_hash.hex(), salt.hex()


def verify_password(password, stored_hash, stored_salt):
    try:
        salt = bytes.fromhex(stored_salt)
        expected_hash = bytes.fromhex(stored_hash)

        actual_hash = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=SCRYPT_N,
            r=SCRYPT_R,
            p=SCRYPT_P,
            dklen=SCRYPT_KEY_LENGTH
        )

        return hmac.compare_digest(actual_hash, expected_hash)

    except (ValueError, TypeError):
        return False


def token_digest(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(user_id):
    token = secrets.token_urlsafe(48)

    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(hours=SESSION_DURATION_HOURS)

    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO sessions (
                user_id, token_hash, expires_at, created_at
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                user_id,
                token_digest(token),
                expires_at.isoformat(),
                now.isoformat()
            )
        )

    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": expires_at.isoformat()
    }


def register_user(username, password):
    username = validate_credentials(username, password)
    password_hash, password_salt = hash_password(password)

    now = datetime.now(timezone.utc).isoformat()

    try:
        with get_connection() as connection:
            cursor = connection.execute(
                """
                INSERT INTO users (
                    username, password_hash, password_salt, created_at
                )
                VALUES (?, ?, ?, ?)
                """,
                (username, password_hash, password_salt, now)
            )

            user_id = cursor.lastrowid

    except sqlite3.IntegrityError:
        raise ValueError("Username is already registered.")

    return {"id": user_id, "username": username}


def authenticate_user(username, password):
    if not isinstance(username, str) or not isinstance(password, str):
        return None

    username = username.strip().lower()

    with get_connection() as connection:
        user = connection.execute(
            """
            SELECT id, username, password_hash, password_salt
            FROM users
            WHERE username = ?
            """,
            (username,)
        ).fetchone()

    if not user:
        return None

    if not verify_password(
        password, user["password_hash"], user["password_salt"]
    ):
        return None

    return {"id": user["id"], "username": user["username"]}


def get_user_from_token(token):
    if not token:
        return None

    digest = token_digest(token)
    now = datetime.now(timezone.utc).isoformat()

    with get_connection() as connection:
        session = connection.execute(
            """
            SELECT users.id, users.username
            FROM sessions
            JOIN users ON users.id = sessions.user_id
            WHERE sessions.token_hash = ?
              AND sessions.expires_at > ?
            """,
            (digest, now)
        ).fetchone()

    if not session:
        return None

    return {"id": session["id"], "username": session["username"]}


def revoke_session(token):
    if not token:
        return

    with get_connection() as connection:
        connection.execute(
            "DELETE FROM sessions WHERE token_hash = ?",
            (token_digest(token),)
        )


initialize_database()

"""SQLite storage for the sanitized, synthetic-only application."""
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from flask import current_app, has_app_context
from werkzeug.security import check_password_hash, generate_password_hash

INSTANCE = Path(__file__).resolve().parent / "instance"
PASSWORD_METHOD = "scrypt:32768:8:1"
SCHEMA_VERSION = 501
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    specialty TEXT NOT NULL,
    email TEXT NOT NULL,
    session_version INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS patients (
    id INTEGER PRIMARY KEY,
    symptoms TEXT NOT NULL,
    diagnosis TEXT NOT NULL,
    history TEXT NOT NULL,
    doctor_id INTEGER NOT NULL REFERENCES users(id),
    contribute INTEGER NOT NULL DEFAULT 0 CHECK(contribute IN (0,1))
);
"""


def database_path():
    root = INSTANCE.resolve()
    name = current_app.config["DATABASE_PATH"] if has_app_context() else (
        os.getenv("MEDICAL_DEV_DB", "synthetic.sqlite3")
    )
    path = (root / name).resolve()
    if not path.is_relative_to(root) or path == root or INSTANCE.is_symlink():
        raise ValueError("Database must be inside the local instance directory")
    if path.exists() and path.stat().st_nlink != 1:
        raise ValueError("Shared database files are prohibited")
    return path


def create_connection():
    path = database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA trusted_schema=OFF")
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version != SCHEMA_VERSION:
            raise ValueError("Initialize a clean synthetic database first")
    except BaseException:
        conn.close()
        raise
    return conn


@contextmanager
def transaction():
    connection = create_connection()
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def init_db():
    path = database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, isolation_level=None)
    try:
        conn.execute("BEGIN IMMEDIATE")
        tables = conn.execute(
            "SELECT name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'"
        ).fetchall()
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version == SCHEMA_VERSION:
            if not {("users",), ("patients",)}.issubset(tables):
                raise ValueError("Incomplete synthetic schema")
        elif tables or version:
            raise ValueError("Refusing to initialize an existing research database")
        else:
            for statement in filter(str.strip, SCHEMA.split(";")):
                conn.execute(statement)
            conn.execute("PRAGMA user_version=501")
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def password_hash(password):
    if not isinstance(password, str) or not 15 <= len(password) <= 128:
        raise ValueError("Password must contain 15 to 128 characters")
    return generate_password_hash(password, method=PASSWORD_METHOD)


def register_user(username, password, specialty, email):
    if not all(isinstance(value, str) for value in (username, specialty, email)):
        return False
    if not 3 <= len(username) <= 64 or not 1 <= len(specialty) <= 80 or len(email) > 254:
        return False
    hashed = password_hash(password)
    try:
        with transaction() as conn:
            conn.execute(
                "INSERT INTO users (username,password_hash,specialty,email) VALUES (?,?,?,?)",
                (username, hashed, specialty, email),
            )
    except sqlite3.IntegrityError:
        return False
    return True


def authenticate(username, password):
    if not isinstance(username, str) or not isinstance(password, str) or len(password) > 128:
        return None
    with transaction() as conn:
        row = conn.execute(
            "SELECT id,specialty,session_version,password_hash FROM users WHERE username=?",
            (username,),
        ).fetchone()
    if row and row[3].startswith(PASSWORD_METHOD + "$") and check_password_hash(row[3], password):
        return row[:3]
    return None


def login_user(username, password):
    account = authenticate(username, password)
    return account[:2] if account else None


def session_valid(user_id, version):
    with transaction() as conn:
        row = conn.execute("SELECT session_version FROM users WHERE id=?", (user_id,)).fetchone()
    return row is not None and row[0] == version


def reset_password(user_id, password):
    hashed = password_hash(password)
    with transaction() as conn:
        count = conn.execute(
            "UPDATE users SET password_hash=?, session_version=session_version+1 WHERE id=?",
            (hashed, user_id),
        ).rowcount
        if count != 1:
            raise LookupError("Synthetic account not found")


def insert_patient(symptoms, diagnosis, history, doctor_id, contribute=0):
    with transaction() as conn:
        return conn.execute(
            "INSERT INTO patients (symptoms,diagnosis,history,doctor_id,contribute) VALUES (?,?,?,?,?)",
            (symptoms, diagnosis, history, doctor_id, contribute),
        ).lastrowid


def get_patients_by_doctor(doctor_id):
    with transaction() as conn:
        return conn.execute(
            "SELECT * FROM patients WHERE doctor_id=? ORDER BY id DESC",
            (doctor_id,),
        ).fetchall()


def get_all_patients():
    with transaction() as conn:
        return conn.execute(
            "SELECT * FROM patients ORDER BY id"
        ).fetchall()


def search_patients_by_text(query, doctor_id):
    if query.isascii() and query.isdigit():
        if len(query) > 18:
            return []
        with transaction() as conn:
            return conn.execute(
                "SELECT * FROM patients WHERE id=? AND doctor_id=?", (int(query), doctor_id)
            ).fetchall()
    with transaction() as conn:
        return conn.execute(
            """SELECT * FROM patients WHERE doctor_id=?
            AND (instr(lower(symptoms),lower(?))>0 OR instr(lower(history),lower(?))>0)
            ORDER BY id DESC""",
            (doctor_id, query, query),
        ).fetchall()



def invalidate_sessions(user_id):
    with transaction() as conn:
        conn.execute(
            "UPDATE users SET session_version=session_version+1 WHERE id=?", (user_id,)
        )


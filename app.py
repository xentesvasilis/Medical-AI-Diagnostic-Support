"""Local synthetic-only decision-support shell. No models or providers are loaded."""
import argparse
import hmac
import os
import re
import secrets
from datetime import timedelta
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from flask import (
    Flask, abort, redirect, render_template, request, send_file, session, url_for,
)
from werkzeug.exceptions import BadRequest, RequestEntityTooLarge

import database

MAX_DOCUMENT = 256 * 1024


def require_supported_dependencies():
    for package, minimum in (("Flask", (3, 1, 3)), ("Werkzeug", (3, 1, 9))):
        try:
            installed = version(package)
        except PackageNotFoundError:
            raise RuntimeError("Install the reviewed dependency lock before startup.") from None
        match = re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+))?(?:\.post\d+)?", installed)
        if not match or not minimum <= tuple(int(part or 0) for part in match.groups()) < (4, 0, 0):
            raise RuntimeError(f"{package} is outside the supported range. Install the reviewed dependency lock.")


def create_app(config=None):
    require_supported_dependencies()
    key = os.getenv("APP_SECRET_KEY", "")
    if len(key) < 43 or len(set(key)) < 16 or re.search(
        r"(?i)^(?:change|replace|placeholder|your[_-]|dev[_-])", key
    ):
        raise RuntimeError("Set APP_SECRET_KEY to a securely generated local secret")

    app = Flask(__name__, template_folder="sanitized_templates", static_folder=None)
    app.config.from_mapping(
        SECRET_KEY=key,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_SAMESITE="Strict",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        SESSION_REFRESH_EACH_REQUEST=False,
        MAX_CONTENT_LENGTH=MAX_DOCUMENT + 16 * 1024,
        MAX_FORM_MEMORY_SIZE=64 * 1024,
        MAX_FORM_PARTS=8,
        DATABASE_PATH=os.getenv("MEDICAL_DEV_DB", "synthetic.sqlite3"),
    )
    if config:
        allowed = {"TESTING", "DATABASE_PATH"}
        if set(config) - allowed:
            raise ValueError("Unsupported application configuration")
        app.config.update(config)

    def form_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    def current_account():
        user, version = session.get("user_id"), session.get("session_version")
        if type(user) is int and type(version) is int and database.session_valid(user, version):
            return user
        if "user_id" in session:
            session.clear()
        return None

    def page(section, message="", status=200):
        return render_template(
            "shell.html", section=section, message=message, csrf=form_token(),
            authenticated=current_account() is not None,
        ), status

    @app.before_request
    def verify_csrf():
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            actual = request.form.get("csrf", "")
            expected = session.get("csrf")
            if not expected or not actual.isascii() or not hmac.compare_digest(expected, actual):
                abort(400)

    @app.after_request
    def security_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/static/portfolio.css")
    def portfolio_styles():
        path = Path(app.root_path) / "static" / "portfolio.css"
        return send_file(path, mimetype="text/css")

    @app.get("/")
    def home():
        return page("Home")

    @app.get("/health")
    def health():
        return {"application": "ready", "diagnostic_models": "unavailable", "mode": "synthetic-only"}

    @app.route("/login", methods=("GET", "POST"))
    def login():
        if request.method == "GET":
            return page("Sign in")
        principal = database.authenticate(
            request.form.get("username", "").strip(), request.form.get("password", "")
        )
        if principal is None:
            return page("Sign in", "Invalid sign-in details.", 401)
        session.clear()
        session.permanent = True
        session.update(user_id=principal[0], session_version=principal[2])
        form_token()
        return redirect(url_for("dashboard"), code=303)

    @app.post("/logout")
    def logout():
        active = current_account()
        if active is not None:
            database.invalidate_sessions(active)
        session.clear()
        return redirect(url_for("home"), code=303)

    @app.get("/dashboard")
    def dashboard():
        if current_account() is None:
            return redirect(url_for("login"), code=303)
        return page("Dashboard")

    @app.route("/ingest", methods=("GET", "POST"))
    @app.route("/pdf_ingest", methods=("GET", "POST"))
    @app.route("/word_ingest", methods=("GET", "POST"))
    @app.route("/diagnose_docx", methods=("GET", "POST"))
    def ingest():
        if current_account() is None:
            return redirect(url_for("login"), code=303)
        if request.method == "GET":
            return page("Document intake")
        upload = request.files.get("document")
        if upload is None:
            return page("Document intake", "Choose a synthetic text fixture.", 400)
        if not (upload.filename or "").lower().endswith(".txt"):
            return page("Document intake", "PDF and DOCX processing are unavailable.", 415)
        if request.form.get("synthetic") != "yes":
            return page("Document intake", "Confirm the fixture is synthetic.", 400)
        payload = upload.stream.read(MAX_DOCUMENT + 1)
        if len(payload) > MAX_DOCUMENT:
            raise RequestEntityTooLarge()
        try:
            text = payload.decode("utf-8-sig")
        except UnicodeError:
            raise BadRequest() from None
        if not text.strip() or any(ord(char) < 32 and char not in "\r\n\t" for char in text):
            raise BadRequest()
        return page("Document intake", "Synthetic text validated. No file was retained.")

    @app.get("/diagnostics")
    @app.get("/consensus")
    @app.get("/explainability")
    def diagnostics():
        if current_account() is None:
            return redirect(url_for("login"), code=303)
        return page("Decision support", "Models and explanations are unavailable in this checkout.", 503)

    @app.errorhandler(400)
    def invalid_request(error):
        # Do not parse the request or create additional state on error.
        return "Invalid request.", 400

    @app.errorhandler(413)
    def oversized_request(error):
        return "Upload exceeds the local size limit.", 413

    with app.app_context():
        database.init_db()
    return app


def main():
    parser = argparse.ArgumentParser(description="Run the local synthetic Flask application")
    parser.add_argument("--port", type=int, default=5443)
    parser.add_argument("--cert", required=True, help="Local development TLS certificate")
    parser.add_argument("--key", required=True, help="Local development TLS private-key file")
    args = parser.parse_args()
    create_app().run(host="127.0.0.1", port=args.port, ssl_context=(args.cert, args.key), debug=False)


if __name__ == "__main__":
    main()

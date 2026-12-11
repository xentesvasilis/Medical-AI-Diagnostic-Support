"""Synthetic-only tests for the isolated application."""
import io
import os
import re
import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import closing, redirect_stdout
from unittest.mock import patch

from werkzeug.security import check_password_hash

import app
import database
from security_scan import main as scan_release
from security_scan import read_allowlist, scan

URL = "https://localhost"
GOOD = "Synthetic fixture phrase 943!"
NEW = "Synthetic replacement phrase 257!"


class SanitizedTests(unittest.TestCase):
    def setUp(self):
        database.INSTANCE.mkdir(exist_ok=True)
        self.fixture = tempfile.TemporaryDirectory(dir=database.INSTANCE)
        self.addCleanup(self.fixture.cleanup)
        self.path = Path(self.fixture.name) / "fixture.sqlite3"
        self.key = secrets.token_urlsafe(48)
        self.environment = patch.dict(os.environ, {"APP_SECRET_KEY": self.key})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.app = app.create_app({"TESTING": True, "DATABASE_PATH": str(self.path)})
        self.client = self.app.test_client()
        with self.app.app_context():
            self.assertTrue(database.register_user("fixture-user", GOOD, "Synthetic", "fixture@example.invalid"))

    def get(self, route):
        return self.client.get(route, base_url=URL)

    def form(self, route="/login"):
        response = self.get(route)
        return re.search(rb'name="csrf" value="([^"]+)"', response.data)[1].decode()

    def post(self, route, **fields):
        return self.client.post(route, base_url=URL, data=fields)

    def login(self, value=GOOD):
        return self.post("/login", csrf=self.form(), username="fixture-user", password=value)

    def test_correct_password(self):
        self.assertEqual(self.login().status_code, 303)
        self.assertEqual(self.get("/dashboard").status_code, 200)

    def test_wrong_password(self):
        self.assertEqual(self.login("synthetic incorrect value").status_code, 401)
        self.assertEqual(self.get("/dashboard").status_code, 303)

    def test_hashed_storage_and_verification(self):
        with closing(sqlite3.connect(self.path)) as conn:
            hashed, = conn.execute("SELECT password_hash FROM users").fetchone()
            columns = {record[1] for record in conn.execute("PRAGMA table_info(users)")}
        self.assertNotIn("password", columns)
        self.assertNotEqual(hashed, GOOD)
        self.assertTrue(check_password_hash(hashed, GOOD))
        self.assertFalse(check_password_hash(hashed, NEW))
        self.assertNotIn(GOOD.encode(), self.path.read_bytes())

    def test_salted_hashes_differ(self):
        self.assertNotEqual(database.password_hash(GOOD), database.password_hash(GOOD))

    def test_password_reset_revokes_existing_session(self):
        self.assertEqual(self.login().status_code, 303)
        with self.app.app_context():
            user_id, _ = database.login_user("fixture-user", GOOD)
            database.reset_password(user_id, NEW)
            self.assertIsNone(database.login_user("fixture-user", GOOD))
            self.assertIsNotNone(database.login_user("fixture-user", NEW))
        self.assertEqual(self.get("/dashboard").status_code, 303)

    def test_unauthorized_routes(self):
        for route in ("/dashboard", "/ingest", "/diagnostics", "/explainability"):
            self.assertEqual(self.get(route).status_code, 303)

    def test_logout_requires_csrf_and_revokes_session(self):
        self.assertEqual(self.login().status_code, 303)
        cookie = self.client.get_cookie("session")
        self.assertEqual(self.post("/logout").status_code, 400)
        self.assertEqual(self.get("/dashboard").status_code, 200)
        self.assertEqual(self.post("/logout", csrf=self.form("/dashboard")).status_code, 303)
        self.assertEqual(self.get("/dashboard").status_code, 303)
        self.client.set_cookie("session", cookie.value)
        self.assertEqual(self.get("/dashboard").status_code, 303)

    def test_login_csrf(self):
        self.assertEqual(self.post("/login", username="fixture-user", password=GOOD).status_code, 400)
        self.assertEqual(self.post("/login", csrf="wrong", username="fixture-user", password=GOOD).status_code, 400)

    def test_sql_injection_resistance(self):
        response = self.post("/login", csrf=self.form(), username="' OR 1=1 --", password=GOOD)
        self.assertEqual(response.status_code, 401)
        with self.app.app_context():
            account = database.login_user("fixture-user", GOOD)
            database.insert_patient("Synthetic entry", "Synthetic marker", "Fixture", account[0], 1)
            self.assertEqual(len(database.get_all_patients()), 1)
            row = database.get_all_patients()[0]
            self.assertEqual(row["symptoms"], "Synthetic entry")
            self.assertEqual(database.search_patients_by_text(str(row["id"]), account[0])[0]["id"], row["id"])
            self.assertEqual(database.search_patients_by_text("' OR 1=1 --", account[0]), [])

    def test_missing_signing_secret(self):
        with patch.dict(os.environ, {"APP_SECRET_KEY": ""}):
            with self.assertRaises(RuntimeError):
                app.create_app()

    def test_weak_signing_secret(self):
        with patch.dict(os.environ, {"APP_SECRET_KEY": "x" * 64}):
            with self.assertRaises(RuntimeError):
                app.create_app()

    def test_rejects_research_schema(self):
        foreign = self.path.with_name("foreign.sqlite3")
        with closing(sqlite3.connect(foreign)) as conn, conn:
            conn.execute("CREATE TABLE legacy_accounts (id INTEGER)")
        original = foreign.read_bytes()
        with self.assertRaises(ValueError):
            app.create_app({"DATABASE_PATH": str(foreign)})
        self.assertEqual(foreign.read_bytes(), original)

    def test_rejects_external_database_path(self):
        with self.assertRaises(ValueError):
            app.create_app({"DATABASE_PATH": "../outside.sqlite3"})

    def test_cookie_and_security_headers(self):
        response = self.login()
        cookie = response.headers["Set-Cookie"]
        for flag in ("Secure", "HttpOnly", "SameSite=Strict"):
            self.assertIn(flag, cookie)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])

    def test_missing_models_are_unavailable(self):
        self.login()
        self.assertEqual(self.get("/diagnostics").status_code, 503)
        self.assertEqual(self.get("/explainability").status_code, 503)
        self.assertEqual(self.get("/health").json["diagnostic_models"], "unavailable")

    def test_upload_synthetic_without_persistence(self):
        self.login()
        folder = self.path.parent
        before = set(folder.iterdir())
        response = self.post("/ingest", csrf=self.form("/ingest"), synthetic="yes",
                             document=(io.BytesIO(b"Explicit synthetic fixture"), "sample.txt"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(set(folder.iterdir()), before)
        self.assertNotIn(b"Explicit synthetic fixture", response.data)

    def test_legacy_pdf_and_docx_uploads_unavailable(self):
        self.login()
        for route, name in (("/pdf_ingest", "sample.pdf"), ("/word_ingest", "sample.docx")):
            response = self.post(route, csrf=self.form(route), synthetic="yes",
                                 document=(io.BytesIO(b"fixture"), name))
            self.assertEqual(response.status_code, 415)

    def test_oversize_upload_is_rejected(self):
        self.login()
        response = self.post("/ingest", csrf=self.form("/ingest"), synthetic="yes",
                             document=(io.BytesIO(b"x" * (app.MAX_DOCUMENT + 1)), "sample.txt"))
        self.assertEqual(response.status_code, 413)

    def test_unconfirmed_and_non_utf8_uploads(self):
        self.login()
        for confirmed, data in (("no", b"fixture"), ("yes", b"\xff")):
            response = self.post("/ingest", csrf=self.form("/ingest"), synthetic=confirmed,
                                 document=(io.BytesIO(data), "sample.txt"))
            self.assertEqual(response.status_code, 400)

    def test_security_scanner_fixtures(self):
        self.assertIn("provider_key", scan(b"ghp_" + b"A" * 36))
        self.assertIn("patient_identifier", scan(b"AMKA: " + b"0" * 11))
        self.assertIn("binary_content", scan(b"\x00"))
        self.assertEqual(scan(b"APP_SECRET_KEY=\n"), [])
        with self.assertRaises(ValueError):
            read_allowlist(b"../private.sqlite3\n")

    def test_dependency_floors_are_enforced_at_startup(self):
        for package, rejected in (("Flask", "3.1.2"), ("Werkzeug", "3.1.8"), ("Werkzeug", "4.0.0")):
            with self.subTest(package=package, version=rejected):
                with patch.object(app, "version", side_effect=lambda name: rejected if name == package else "3.1.9"):
                    with self.assertRaisesRegex(RuntimeError, package):
                        app.create_app()

    def test_static_files_have_only_one_fixed_path(self):
        rules = {rule.rule for rule in self.app.url_map.iter_rules() if rule.rule.startswith("/static")}
        self.assertEqual(rules, {"/static/portfolio.css"})
        with self.get("/static/portfolio.css") as response:
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.mimetype, "text/css")
        self.assertEqual(self.get("/static/unlisted-fixture.css").status_code, 404)

    def test_session_responses_vary_on_cookie_and_are_not_cached(self):
        self.assertEqual(self.login().status_code, 303)
        for route in ("/dashboard", "/ingest", "/diagnostics"):
            with self.subTest(route=route):
                response = self.get(route)
                self.assertIn("cookie", {value.strip().lower() for value in response.headers["Vary"].split(",")})
                self.assertEqual(response.headers["Cache-Control"], "no-store")


class ReleaseScannerTests(unittest.TestCase):
    HEAD = "a" * 40
    FIXTURE = "b" * 40
    ALLOW = "c" * 40
    MANIFEST = b"fixture.txt\nrelease-allowlist.txt\n"
    FAKE_TOKEN = b"ghp_" + b"X" * 36

    def run_scanner(self, args, git_replies):
        output = io.StringIO()
        with (
            patch("sys.argv", ["security_scan.py", *args]),
            patch.dict(os.environ),
            patch("security_scan.run_git", side_effect=lambda *cmd: git_replies[cmd]),
            redirect_stdout(output),
        ):
            os.environ.pop("MEDICAL_PROHIBITED_BLOBS_FILE", None)
            status = scan_release()
        return int(status), output.getvalue()

    def committed_replies(self, fixture=b"Synthetic fixture\n", extra=b""):
        inventory = (
            f"100644 blob {self.FIXTURE}\tfixture.txt\0"
            f"100644 blob {self.ALLOW}\trelease-allowlist.txt\0"
        ).encode()
        return {
            ("rev-parse", "--verify", "HEAD^{commit}"): self.HEAD.encode(),
            ("ls-tree", "-r", "-z", "--full-tree", self.HEAD): inventory + extra,
            ("cat-file", "blob", self.FIXTURE): fixture,
            ("cat-file", "blob", self.ALLOW): self.MANIFEST,
        }

    def staged_replies(self, changed=b"fixture.txt\0", manifest=None):
        index = (
            f"100644 {self.FIXTURE} 0\tfixture.txt\0"
            f"100644 {self.ALLOW} 0\trelease-allowlist.txt\0"
        ).encode()
        return {
            ("show", "HEAD:release-allowlist.txt"): self.MANIFEST,
            ("cat-file", "blob", ":release-allowlist.txt"): manifest or self.MANIFEST,
            ("diff", "--cached", "--name-only", "--diff-filter=ACMRT", "-z"): changed,
            ("ls-files", "-z", "--stage"): index,
            ("cat-file", "blob", ":fixture.txt"): self.FAKE_TOKEN,
        }

    def test_committed_release_checks_exact_inventory(self):
        status, output = self.run_scanner(["--committed"], self.committed_replies())
        self.assertEqual(status, 0)
        self.assertIn("Files checked: 2", output)
        extra = f"100644 blob {self.FIXTURE}\tunlisted.txt\0".encode()
        status, output = self.run_scanner(["--committed"], self.committed_replies(extra=extra))
        self.assertEqual(status, 1)
        self.assertIn("Committed inventory differs", output)

    def test_committed_findings_report_category_without_value(self):
        status, output = self.run_scanner(["--committed"], self.committed_replies(self.FAKE_TOKEN))
        self.assertEqual(status, 1)
        self.assertIn("provider_key", output)
        self.assertNotIn(self.FAKE_TOKEN.decode(), output)

    def test_staged_scanner_refuses_unreviewed_paths_and_manifest_changes(self):
        fixtures = (
            self.staged_replies(changed=b"release-allowlist.txt\0unlisted.txt\0"),
            self.staged_replies(changed=b"release-allowlist.txt\0", manifest=b"release-allowlist.txt\n"),
        )
        for replies in fixtures:
            status, output = self.run_scanner(["--staged"], replies)
            self.assertEqual(status, 1)
            self.assertIn("outside the reviewed release allowlist", output)

    def test_staged_scanner_checks_index_bytes(self):
        status, output = self.run_scanner(["--staged"], self.staged_replies())
        self.assertEqual(status, 1)
        self.assertIn("provider_key", output)
        self.assertNotIn(self.FAKE_TOKEN.decode(), output)


if __name__ == "__main__":
    unittest.main()

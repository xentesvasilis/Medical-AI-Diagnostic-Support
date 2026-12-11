"""Provision one synthetic reviewer account in the local portfolio database."""
import getpass
import sys
import warnings

from app import create_app
from database import register_user


def main():
    if not sys.stdin.isatty():
        raise SystemExit("Run in a private local terminal.")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        value = getpass.getpass("Choose a local synthetic password (15–128 characters): ")
    app = create_app()
    try:
        with app.app_context():
            created = register_user("synthetic-reviewer", value, "Synthetic", "reviewer@example.invalid")
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    if not created:
        raise SystemExit("Synthetic account already exists or could not be created.")
    print("Synthetic account created. Sign in as synthetic-reviewer.")


if __name__ == "__main__":
    main()

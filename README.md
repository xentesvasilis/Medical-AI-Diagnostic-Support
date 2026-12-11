# Medical AI Diagnostic Support

A local portfolio demonstration of the application shell for a private rheumatology decision-support research project. This repository demonstrates authentication, a dashboard, and bounded local text intake using fictional inputs. It does not produce predictions or clinical recommendations.

![Authenticated dashboard in the synthetic demonstration](docs/screenshots/dashboard.png)

## Research objectives

The private research explored how to compare hierarchical and direct text classifiers, use laboratory text as an auxiliary source, and keep disagreements visible for clinician review. A document-source experiment explored differences between the first page and later pages. The project also investigated explanations that let reviewers distinguish terms used by a fitted model from contextual clinical evidence.

## What this repository contains

| Area | Implemented in this demo | Private research scope |
| --- | --- | --- |
| Application | Synthetic sign-in, session revocation, navigation and dashboard | Clinician-facing decision-support research workflows |
| Document processing | Bounded local UTF-8 text validation. The app does not intentionally retain the upload or its contents | Local PDF and DOCX extraction, with OCR where appropriate, plus source-aware handling of clinical and laboratory text |
| Machine learning | Explicit **unavailable** state | Hierarchical TF-IDF text classification, a direct multiclass comparator, an auxiliary laboratory-text model and a consensus layer |
| Explainability | Explicit **unavailable** state | Linear feature attribution and separately presented rule-based context |

The portfolio contains no trained models, clinical datasets or documents, private preprocessing implementation, or evaluation results. PDF and DOCX uploads are unavailable. The synthetic confirmation is an operator attestation, not automatic de-identification.

## Architecture and methodology

The demo uses Python, Flask, Jinja templates, plain CSS, SQLite, Werkzeug, and the standard-library unittest framework. It binds to loopback HTTPS and uses a separate SQLite database under the ignored `instance/` directory. Flask routes enforce session versions and CSRF tokens, and authentication uses salted scrypt password hashes. Session cookies are Secure, HttpOnly and SameSite Strict. The server requires a generated signing secret, and the demo makes no external API calls.

In the private research design, local text is converted to TF-IDF features and evaluated by separate model paths. A hierarchical classifier partitions the decision into stages, a direct classifier provides a comparison, and a laboratory-text model provides supplementary evidence. A review layer surfaces agreement and disagreement. For linear models, the contribution for a term is its TF-IDF value multiplied by the fitted coefficient for the relevant class. Rule-based context is displayed separately because it is not model attribution. This repository describes that methodology and does not reproduce or validate the private pipeline.

[Architecture diagrams and boundaries](docs/architecture.md)

## Run the synthetic demo

Requirements are Python 3.12, an isolated virtual environment, and a trusted local development TLS certificate and key for `localhost`. Place the certificate and key under the ignored `instance/` directory. Use a disposable local environment and only synthetic inputs. The project does not load `.env` automatically.

Windows PowerShell:

~~~powershell
python -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -r requirements-sanitized.txt
$env:APP_SECRET_KEY = & $py -c "import secrets; print(secrets.token_urlsafe(48))"
& $py -B seed_demo.py
& $py -m app --cert instance/localhost.crt --key instance/localhost.key
~~~

On macOS or Linux, activate the virtual environment before running the equivalent Python commands, and export the generated signing secret into the active shell. Keep the signing secret and password local. Provision the synthetic account once per demo database.

1. Open `https://localhost:5443` and sign in with the synthetic account.
2. Open **Document intake**, select [the fictional text fixture](fixtures/fictional-intake.txt), check the synthetic-content confirmation, and validate it.
3. Open **Decision support** to see the explicit model-unavailable state. Sign out when finished.

[Successful text intake screenshot](docs/screenshots/intake.png) · [Decision support unavailable screenshot](docs/screenshots/unavailable.png)

## Verify the release

~~~powershell
& $py -B -m unittest -v test_sanitized
& $py -B security_scan.py
~~~

The offline scanner checks the exact release inventory, source patterns, and the approved screenshots. To enable the optional staged scanner in a local clone, run `git config core.hooksPath .githooks`. See [the file inventory](release-allowlist.txt) and [publication requirements](docs/publication.md).

## Limitations and disclaimer

This local research prototype uses synthetic data only. It has no model-backed predictions, consensus results, explanations, or evaluation claims. Its transport and authentication controls are for local technical demonstration, and it has not been validated for clinical or production use. Do not enter real records or use the demo to inform patient care.


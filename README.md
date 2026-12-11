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

The validated setup uses **64-bit CPython 3.12 on Windows**. Use a fresh local virtual environment and an approved OpenSSL 3 installation available as `openssl`. The [hash-locked dependency file](requirements-lock-windows-py312.txt) pins the tested Windows wheels, including Flask 3.1.3 and Werkzeug 3.1.9. Other Python versions and platforms are outside this validation.

### Install the locked dependencies

Run these commands from the repository root in PowerShell:

~~~powershell
python -c "import platform, struct, sys; assert sys.implementation.name == 'cpython' and sys.version_info[:2] == (3, 12) and platform.machine().lower() in ('amd64', 'x86_64') and struct.calcsize('P') == 8"
if ($LASTEXITCODE -ne 0) { throw 'Use 64-bit Windows CPython 3.12.' }
python -m venv .venv
if ($LASTEXITCODE -ne 0) { throw 'Virtual environment creation failed.' }
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install --require-hashes --only-binary=:all: -r requirements-lock-windows-py312.txt
if ($LASTEXITCODE -ne 0) { throw 'Locked installation failed.' }
~~~

### Create a localhost TLS certificate

Generate a short-lived certificate for this demo in the ignored `instance/` directory. If you already have an approved certificate and key for `localhost`, set `$cert` and `$key` to those paths instead of generating them. For the health check, use the public certificate of their issuing CA as the `cafile`. Keep the private key local.

~~~powershell
$local = New-Item -ItemType Directory -Path instance -Force
$cert = Join-Path $local.FullName 'localhost.crt'
$key = Join-Path $local.FullName 'localhost.key'
if ((Test-Path -LiteralPath $cert) -or (Test-Path -LiteralPath $key)) {
    throw 'A demo certificate or key already exists. Review the existing files first.'
}
openssl req -x509 -newkey rsa:2048 -sha256 -days 7 -noenc -subj '/CN=localhost' `
    -addext 'subjectAltName=DNS:localhost' `
    -addext 'basicConstraints=critical,CA:FALSE' `
    -addext 'extendedKeyUsage=serverAuth' `
    -keyout $key -out $cert
if ($LASTEXITCODE -ne 0) { throw 'Certificate generation failed.' }
~~~

The health check below trusts this exact certificate for that Python process and checks the hostname. For browser use, use an already trusted local certificate or explicitly trust the public certificate you just generated. Where permitted, browsers that use the Windows certificate store can use the current-user store. Verify the subject and fingerprint and approve the Windows prompt yourself. This step changes trust for applications using that user's Windows store, so remove the temporary entry after the demo. [OpenSSL certificate command](https://docs.openssl.org/master/man1/openssl-req/) · [Windows certificate import](https://learn.microsoft.com/en-us/powershell/module/pki/import-certificate)

~~~powershell
# Optional browser trust, after review and approval.
openssl x509 -in $cert -noout -subject -fingerprint -sha256
$publicCert = Join-Path $local.FullName 'localhost.cer'
openssl x509 -in $cert -outform DER -out $publicCert
if ($LASTEXITCODE -ne 0) { throw 'Public certificate conversion failed.' }
$demoTrust = Import-Certificate -FilePath $publicCert -CertStoreLocation 'Cert:\CurrentUser\Root'
~~~

If you imported the generated certificate, remove only that entry when finished: `Remove-Item -LiteralPath "Cert:\CurrentUser\Root\$($demoTrust.Thumbprint)"`. Keep certificate verification enabled.

### Start the server and try the fixture

Set the generated signing secret in the current shell. The demo reads environment variables from the shell and does not load `.env` automatically. Provision the synthetic account once per demo database. The password prompt requires a local interactive terminal.

~~~powershell
$env:APP_SECRET_KEY = & $py -c "import secrets; print(secrets.token_urlsafe(48))"
& $py -B seed_demo.py
if ($LASTEXITCODE -ne 0) { throw 'Synthetic account provisioning failed.' }
& $py -m app --cert $cert --key $key
~~~

With the server running, open a second PowerShell window at the repository root:

~~~powershell
$py = '.\.venv\Scripts\python.exe'
& $py -c "import ssl, urllib.request; tls = ssl.create_default_context(cafile='instance/localhost.crt'); opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=tls)); response = opener.open('https://localhost:5443/health', timeout=5); print(response.status, response.read().decode())"
~~~

The expected response is HTTP 200 with `application: ready`, `diagnostic_models: unavailable`, and `mode: synthetic-only`.

1. Open `https://localhost:5443` and sign in with the synthetic account.
2. Open **Document intake**, select [the fictional text fixture](fixtures/fictional-intake.txt), check the synthetic-content confirmation, and validate it.
3. Open **Decision support** to see the explicit model-unavailable state. Sign out when finished.

[Successful text intake screenshot](docs/screenshots/intake.png) · [Decision support unavailable screenshot](docs/screenshots/unavailable.png)

## Verify the release

~~~powershell
& $py -B -m unittest -v test_sanitized
& $py -B security_scan.py
& $py -B security_scan.py --staged
& $py -B security_scan.py --committed
~~~

The default scan inspects allowlisted files in the working tree. Use `--staged` to validate the Git index before committing and `--committed` to validate the release tree and file contents in `HEAD`. The staged and committed scans require the Git file inventory to match the allowlist. To enable the optional staged scanner in a local clone, run `git config core.hooksPath .githooks`. See [the file inventory](release-allowlist.txt) and [publication requirements](docs/publication.md).


## Limitations and disclaimer

This local research prototype uses synthetic data only. It has no model-backed predictions, consensus results, explanations, or evaluation claims. Its transport and authentication controls are for local technical demonstration, and it has not been validated for clinical or production use. Do not enter real records or use the demo to inform patient care.


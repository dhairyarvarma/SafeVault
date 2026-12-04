# SafeVault

SafeVault is a dependency-free Python example of a small secure vault API. It demonstrates input validation, parameterized SQLite queries, password hashing, signed expiring bearer tokens, role-based access control, security headers, and tests for common security failures.

## Run

Requires Python 3.10 or newer. Set a secret of at least 32 characters before starting:

```powershell
$env:SAFEVAULT_SECRET = (python -c "import secrets; print(secrets.token_urlsafe(48))")
python app.py
```

The service listens on `http://127.0.0.1:8000`. The database path can be changed with `SAFEVAULT_DB`. Registration creates a standard user; the example's admin creation function is intended for controlled setup and is not exposed as public self-registration.

## API

- `POST /api/register` — create a user with `username`, `email`, and `password`.
- `POST /api/login` — return a signed one-hour bearer token.
- `GET /api/notes` — list only the authenticated user's notes.
- `POST /api/notes` — create a note for the authenticated user.
- `GET /api/users` — list users for an administrator only.

Send protected requests with `Authorization: Bearer <token>`. User controlled values are passed as SQLite bound parameters. API responses use JSON; clients should insert untrusted strings with DOM `textContent`, and `html_text` provides explicit escaping when HTML text output is required. Passwords use salted PBKDF2-HMAC-SHA256, and token signatures are checked with constant-time comparison. In production, terminate TLS at a trusted proxy, keep the secret in a secret manager, use a persistent hardened database, and add operational controls such as rate limiting and audit retention.

## Security tests

```bash
python -m unittest discover -s tests -v
```

The suite checks validation failures, SQL injection payload handling, parameterized note storage, role-based access, token tampering, and XSS escaping.

## Security review summary

The reviewed risks were injection through user controlled SQL values, malformed or oversized input, weak password storage, forged tokens, privilege escalation, and script content reaching HTML. The implementation binds SQL values, validates profiles and note fields, hashes passwords with a unique salt, signs short-lived tokens, enforces administrator access on user listing, and escapes HTML text. The security tests exercise these cases and check that failures produce the expected authorization or validation result.

Copilot can assist each review step by suggesting validation rules and parameterized queries, checking authentication and role boundaries, and proposing adversarial test cases for SQL injection, token tampering, and XSS. Review and run the tests after applying suggestions, since generated code still needs verification.


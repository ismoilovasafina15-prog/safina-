# safina-: Python auth example

A small Flask API demonstrating registration, login, signed bearer tokens, and a protected endpoint. This is a learning starter, not a complete production identity service.

## Run locally

Use Python 3.10 or newer. Create a virtual environment, then install dependencies:

```sh
python -m venv .venv
. .venv/bin/activate  # Windows PowerShell: .venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
```

Set a private random secret and run the app:

```sh
python -c "import secrets; print(secrets.token_urlsafe(48))"
# Set SECRET_KEY to the generated value in your shell; do not commit it.
export SECRET_KEY='your-generated-random-value'  # PowerShell: $env:SECRET_KEY='...'
python app.py
```

The SQLite database is created as `users.sqlite3` on first start. Override its location with `DATABASE_PATH`. The server binds to localhost by default.

## Request flow

1. `POST /register` accepts JSON `{ "email": "...", "password": "..." }`. The password is hashed with Werkzeug's password hashing function. Only the hash is stored in SQLite; parameterized SQL prevents values being interpolated into SQL statements.
2. `POST /login` looks up the normalized email and checks the submitted password against the stored hash. On success it signs a token with `SECRET_KEY` and returns it with its type and lifetime.
3. The client sends `Authorization: Bearer <access_token>` to `GET /me`.
4. The `require_auth` decorator verifies token signature and maximum age, obtains the user ID (`sub`), and loads that user. The endpoint returns the authenticated user's ID and email.

## Components and credential handling

- `app.py`: Flask routes, database access, password verification, token issuance and authorization decorator.
- `requirements.txt`: Flask and itsdangerous dependencies.
- `users.sqlite3`: local user records. It contains password hashes, never submitted plaintext passwords.
- `SECRET_KEY`: signing secret supplied through the environment. Keep it out of source control; changing it invalidates issued tokens.
- Access token: a signed, time-limited token containing only the user ID. It is not encrypted, so do not put passwords or other secrets in its payload. The default lifetime is one hour (`TOKEN_TTL_SECONDS`).

The API does not store bearer tokens or provide refresh/revocation. Clients should keep tokens private and use HTTPS outside local development. For a public service, add rate limiting, email verification, password reset, secure deployment configuration, database migrations, and a deliberate token revocation strategy. Avoid storing bearer tokens in browser local storage when an HttpOnly, Secure, SameSite cookie design is appropriate.

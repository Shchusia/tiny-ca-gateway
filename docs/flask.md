# Integrating tiny-ca-gateway with Flask

This guide shows how to add the CA REST API to an existing Flask application.

## Install

```bash
pip install "tiny-ca-gateway[flask]"
```

## Minimal integration

```python
# app.py
import os

# Settings are read when tiny_ca_gateway is first imported,
# so configure the environment before importing it.
os.environ.setdefault("CA_CER", "certs/ca.pem")
os.environ.setdefault("CA_KEY",  "certs/ca.key")
os.environ.setdefault("PATH_TO_CRL",  "certs/crl.pem")
os.environ.setdefault("PATH_TO_CERTIFICATES_FOLDER", "certs/")
os.environ.setdefault("DB_URL_CA",    "sqlite+aiosqlite:///ca.db")
os.environ.setdefault("API_TOKEN", "")
from flask import Flask
from tiny_ca_gateway.flask.lifespan.manager import FlaskCAManager
from tiny_ca_gateway.flask.api.v1.ca_blueprint import ca_bp

def create_app() -> Flask:
    app = Flask(__name__)

    # Bootstrap the CA once at startup (sync — WSGI compatible)
    FlaskCAManager(
        common_name="My Root CA",
        organization="ACME Corp",
    ).init_sync()

    # Mount all 25 CA endpoints at /api/v1/ca/...
    app.register_blueprint(ca_bp, url_prefix="/api/v1/ca")

    return app

if __name__ == "__main__":
    create_app().run(host="0.0.0.0", port=8000, debug=True)
```

Run:

```bash
python app.py
# or
flask --app app:create_app run --port 8000
```

---

## Adding to an existing application factory

```python
# your existing app.py
def create_app(config=None) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config or "config.Default")

    # --- your existing extensions ---
    db.init_app(app)
    login_manager.init_app(app)

    # --- CA gateway ---
    from tiny_ca_gateway.flask.lifespan.manager import FlaskCAManager
    from tiny_ca_gateway.flask.api.v1.ca_blueprint import ca_bp

    FlaskCAManager(common_name="My CA").init_sync()
    app.register_blueprint(ca_bp, url_prefix="/api/v1/ca")

    # --- your existing blueprints ---
    from myapp.auth import auth_bp
    app.register_blueprint(auth_bp)

    return app
```

---

## Swagger UI

Flask does not include Swagger UI by default. The gateway provides a lightweight CDN-based UI automatically at:

```
http://localhost:8000/docs          # Swagger UI
http://localhost:8000/openapi.json  # OpenAPI schema
```

To enable it, add the docs routes in `create_app()`:

```python
import json
from flask import Response
from tiny_ca_gateway.openapi import SWAGGER_UI_HTML, build_openapi_schema

@app.get("/openapi.json")
def openapi_schema():
    return Response(
        json.dumps(build_openapi_schema(title="My CA API")),
        content_type="application/json",
    )

@app.get("/docs")
def swagger_ui():
    return Response(
        SWAGGER_UI_HTML.format(title="My CA API", openapi_url="/openapi.json"),
        content_type="text/html",
    )
```

---

## Securing with a bearer token

Set `API_TOKEN` to a non-empty value. Protected endpoints require:

```
Authorization: Bearer <your-token>
```

`GET /api/v1/ca/cert`, `/crl` and `/ssh/ca.pub` are always public.

---

## SSH certificates

`POST /ssh/sign` signs a user's SSH public key once your code has decided which
server accounts they may use.  Set `SSH_CA_KEY` and pass an authorizer:

```python
from flask import abort
from flask_login import current_user        # or your own session handling
from tiny_ca_gateway.core.ssh import SSHGrant

def authorize_ssh(request) -> SSHGrant | None:
    if not current_user.is_authenticated:
        abort(401)
    if not current_user.server_accounts:
        return None                         # → 403
    return SSHGrant(
        principals=current_user.server_accounts, key_id=current_user.email
    )

FlaskCAManager(common_name="My CA", ssh_authorizer=authorize_ssh).init_sync()
```

It runs inside the request context, so `session`, `g` and `current_user` work.

`API_TOKEN` is not checked here: the authorizer is the only protection.  Without
it, or without `SSH_CA_KEY`, the endpoint answers 503.  Server setup, client
commands and the full reference are in [ssh.md](ssh.md).

---

## Production with Gunicorn

```bash
# Single worker recommended (CA singleton is process-scoped)
gunicorn "app:create_app()" --bind 0.0.0.0:8000 --workers 1
```

> **Important:** Flask is WSGI. Async views inside the gateway run via an `asyncio` bridge (`loop.run_until_complete`). This means each request blocks a thread while the CA performs async I/O. For high-concurrency CA workloads consider the aiohttp or FastAPI adapters instead.

---

## Error handling

The blueprint already registers its own error responses (JSON `{"detail": "..."}` format). To unify with your app's existing error handler:

```python
from flask import jsonify

@app.errorhandler(404)
def not_found(e):
    return jsonify(detail=str(e)), 404

@app.errorhandler(500)
def server_error(e):
    return jsonify(detail="Internal server error"), 500
```

---

## File structure produced

```
certs/
├── ca.pem
├── ca.key
├── crl.pem
└── <uuid>/
    ├── service.pem
    ├── service.key
    └── service.csr
ca.db
```

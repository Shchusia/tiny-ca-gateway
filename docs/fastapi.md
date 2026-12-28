# Integrating tiny-ca-gateway with FastAPI

This guide shows how to add the CA REST API to an existing FastAPI application.

## Install

```bash
pip install "tiny-ca-gateway[fastapi]"
```

## Minimal integration

```python
# main.py
import os

# Settings are read when tiny_ca_gateway is first imported,
# so configure the environment before importing it.
os.environ.setdefault("CA_CER", "certs/ca.pem")
os.environ.setdefault("CA_KEY",  "certs/ca.key")
os.environ.setdefault("PATH_TO_CRL",  "certs/crl.pem")
os.environ.setdefault("PATH_TO_CERTIFICATES_FOLDER", "certs/")
os.environ.setdefault("DB_URL_CA",    "sqlite+aiosqlite:///ca.db")
os.environ.setdefault("API_TOKEN", "")        # empty = open access (not for FastAPI)
from contextlib import asynccontextmanager
from fastapi import FastAPI
from tiny_ca_gateway.fastapi.lifespan.manager import FastAPILifespanManager
from tiny_ca_gateway.fastapi.api.v1.ca_routes import router as ca_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    manager = FastAPILifespanManager(
        common_name="My Root CA",
        organization="ACME Corp",
    )
    await manager.on_startup()   # bootstraps DB, creates CA if missing
    yield
    await manager.on_shutdown()

app = FastAPI(lifespan=lifespan)

# Mount all 25 CA endpoints under /api/v1/ca/...
app.include_router(ca_router, prefix="/api/v1")
```

Run:

```bash
uvicorn main:app --host 0.0.0.0 --port 8000
# Swagger UI → http://localhost:8000/docs
```

---

## Adding to an existing lifespan

If your app already has a lifespan context manager, add the CA startup call inside it:

```python
@asynccontextmanager
async def lifespan(app: FastAPI):
    # your existing startup
    await database.connect()

    # CA startup
    await FastAPILifespanManager(common_name="My CA").on_startup()

    yield

    # your existing shutdown
    await database.disconnect()
```

---

## Using a `.env` file

```bash
# .env
CA_CER=certs/ca.pem
CA_KEY=certs/ca.key
PATH_TO_CRL=certs/crl.pem
PATH_TO_CERTIFICATES_FOLDER=certs/
DB_URL_CA=sqlite+aiosqlite:///ca.db
API_TOKEN=your-secret-token
```

Load it with `python-dotenv` or `pydantic-settings` before importing the gateway.

---

## Securing with a bearer token

Set `API_TOKEN` to a non-empty value. All protected endpoints will require:

```
Authorization: Bearer <your-token>
```

The `/cert`, `/crl` and `/ssh/ca.pub` endpoints are always public (no token required).

---

## SSH certificates

`POST /ssh/sign` signs a user's SSH public key once your code has decided which
server accounts they may use.  Set `SSH_CA_KEY` and pass an authorizer:

```python
from fastapi import HTTPException, Request
from tiny_ca_gateway.core.ssh import SSHGrant

async def authorize_ssh(request: Request) -> SSHGrant | None:
    user = await user_from_token(request.headers.get("Authorization"))  # yours
    if user is None:
        raise HTTPException(401, "Log in first")
    if not user.server_accounts:
        return None                                                     # → 403
    return SSHGrant(principals=user.server_accounts, key_id=user.email)

manager = FastAPILifespanManager(
    common_name="My Root CA",
    ssh_authorizer=authorize_ssh,
)
```

The authorizer is called directly, so `Depends()` does not work in its
signature; call your dependency functions yourself.

`API_TOKEN` is not checked here: the authorizer is the only protection.  Without
it, or without `SSH_CA_KEY`, the endpoint answers 503.  Server setup, client
commands and the full reference are in [ssh.md](ssh.md).

---

## Changing the URL prefix

```python
# Mount at /ca instead of /api/v1/ca
app.include_router(ca_router, prefix="/ca")
```

The `ca_router` already includes `/ca` prefix internally. Pass `prefix=""` to override:

```python
from tiny_ca_gateway.fastapi.api.v1.ca_routes import router

# router has prefix="/ca" — to move to /v2/pki/ca:
app.include_router(router, prefix="/v2/pki")
```

---

## Production with Uvicorn

```bash
# Single worker (recommended — CA uses an in-process singleton)
uvicorn main:app --host 0.0.0.0 --port 8000 --workers 1

# With SSL termination at the reverse proxy (nginx/caddy recommended)
uvicorn main:app --host 127.0.0.1 --port 8000 --workers 1
```

> **Note:** Use `--workers 1`. The CA manager is a process-level singleton; multiple workers share the same DB but each would load the CA independently, which can cause race conditions on write-heavy operations.

---

## Swagger UI

FastAPI generates Swagger UI automatically. After startup visit:

```
http://localhost:8000/docs       # Swagger UI
http://localhost:8000/redoc      # ReDoc
http://localhost:8000/openapi.json
```

---

## File structure produced

```
certs/
├── ca.pem                          # CA public certificate
├── ca.key                          # CA private key
├── crl.pem                         # Certificate Revocation List
└── <uuid>/
    ├── service.pem                 # Issued certificate
    ├── service.key                 # Private key
    └── service.csr                 # Certificate signing request
ca.db                               # SQLite metadata database
```
